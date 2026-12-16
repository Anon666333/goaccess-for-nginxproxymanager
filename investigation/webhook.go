package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var webhookKinds = []string{"security", "watchlist", "firewall.blocked", "firewall.unblocked", "firewall.expired",
	"firewall.automation_triggered", "firewall.dry_run", "firewall.sync_failed", "firewall.reputation_threshold"}

type firewallDelivery struct {
	Type      string        `json:"type"`
	Actor     string        `json:"actor"`
	Scope     firewallScope `json:"scope"`
	Target    string        `json:"target"`
	Reason    string        `json:"reason"`
	Timestamp int64         `json:"timestamp"`
}

func (n *Notifier) enqueueFirewall(event firewallDelivery) {
	if len(n.targets) == 0 {
		return
	}
	select {
	case n.firewallQueue <- event:
	default:
		n.metrics.DroppedNotifications.Add(1)
	}
}

type Notifier struct {
	targets       []string
	client        *http.Client
	queue         chan Event
	firewallQueue chan firewallDelivery
	metrics       *Metrics
}

var deniedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2002::/16"),
}

func webhookIP(ip netip.Addr, allow netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast() || ip.IsLoopback() || ip.Zone() != "" {
		return false
	}
	for _, p := range deniedNetworks {
		if p.Contains(ip) {
			return false
		}
	}
	return !ip.IsPrivate() || ip == allow
}

func webhookTransport(allow netip.Addr) *http.Transport {
	return &http.Transport{
		MaxIdleConns: 2, MaxIdleConnsPerHost: 1, MaxConnsPerHost: 2, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 2 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, errors.New("webhook DNS lookup failed")
			}
			for _, ip := range ips {
				if !webhookIP(ip, allow) {
					return nil, errors.New("webhook destination address is prohibited")
				}
			}
			dialer := net.Dialer{Timeout: 2 * time.Second}
			for _, ip := range ips {
				c, e := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if e == nil {
					return c, nil
				}
			}
			return nil, errors.New("webhook connection failed")
		},
	}
}

func newNotifier(target, additional, private string, m *Metrics) (*Notifier, error) {
	n := &Notifier{metrics: m, queue: make(chan Event, 32), firewallQueue: make(chan firewallDelivery, 32)}
	for _, address := range append([]string{target}, strings.Split(additional, ",")...) {
		address = strings.TrimSpace(address)
		if address == "" || contains(n.targets, address) {
			continue
		}
		u, err := url.Parse(address)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(address) > 2048 {
			return nil, errors.New("webhooks require HTTPS destinations without user information or fragments")
		}
		n.targets = append(n.targets, address)
		if len(n.targets) > 4 {
			return nil, errors.New("configure at most four webhook destinations")
		}
	}
	if len(n.targets) == 0 {
		return n, nil
	}
	var err error
	var allow netip.Addr
	if private != "" {
		allow, err = netip.ParseAddr(private)
		if err != nil || !allow.Unmap().IsPrivate() {
			return nil, errors.New("webhook private destination must be one private IP address")
		}
		allow = allow.Unmap()
	}
	n.client = &http.Client{Timeout: 4 * time.Second, Transport: webhookTransport(allow), CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	return n, nil
}

func (n *Notifier) enqueue(e Event) {
	if len(n.targets) == 0 {
		return
	}
	select {
	case n.queue <- e:
	default:
		n.metrics.DroppedNotifications.Add(1)
	}
}

func (n *Notifier) send(ctx context.Context, target string, e Event, test bool) error {
	kind := "security"
	if strings.HasPrefix(e.Rule, "watch:") {
		kind = "watchlist"
	}
	if test {
		kind = "test"
	}
	// Deliberately omit request targets, headers, agents, and credentials.
	payload, err := json.Marshal(map[string]any{"version": 1, "type": kind, "id": e.ID, "source_ip": e.IP, "service": e.Service, "rule": e.Rule, "severity": e.Severity, "detected_at": e.DetectedAt, "first_seen": e.First, "last_seen": e.Last, "occurrences": e.Occurrences, "request_id": e.Evidence})
	if err != nil {
		return err
	}
	return n.sendPayload(ctx, target, payload)
}

func (n *Notifier) sendPayload(ctx context.Context, target string, payload []byte) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return errors.New("invalid webhook request")
	}
	r.Header.Set("Content-Type", "application/json")
	res, err := n.client.Do(r)
	if err != nil {
		return errors.New("webhook delivery failed")
	}
	defer res.Body.Close()
	_, _ = io.CopyN(io.Discard, res.Body, 4096)
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return errors.New("webhook rejected delivery")
	}
	return nil
}

func (n *Notifier) test(ctx context.Context, event Event) error {
	if len(n.targets) == 0 {
		return errors.New("configure a webhook URL at deployment")
	}
	results := make(chan error, len(n.targets))
	for _, target := range n.targets {
		go func() { results <- n.send(ctx, target, event, true) }()
	}
	var first error
	for range n.targets {
		select {
		case <-ctx.Done():
			return errors.New("webhook test timed out")
		case err := <-results:
			if first == nil {
				first = err
			}
		}
	}
	return first
}

func (n *Notifier) run(ctx context.Context) {
	pace := time.NewTicker(2 * time.Second)
	defer pace.Stop()
	for {
		var deliver func(string) error
		select {
		case <-ctx.Done():
			return
		case event := <-n.queue:
			deliver = func(target string) error { return n.send(ctx, target, event, false) }
		case event := <-n.firewallQueue:
			payload, _ := json.Marshal(event)
			deliver = func(target string) error { return n.sendPayload(ctx, target, payload) }
		}
		for _, target := range n.targets {
			for range 3 {
				select {
				case <-ctx.Done():
					return
				case <-pace.C:
				}
				if deliver(target) == nil {
					break
				}
			}
		}
	}
}
