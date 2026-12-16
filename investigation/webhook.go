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

type Notifier struct {
	target  string
	client  *http.Client
	queue   chan Event
	metrics *Metrics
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

func newNotifier(target, private string, m *Metrics) (*Notifier, error) {
	n := &Notifier{metrics: m, queue: make(chan Event, 32)}
	if target == "" {
		return n, nil
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(target) > 2048 {
		return nil, errors.New("INVESTIGATION_WEBHOOK_URL must be an HTTPS destination without user information or fragment")
	}
	var allow netip.Addr
	if private != "" {
		allow, err = netip.ParseAddr(private)
		if err != nil || !allow.Unmap().IsPrivate() {
			return nil, errors.New("webhook private destination must be one private IP address")
		}
		allow = allow.Unmap()
	}
	n.target = target
	n.client = &http.Client{Timeout: 4 * time.Second, Transport: webhookTransport(allow), CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	return n, nil
}

func (n *Notifier) enqueue(e Event) {
	if n.target == "" {
		return
	}
	select {
	case n.queue <- e:
	default:
		n.metrics.DroppedNotifications.Add(1)
	}
}

func (n *Notifier) send(ctx context.Context, e Event, test bool) error {
	if n.target == "" {
		return errors.New("configure a webhook URL at deployment")
	}
	kind := "security"
	if strings.HasPrefix(e.Rule, "watch:") {
		kind = "watchlist"
	}
	if test {
		kind = "test"
	}
	// Deliberately omit request targets, headers, agents, and credentials.
	payload, err := json.Marshal(map[string]any{"version": 1, "type": kind, "id": e.ID, "source_ip": e.IP, "service": e.Service, "rule": e.Rule, "severity": e.Severity, "first_seen": e.First, "last_seen": e.Last, "occurrences": e.Occurrences, "request_id": e.Evidence})
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, n.target, bytes.NewReader(payload))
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

func (n *Notifier) run(ctx context.Context) {
	pace := time.NewTicker(2 * time.Second)
	defer pace.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-n.queue:
			for range 3 {
				select {
				case <-ctx.Done():
					return
				case <-pace.C:
				}
				if n.send(ctx, event, false) == nil {
					break
				}
			}
		}
	}
}
