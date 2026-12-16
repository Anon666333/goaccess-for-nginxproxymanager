package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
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

var deniedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fd00:ec2::254/128"), netip.MustParsePrefix("168.63.129.16/32"),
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

type webhookDestination struct {
	ID                                 string
	Name                               string
	Enabled                            bool
	Events                             []string
	Severity, Attempts, BackoffSeconds int
	ApprovedHost, PrivateCIDR          string
	AllowHTTP                          bool
	HeadersSet, Signed                 bool
	Origin                             string
	LastSuccess, LastFailure           int64
}

type webhookSecrets struct {
	URL     string
	Headers map[string]string
	Signing string
}

type webhookInput struct {
	webhookDestination
	webhookSecrets
	ClearHeaders, ClearSigning bool
}

var prohibitedHeaders = map[string]bool{
	"Host": true, "Connection": true, "Content-Length": true, "Transfer-Encoding": true, "Upgrade": true, "Cookie": true,
	"Trailer": true, "Te": true, "Expect": true, "Content-Type": true, "User-Agent": true, "Keep-Alive": true,
	"X-Goaccess-Event-Id": true, "X-Goaccess-Signature": true,
}

func validWebhook(in webhookInput, legacy bool) (*url.URL, error) {
	u, err := url.Parse(in.URL)
	if err != nil || len(in.URL) > 2048 || u.Hostname() == "" || u.Opaque != "" || u.User != nil || u.Fragment != "" || (!legacy && u.RawQuery != "") {
		return nil, errors.New("use an HTTP or HTTPS URL without credentials, a query, or a fragment")
	}
	host := strings.ToLower(u.Hostname())
	if contains([]string{"metadata.google.internal", "instance-data", "metadata", "instance-data.ec2.internal"}, host) {
		return nil, errors.New("prohibited webhook hostname")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".") || strings.Contains(host, "%") || !hostname.MatchString(host) {
		if ip, e := netip.ParseAddr(host); e != nil || ip.Zone() != "" {
			return nil, errors.New("invalid webhook hostname")
		}
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		if !webhookIP(ip, ip.Unmap()) || (ip.Unmap().IsPrivate() && in.ApprovedHost != host && !legacy) {
			return nil, errors.New("prohibited webhook address")
		}
	}
	if in.ApprovedHost != "" && in.ApprovedHost != host && !legacy {
		return nil, errors.New("approved hostname must match the destination exactly")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && in.AllowHTTP && in.ApprovedHost == host) {
		return nil, errors.New("HTTP requires an explicitly approved local host")
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("invalid destination port")
	}
	if port := u.Port(); port != "" {
		p, e := strconv.Atoi(port)
		if e != nil || p < 1 || p > 65535 || (!legacy && p != 80 && p != 443 && p < 1024) {
			return nil, errors.New("use port 80, 443, or an application port from 1024 to 65535")
		}
	}
	if in.PrivateCIDR != "" {
		p, e := netip.ParsePrefix(in.PrivateCIDR)
		minBits := 7
		if e == nil && p.Addr().Is4() {
			minBits = 8
			if netip.MustParsePrefix("172.16.0.0/12").Contains(p.Masked().Addr()) {
				minBits = 12
			}
			if netip.MustParsePrefix("192.168.0.0/16").Contains(p.Masked().Addr()) {
				minBits = 16
			}
		}
		if e != nil || p.Addr().Is4In6() || !p.Masked().Addr().IsPrivate() || p.Bits() < minBits || in.ApprovedHost == "" {
			return nil, errors.New("provide an approved hostname and a private network CIDR")
		}
	}
	if len(in.Name) < 1 || len(in.Name) > 100 || in.Attempts < 1 || in.Attempts > 10 || in.BackoffSeconds < 2 || in.BackoffSeconds > 600 ||
		in.Severity < 1 || in.Severity > 3 || len(in.Events) > len(webhookKinds) || len(in.Headers) > 12 || len(in.Signing) > 256 {
		return nil, errors.New("invalid webhook name, event filters, credentials, or retry settings")
	}
	for _, kind := range in.Events {
		if !contains(webhookKinds, kind) {
			return nil, errors.New("unknown webhook event")
		}
	}
	for key, value := range in.Headers {
		canonical := http.CanonicalHeaderKey(key)
		if !validWebhookHeader(key) || len(key) > 64 || len(value) > 1024 || canonical == "" || prohibitedHeaders[canonical] ||
			strings.HasPrefix(canonical, "Proxy-") || strings.HasPrefix(canonical, "X-Investigation-") ||
			strings.ContainsAny(key, " \r\n\t:") || clean(value, len(value)) != value {
			return nil, errors.New("invalid or reserved webhook header")
		}
	}
	return u, nil
}

type webhookResolver func(context.Context, string, string) ([]netip.Addr, error)

func validWebhookHeader(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.ContainsRune("!#$%&'*+-.^_|~", c)) {
			return false
		}
	}
	return true
}

func webhookAddresses(ctx context.Context, resolve webhookResolver, u *url.URL, d webhookDestination) ([]netip.Addr, error) {
	host := strings.ToLower(u.Hostname())
	addresses, err := resolve(ctx, "ip", host)
	if err != nil || len(addresses) == 0 || len(addresses) > 16 {
		return nil, errors.New("destination DNS lookup failed")
	}
	cidr, _ := netip.ParsePrefix(d.PrivateCIDR)
	for i, ip := range addresses {
		ip = ip.Unmap()
		allow := netip.Addr{}
		if (d.ApprovedHost == host || d.ApprovedHost == "*legacy*") && (d.PrivateCIDR == "" || cidr.Contains(ip)) {
			allow = ip
		}
		if !webhookIP(ip, allow) || (!ip.IsPrivate() && (u.Scheme == "http" || (d.ApprovedHost != "" && d.ApprovedHost != "*legacy*"))) {
			return nil, errors.New("destination resolved outside its approved network")
		}
		addresses[i] = ip
	}
	return addresses, nil
}

func webhookClient(u *url.URL, d webhookDestination) *http.Client {
	transport := &http.Transport{
		DisableKeepAlives: true, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 3 * time.Second, MaxResponseHeaderBytes: 8192,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || !strings.EqualFold(host, u.Hostname()) {
				return nil, errors.New("unexpected webhook destination")
			}
			ips, err := webhookAddresses(ctx, net.DefaultResolver.LookupNetIP, u, d)
			if err != nil {
				return nil, err
			}
			dial := net.Dialer{Timeout: 2 * time.Second}
			for _, ip := range ips {
				if conn, e := dial.DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); e == nil {
					return conn, nil
				}
			}
			return nil, errors.New("destination connection failed")
		},
	}
	return &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func sendWebhook(ctx context.Context, client *http.Client, s webhookSecrets, eventID string, payload []byte) (int, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(payload))
	if err != nil {
		return 0, errors.New("could not create webhook request")
	}
	for k, v := range s.Headers {
		r.Header.Set(k, v)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-GoAccess-Event-ID", eventID)
	if s.Signing != "" {
		mac := hmac.New(sha256.New, []byte(s.Signing))
		mac.Write(payload)
		r.Header.Set("X-GoAccess-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	res, err := client.Do(r)
	if err != nil {
		return 0, errors.New("destination connection, TLS, or timeout failure")
	}
	res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return res.StatusCode, fmt.Errorf("destination returned HTTP %d", res.StatusCode)
	}
	return res.StatusCode, nil
}

func securityWebhook(e Event, test bool) (string, map[string]any) {
	kind := "security"
	if strings.HasPrefix(e.Rule, "watch:") {
		kind = "watchlist"
	}
	if test {
		kind = "test"
	}
	return kind, map[string]any{"version": 1, "type": kind, "id": e.ID, "source_ip": e.IP, "service": e.Service, "rule": e.Rule,
		"severity": e.Severity, "detected_at": e.DetectedAt, "first_seen": e.First, "last_seen": e.Last, "occurrences": e.Occurrences, "request_id": e.Evidence}
}

func deliveryJSON(payload any, eventID string) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	var data map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err = dec.Decode(&data); err != nil {
		return "", err
	}
	data["event_id"] = eventID
	final, err := json.Marshal(data)
	return string(final), err
}
