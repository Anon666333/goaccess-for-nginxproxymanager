package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const cloudflareURL = "https://api.cloudflare.com/client/v4"

var cloudflareID = regexp.MustCompile("^[0-9a-f]{32}$")

type firewallScope struct {
	Kind, ID, Name, Account string
}

func (s firewallScope) valid() bool {
	return (s.Kind == "accounts" || s.Kind == "zones") && cloudflareID.MatchString(s.ID)
}

func (s firewallScope) path() string {
	return "/" + s.Kind + "/" + s.ID + "/firewall/access_rules/rules"
}

type cfRule struct {
	ID, Mode, Notes string
	Created         string `json:"created_on"`
	Configuration   struct {
		Target string `json:"target"`
		Value  string `json:"value"`
	}
	Scope struct {
		ID, Type string
	}
}

type cfPage struct {
	TotalPages int `json:"total_pages"`
	Count      int `json:"count"`
	PerPage    int `json:"per_page"`
	TotalCount int `json:"total_count"`
}

type providerError struct {
	Status   int
	Provider string
}

func (e providerError) Error() string {
	return fmt.Sprintf("%s rejected the request (HTTP %d)", e.Provider, e.Status)
}

type cloudflare struct {
	base string
	http *http.Client
	// Called only by the serialized firewall service.
	retryAt time.Time
}

func providerClient() *http.Client {
	return &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func providerRetry(header http.Header, now time.Time) time.Time {
	wait := now.Add(time.Minute)
	if seconds, err := strconv.Atoi(header.Get("Retry-After")); err == nil && seconds > 0 && seconds <= 86400 {
		return now.Add(time.Duration(seconds) * time.Second)
	}
	if date, err := http.ParseTime(header.Get("Retry-After")); err == nil && date.After(now) {
		return date
	}
	return wait
}

func (c *cloudflare) call(ctx context.Context, token, method, path string, payload any, result any) (cfPage, error) {
	var page cfPage
	if time.Now().Before(c.retryAt) {
		return page, providerError{429, "Cloudflare"}
	}
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return page, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return page, errors.New("Invalid Cloudflare request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return page, errors.New("Cloudflare request did not complete")
	}
	defer res.Body.Close()
	if res.StatusCode == 429 {
		c.retryAt = providerRetry(res.Header, time.Now())
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return page, providerError{res.StatusCode, "Cloudflare"}
	}
	var envelope struct {
		Success    bool
		Result     json.RawMessage
		ResultInfo cfPage `json:"result_info"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&envelope); err != nil || !envelope.Success {
		return page, errors.New("Cloudflare did not confirm success")
	}
	if result != nil && (len(envelope.Result) == 0 || json.Unmarshal(envelope.Result, result) != nil) {
		return page, errors.New("Invalid Cloudflare result")
	}
	return envelope.ResultInfo, nil
}

func cfList[T any](ctx context.Context, c *cloudflare, token, path string) ([]T, error) {
	const size = 50
	all := []T{}
	for p := 1; p <= 100; p++ {
		var batch []T
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		info, err := c.call(ctx, token, http.MethodGet, fmt.Sprintf("%s%spage=%d&per_page=%d", path, sep, p, size), nil, &batch)
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if info.TotalPages == 0 && info.PerPage > 0 && info.TotalCount > 0 {
			info.TotalPages = (info.TotalCount + info.PerPage - 1) / info.PerPage
		}
		actualSize := size
		if info.PerPage > 0 {
			actualSize = info.PerPage
		}
		if (info.TotalPages > 0 && p >= info.TotalPages) || (info.TotalPages == 0 && len(batch) < actualSize) {
			return all, nil
		}
	}
	return nil, errors.New("Cloudflare result exceeded the synchronization limit")
}

func (c *cloudflare) discover(ctx context.Context, token string) ([]firewallScope, error) {
	type resource struct {
		ID, Name string
		Account  struct{ ID string }
	}
	accounts, accountErr := cfList[resource](ctx, c, token, "/accounts")
	zones, zoneErr := cfList[resource](ctx, c, token, "/zones")
	if accountErr != nil && zoneErr != nil {
		return nil, errors.Join(accountErr, zoneErr)
	}
	out := []firewallScope{}
	for _, a := range accounts {
		out = append(out, firewallScope{"accounts", a.ID, a.Name, a.ID})
	}
	for _, z := range zones {
		out = append(out, firewallScope{"zones", z.ID, z.Name, z.Account.ID})
	}
	return out, nil
}

func canonicalTarget(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	if prefix, err := netip.ParsePrefix(value); err == nil && !prefix.Addr().Is4In6() {
		return prefix.Masked(), nil
	}
	return netip.Prefix{}, errors.New("Enter a valid IPv4 address, IPv6 address or CIDR")
}

func targetValue(prefix netip.Prefix) (string, string, error) {
	ip := prefix.Addr()
	if prefix.Bits() == ip.BitLen() {
		if ip.Is4() {
			return "ip", ip.String(), nil
		}
		return "ip6", ip.String(), nil
	}
	if (ip.Is4() && (prefix.Bits() == 16 || prefix.Bits() == 24)) || (ip.Is6() && (prefix.Bits() == 32 || prefix.Bits() == 48 || prefix.Bits() == 64)) {
		return "ip_range", prefix.String(), nil
	}
	return "", "", errors.New("Cloudflare IP Access Rules support IPv4 /16 and /24 and IPv6 /32, /48 and /64")
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/3"), netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("3fff::/20"),
}
