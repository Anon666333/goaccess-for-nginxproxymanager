package main

import (
	"errors"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

type Settings struct {
	RetentionDays, DatabaseMiB, LiveSize, ActiveMinutes                                                           int
	WindowSeconds, CooldownSeconds, Unauthorized, Forbidden, Missing, BruteForce, Scan, Rate, Endpoints, Services int
	InternalCIDRs, QueryKeys, ReferrerURLs                                                                        []string
	ReferrerAnalytics, WebhookEnabled                                                                             bool
	WebhookSeverity                                                                                               int
	WebhookEvents                                                                                                 []string
	internal                                                                                                      []netip.Prefix
	publicReferrers                                                                                               map[string]bool
}

func defaults() Settings {
	return Settings{
		RetentionDays: 30, DatabaseMiB: 512, LiveSize: 100, ActiveMinutes: 15,
		WindowSeconds: 60, CooldownSeconds: 300, Unauthorized: 8, Forbidden: 12, Missing: 20,
		BruteForce: 8, Scan: 8, Rate: 180, Endpoints: 45, Services: 12,
		InternalCIDRs: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"},
		QueryKeys:     []string{}, ReferrerURLs: []string{}, WebhookSeverity: 2, WebhookEvents: []string{"security", "watchlist"},
	}
}

func (s *Settings) validate() error {
	for _, item := range [][3]int{{s.RetentionDays, 1, 365}, {s.DatabaseMiB, 32, 4096}, {s.LiveSize, 20, 500}, {s.ActiveMinutes, 1, 240},
		{s.WindowSeconds, 10, 600}, {s.CooldownSeconds, 30, 86400}, {s.WebhookSeverity, 1, 3},
		{s.Unauthorized, 0, 2000}, {s.Forbidden, 0, 2000}, {s.Missing, 0, 2000}, {s.BruteForce, 0, 2000}, {s.Scan, 0, 2000}, {s.Rate, 0, 2000}, {s.Endpoints, 0, 2000}, {s.Services, 0, 2000}} {
		if item[0] < item[1] || item[0] > item[2] {
			return errors.New("numeric setting out of range")
		}
	}
	if s.InternalCIDRs == nil {
		s.InternalCIDRs = []string{}
	}
	if s.QueryKeys == nil {
		s.QueryKeys = []string{}
	}
	if s.ReferrerURLs == nil {
		s.ReferrerURLs = []string{}
	}
	if s.WebhookEvents == nil {
		s.WebhookEvents = []string{}
	}
	if len(s.InternalCIDRs) > 64 || len(s.QueryKeys) > 24 || len(s.ReferrerURLs) > 64 || len(s.WebhookEvents) > len(webhookKinds) {
		return errors.New("too many entries")
	}
	s.internal = nil
	for _, value := range s.InternalCIDRs {
		p, err := netip.ParsePrefix(value)
		if err != nil || p.Addr().Is4In6() {
			return errors.New("invalid internal CIDR")
		}
		s.internal = append(s.internal, p.Masked())
	}
	for _, key := range s.QueryKeys {
		if key == "" || len(key) > 32 || strings.ContainsAny(key, "&=?# \\") {
			return errors.New("invalid query key")
		}
		k := strings.ToLower(key)
		for _, secret := range []string{"auth", "token", "secret", "password", "passwd", "key", "code", "signature", "session", "credential", "ticket"} {
			if strings.Contains(k, secret) {
				return errors.New("query key may contain credentials")
			}
		}
	}
	s.publicReferrers = make(map[string]bool, len(s.ReferrerURLs))
	for _, entry := range s.ReferrerURLs {
		origin, _, path := referrerParts(entry)
		if origin == "" || path == "" || entry != origin+path {
			return errors.New("referrer URL allowlist requires exact public HTTP(S) URLs without query strings or fragments")
		}
		s.publicReferrers[entry] = true
	}
	for _, kind := range s.WebhookEvents {
		if !contains(webhookKinds, kind) {
			return errors.New("unknown notification type")
		}
	}
	return nil
}

func env(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

func envNumber(key string, fallback, min, max int) int {
	n, err := strconv.Atoi(os.Getenv(key))
	if err != nil || n < min || n > max {
		return fallback
	}
	return n
}
