package main

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/oschwald/maxminddb-golang/v2"
)

const maxLine = 32 << 10

// NPM access.log has separate upstream and final status fields, in that order.
var npmLine = regexp.MustCompile(`^\[([^\]]{1,48})\] - (?:-|[0-9]{3})(?:\s*[,:]\s*[0-9]{3})* ([0-9]{3}) - ([A-Z0-9!#$%&'*+.^_|~-]{1,24}) https? (\S{1,253}) "([^"]*)" \[Client ([^\]]{1,64})\] \[Length ([0-9]{1,18}|-)\] \[Gzip [^\]]*\] \[Sent-to ([^\]]*)\] "([^"]*)" "([^"]*)"$`)
var publicPath = regexp.MustCompile(`^/[A-Za-z0-9/_.~-]*$`)
var utmKeys = []string{"utm_campaign", "utm_source", "utm_medium"}
var campaignLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`)
var hostname = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.:-]*$`)

type Request struct {
	ID                                                               int64
	Time                                                             int64
	IP, Service, Path, Target, Method, Upstream                      string
	Status                                                           int
	Size                                                             int64
	Country, City, Provider, Browser, OS, Agent                      string
	ASN                                                              uint32
	Internal                                                         bool
	Indicators                                                       []string
	referrer, referrerHost, campaign, campaignSource, campaignMedium string
	SizeKnown                                                        *bool
}

func parseLine(line []byte, s Settings) (Request, netip.Addr, error) {
	bad := errors.New("invalid NPM access entry")
	var r Request
	m := npmLine.FindSubmatch(line)
	if m == nil || !utf8.Valid(line) {
		return r, netip.Addr{}, bad
	}
	t, err := time.Parse("02/Jan/2006:15:04:05 -0700", string(m[1]))
	if err != nil {
		return r, netip.Addr{}, bad
	}
	ip, err := netip.ParseAddr(string(m[6]))
	if err != nil || ip.Zone() != "" {
		return r, netip.Addr{}, bad
	}
	ip = ip.Unmap()
	host := strings.ToLower(strings.TrimSuffix(string(m[4]), "."))
	if !hostname.MatchString(host) {
		return r, ip, bad
	}
	r.Target = redactTarget(string(m[5]), s.QueryKeys)
	p, _, _ := strings.Cut(r.Target, "?")
	if unescaped, e := url.PathUnescape(p); e == nil {
		p = unescaped
	}
	r.Time, r.IP, r.Service, r.Path = t.Unix(), ip.String(), host, clean(p, 1024)
	r.Method, r.Upstream, r.Agent = string(m[3]), redactUpstream(string(m[8])), clean(string(m[9]), 768)
	r.Status, _ = strconv.Atoi(string(m[2]))
	if r.Status < 100 || r.Status > 599 {
		return r, ip, bad
	}
	sizeKnown := string(m[7]) != "-"
	r.SizeKnown = &sizeKnown
	r.Size, _ = strconv.ParseInt(string(m[7]), 10, 64)
	if r.Size > 1<<40 {
		return r, ip, bad
	}
	for _, prefix := range s.internal {
		if prefix.Contains(ip) {
			r.Internal = true
			break
		}
	}
	r.Browser, r.OS = userAgent(r.Agent)
	if s.ReferrerAnalytics {
		origin, host, path := referrerParts(string(m[10]))
		r.referrer, r.referrerHost = origin, host
		if origin != "" && path != "" && s.publicReferrers[origin+path] {
			r.referrer = origin + path
		}
	}
	if strings.Contains(r.Target, "?") {
		_, query, _ := strings.Cut(r.Target, "?")
		values, _ := url.ParseQuery(query)
		r.campaign, r.campaignSource, r.campaignMedium = values.Get("utm_campaign"), values.Get("utm_source"), values.Get("utm_medium")
	}
	return r, ip, nil
}

// Attribute an exact path only if the operator has listed that public URL.
func referrerParts(raw string) (string, string, string) {
	if len(raw) > 2048 {
		return "", "", ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return "", "", ""
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if len(host) > 253 || !hostname.MatchString(host) {
		return "", "", ""
	}
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		authority = net.JoinHostPort(host, port)
	}
	path := u.EscapedPath()
	if len(path) > 256 || !publicPath.MatchString(path) {
		path = ""
	}
	return u.Scheme + "://" + authority, host, path
}

func clean(value string, limit int) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, value)
	if len(value) > limit {
		value = strings.ToValidUTF8(value[:limit], "")
	}
	return value
}

// Query values are discarded unless the operator explicitly allowlists the key.
func redactTarget(target string, allowed []string) string {
	p, q, hasQuery := strings.Cut(target, "?")
	p, _, _ = strings.Cut(p, "#")
	// Absolute-form targets may contain credentials. Never retain authority.
	if u, e := url.Parse(p); e == nil && (u.IsAbs() || u.User != nil) {
		p = u.EscapedPath()
	}
	if !strings.HasPrefix(p, "/") && p != "*" {
		p = "/"
	}
	p = clean(p, 1024)
	if !hasQuery || len(allowed) == 0 || len(q) > 4096 {
		return p
	}
	values, e := url.ParseQuery(q)
	if e != nil {
		return p
	}
	selected := make(url.Values)
	for _, k := range allowed {
		if v, ok := values[k]; ok {
			if !contains(utmKeys, k) || campaignLabel.MatchString(v[0]) {
				selected.Set(k, clean(v[0], 64))
			}
		}
	}
	if len(selected) != 0 {
		return p + "?" + clean(selected.Encode(), 768)
	}
	return p
}

func redactUpstream(value string) string {
	// NPM normally emits an upstream host or address. Retain only its authority.
	if target, err := url.Parse(value); err == nil && target.Host != "" {
		value = target.Host
	}
	value = clean(value, 256)
	if strings.ContainsAny(value, "@/\\?# \t") {
		return ""
	}
	return value
}

func userAgent(agent string) (string, string) {
	browser, osName := "Other", "Other"
	for _, item := range [][2]string{{"Edg", "Edge"}, {"OPR/", "Opera"}, {"Firefox", "Firefox"}, {"FxiOS", "Firefox"}, {"Chrome", "Chrome"}, {"CriOS", "Chrome"}, {"Safari", "Safari"}, {"curl/", "curl"}} {
		if strings.Contains(agent, item[0]) {
			browser = item[1]
			break
		}
	}
	for _, item := range [][2]string{{"Android", "Android"}, {"iPhone", "iOS"}, {"iPad", "iOS"}, {"Windows", "Windows"}, {"Mac OS", "macOS"}, {"Linux", "Linux"}} {
		if strings.Contains(agent, item[0]) {
			osName = item[1]
			break
		}
	}
	return browser, osName
}

type Geo struct{ city, asn *maxminddb.Reader }

func (g Geo) enrich(r *Request, ip netip.Addr) {
	if r.Internal {
		return
	}
	if g.city != nil {
		var city struct {
			Country struct {
				Code string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
			City struct {
				Names map[string]string `maxminddb:"names"`
			} `maxminddb:"city"`
		}
		if g.city.Lookup(ip).Decode(&city) == nil {
			r.Country, r.City = city.Country.Code, city.City.Names["en"]
		}
	}
	if g.asn != nil {
		var asn struct {
			Number   uint32 `maxminddb:"autonomous_system_number"`
			Provider string `maxminddb:"autonomous_system_organization"`
		}
		if g.asn.Lookup(ip).Decode(&asn) == nil {
			r.ASN, r.Provider = asn.Number, asn.Provider
		}
	}
}
