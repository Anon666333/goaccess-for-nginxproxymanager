package main

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var safePath = regexp.MustCompile("^/[A-Za-z0-9._~%/+:@=-]*$")

func (in countryInput) build(zone firewallScope) (countryRule, error) {
	var rule countryRule
	if in.Action == "" {
		in.Action = "block"
	}
	if !slices.Contains([]string{"block", "managed_challenge", "challenge"}, in.Action) || (in.Mode != "block" && in.Mode != "only") {
		return rule, errors.New("Choose a supported action and match mode")
	}
	if in.WholeZone != (len(in.Hosts) == 0) {
		return rule, errors.New("Specify hostnames or explicitly select the entire zone")
	}
	var filters, targets, hosts, paths, excluded []string
	for _, list := range [][]string{in.Countries, in.Continents, in.ExceptCountries, in.Hosts, in.Methods, in.Paths, in.ExceptPaths, in.ASNs, in.ExceptIPs, in.Regions, in.Cities} {
		slices.Sort(list)
		for i, v := range list {
			if v == "" || (i > 0 && list[i-1] == v) {
				return rule, errors.New("Remove empty or repeated entries")
			}
		}
	}
	for _, h := range in.Hosts {
		name := strings.ToLower(zone.Name)
		host := strings.TrimPrefix(h, "*.")
		if len(h) > 253 || (host != name && !strings.HasSuffix(host, "."+name)) {
			return rule, errors.New("Enter hostnames within " + zone.Name)
		}
		for _, label := range strings.Split(host, ".") {
			if !dnsLabel.MatchString(label) {
				return rule, errors.New("Only a leading *. wildcard is supported")
			}
		}
		if host != h {
			hosts = append(hosts, fmt.Sprintf("ends_with(http.host, %q)", "."+host))
		} else {
			hosts = append(hosts, fmt.Sprintf("http.host eq %q", h))
		}
	}
	group := func(v []string) string { return "(" + strings.Join(v, " or ") + ")" }
	if len(hosts) > 0 {
		if !strings.Contains(strings.Join(in.Hosts, ""), "*") {
			filters = append(filters, "(http.host in "+wafSet(in.Hosts)+")")
		} else {
			filters = append(filters, group(hosts))
		}
	}
	for _, v := range in.Methods {
		if !slices.Contains(strings.Fields("GET POST PUT PATCH DELETE HEAD OPTIONS PROPFIND REPORT MOVE COPY MKCOL LOCK UNLOCK"), v) {
			return rule, errors.New("Unsupported HTTP method")
		}
	}
	if len(in.Methods) > 0 {
		filters = append(filters, "(http.request.method in "+wafSet(in.Methods)+")")
	}
	for i, list := range [][]string{in.Paths, in.ExceptPaths} {
		for _, p := range list {
			val := strings.TrimSuffix(p, "*")
			if !safePath.MatchString(val) {
				return rule, errors.New("Use paths starting with / and an optional trailing * for prefixes. Omit query strings")
			}
			term := fmt.Sprintf("http.request.uri.path eq %q", val)
			if val != p {
				term = fmt.Sprintf("starts_with(http.request.uri.path, %q)", val)
			}
			if i == 0 {
				paths = append(paths, term)
			} else {
				excluded = append(excluded, term)
			}
		}
	}
	if len(paths) > 0 {
		filters = append(filters, group(paths))
	}
	if len(excluded) > 0 {
		filters = append(filters, "not "+group(excluded))
	}
	for _, v := range in.Continents {
		if !slices.Contains(strings.Fields("AF AN AS EU NA OC SA"), v) {
			return rule, errors.New("Unknown continent")
		}
	}
	validCountry := func(v string) bool { return len(v) == 2 && strings.Contains(countryCodes, " "+v+" ") }
	for _, list := range [][]string{in.Countries, in.ExceptCountries} {
		for _, v := range list {
			if !validCountry(v) {
				return rule, errors.New("Unknown country code")
			}
		}
	}
	if len(in.Countries) > 0 {
		targets = append(targets, "ip.src.country in "+wafSet(in.Countries))
	}
	if len(in.Continents) > 0 {
		targets = append(targets, "ip.src.continent in "+wafSet(in.Continents))
	}
	if in.LocationCountry != "" && len(in.Regions)+len(in.Cities) == 0 {
		return rule, errors.New("Specify a region or city in the selected country")
	}
	if len(in.Regions)+len(in.Cities) > 0 {
		if !validCountry(in.LocationCountry) {
			return rule, errors.New("Select the country for the regions or cities")
		}
		var local []string
		for i, list := range [][]string{in.Regions, in.Cities} {
			for _, v := range list {
				if len(v) > 100 || strings.Contains(v, ",") || strings.ContainsAny(v, "\"\\{}\n\r\t") || strconv.Quote(v) != "\""+v+"\"" {
					return rule, errors.New("Invalid region or city")
				}
			}
			if len(list) > 0 {
				local = append(local, []string{"ip.src.region_code", "ip.src.city"}[i]+" in "+wafSet(list))
			}
		}
		targets = append(targets, fmt.Sprintf("(ip.src.country eq %q and %s)", in.LocationCountry, group(local)))
	}
	for _, v := range in.ASNs {
		n, e := strconv.ParseUint(v, 10, 32)
		if e != nil || n == 0 || strconv.FormatUint(n, 10) != v {
			return rule, errors.New("Use numeric ASNs without the AS prefix")
		}
	}
	if len(in.ASNs) > 0 {
		targets = append(targets, "ip.src.asnum in {"+strings.Join(in.ASNs, " ")+"}")
	}
	if len(targets) == 0 {
		return rule, errors.New("Add a location or network to match")
	}
	match := group(targets)
	if in.Mode == "only" {
		match = "not " + match
	}
	filters = append(filters, match)
	if len(in.ExceptCountries) > 0 {
		filters = append(filters, "not (ip.src.country in "+wafSet(in.ExceptCountries)+")")
	}
	for _, v := range in.ExceptIPs {
		p, e := canonicalTarget(v)
		if e != nil || p.Bits() == 0 || (v != p.String() && v != p.Addr().String()) {
			return rule, errors.New("Enter canonical IP addresses or CIDR networks with a nonzero prefix")
		}
	}
	if len(in.ExceptIPs) > 0 {
		filters = append(filters, "not (ip.src in {"+strings.Join(in.ExceptIPs, " ")+"})")
	}
	if in.VerifiedBots {
		filters = append(filters, "not cf.client.bot")
	}
	expr := strings.Join(filters, " and ")
	if len(expr) > 4096 {
		return rule, errors.New("Expression exceeds 4096 bytes. Split this rule")
	}
	return countryRule{Action: in.Action, Enabled: !in.Disabled, Description: countryDescription, Expression: expr, Ref: accessRef(expr, in.Action)}, nil
}

func accessRef(expr, action string) string {
	if action == "block" {
		return countryRef(expr)
	}
	return countryRef(action + ":" + expr)
}

// Decode only our canonical grammar. Rebuilding catches any unrecognized syntax.
var accessParts = regexp.MustCompile("(http.host|http.request.method|ip.src[.a-z_]*?) in \\{([^}]*)\\}|(http.host eq |ends_with\\(http.host, |http.request.uri.path eq |starts_with\\(http.request.uri.path, |ip.src.country eq )\"([^\"]*)\"")
var accessQuoted = regexp.MustCompile("\"([^\"]+)\"")

func (r countryRule) draft(z firewallScope) *countryInput {
	in := countryInput{Zone: z.ID, ID: r.ID, Ref: r.Ref, Action: r.Action, Disabled: !r.Enabled, Mode: "block", VerifiedBots: strings.HasSuffix(r.Expression, "not cf.client.bot")}
	firstLocation := true
	for _, idx := range accessParts.FindAllStringSubmatchIndex(r.Expression, -1) {
		m := accessParts.FindStringSubmatch(r.Expression[idx[0]:idx[1]])
		var vals []string
		for _, v := range accessQuoted.FindAllStringSubmatch(m[2], -1) {
			vals = append(vals, v[1])
		}
		first := firstLocation && strings.HasPrefix(m[1]+m[3], "ip.src.")
		if first {
			firstLocation = false
			before := r.Expression[:idx[0]]
			if strings.HasSuffix(before, "not (") || strings.HasSuffix(before, "not ((") {
				in.Mode = "only"
			}
		}
		switch m[1] + m[3] {
		case "http.host":
			in.Hosts = vals
		case "http.host eq ":
			in.Hosts = append(in.Hosts, m[4])
		case "ends_with(http.host, ":
			in.Hosts = append(in.Hosts, "*"+m[4])
		case "http.request.method":
			in.Methods = vals
		case "http.request.uri.path eq ", "starts_with(http.request.uri.path, ":
			p := m[4]
			if strings.HasPrefix(m[3], "starts_with") {
				p += "*"
			}
			before := r.Expression[:idx[0]]
			if strings.LastIndex(before, "not (") > strings.LastIndex(before, " and (") {
				in.ExceptPaths = append(in.ExceptPaths, p)
			} else {
				in.Paths = append(in.Paths, p)
			}
		case "ip.src.country":
			if !first {
				in.ExceptCountries = vals
			} else {
				in.Countries = vals
			}
		case "ip.src.country eq ":
			in.LocationCountry = m[4]
		case "ip.src.continent":
			in.Continents = vals
		case "ip.src.region_code":
			in.Regions = vals
		case "ip.src.city":
			in.Cities = vals
		case "ip.src.asnum":
			in.ASNs = strings.Fields(m[2])
		case "ip.src":
			in.ExceptIPs = strings.Fields(m[2])
		}
	}
	in.WholeZone = len(in.Hosts) == 0
	built, err := in.build(z)
	if err != nil || built.Expression != r.Expression {
		return nil
	}
	return &in
}

func matchesPath(paths []string, path string) bool {
	for _, p := range paths {
		if p == path || strings.HasSuffix(p, "*") && strings.HasPrefix(path, strings.TrimSuffix(p, "*")) {
			return true
		}
	}
	return false
}
func matchesHost(hosts []string, host string) bool {
	if len(hosts) == 0 {
		return true
	}
	for _, h := range hosts {
		if h == host || strings.HasPrefix(h, "*.") && strings.HasSuffix(host, h[1:]) {
			return true
		}
	}
	return false
}
func inNetworks(ip netip.Addr, nets []netip.Prefix) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
