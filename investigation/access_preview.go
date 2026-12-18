package main

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

type previewLocation struct {
	Continent struct {
		Code string `maxminddb:"code"`
	} `maxminddb:"continent"`
	Regions []struct {
		Code string `maxminddb:"iso_code"`
	} `maxminddb:"subdivisions"`
}

type accessImpact struct {
	Expression                                                      string
	Scanned, Matches, Unique, Countries, Trusted, Webhooks, Unknown int
	Limited                                                         bool
	Examples                                                        []Request
}

func (f *firewall) accessPreview(ctx context.Context, cfg firewallConfig, in countryInput) (accessImpact, error) {
	var out accessImpact
	z, err := findScope(cfg, "zones", in.Zone)
	if err != nil {
		return out, err
	}
	rule, err := in.build(z)
	if err != nil {
		return out, err
	}
	out.Expression = rule.Expression
	var trusted, except []netip.Prefix
	for _, v := range in.ExceptIPs {
		p, _ := canonicalTarget(v)
		except = append(except, p)
	}
	t, err := f.db.reader.QueryContext(ctx, "SELECT target FROM firewall_trusted")
	if err != nil {
		return out, err
	}
	for t.Next() {
		var v string
		if err = t.Scan(&v); err != nil {
			t.Close()
			return out, err
		}
		if p, e := canonicalTarget(v); e == nil {
			trusted = append(trusted, p)
		}
	}
	t.Close()
	if err = t.Err(); err != nil {
		return out, err
	}
	const limit = 50000
	rows, err := f.db.reader.QueryContext(ctx, `SELECT time,ip,service,path,method,status,country,city,asn FROM requests
 WHERE time BETWEEN ? AND ? AND internal=0 AND (service=? OR service LIKE ?) ORDER BY time DESC,id DESC LIMIT ?`, time.Now().Add(-7*24*time.Hour).Unix(), time.Now().Unix(), strings.ToLower(z.Name), "%."+strings.ToLower(z.Name), limit+1)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	ips, visitors, countries := map[string]bool{}, map[string]bool{}, map[string]bool{}
	locations := map[string][2]string{}
	for rows.Next() {
		if out.Scanned == limit {
			out.Limited = true
			break
		}
		var r Request
		if err = rows.Scan(&r.Time, &r.IP, &r.Service, &r.Path, &r.Method, &r.Status, &r.Country, &r.City, &r.ASN); err != nil {
			return out, err
		}
		out.Scanned++
		ip, err := netip.ParseAddr(r.IP)
		if err != nil {
			continue
		}
		if !matchesHost(in.Hosts, r.Service) || len(in.Methods) > 0 && !slices.Contains(in.Methods, r.Method) || len(in.Paths) > 0 && !matchesPath(in.Paths, r.Path) || matchesPath(in.ExceptPaths, r.Path) || inNetworks(ip, except) || slices.Contains(in.ExceptCountries, r.Country) {
			continue
		}
		loc, ok := locations[r.IP]
		if !ok && (len(in.Regions) > 0 || len(in.Continents) > 0) && f.geo.city != nil {
			var geo previewLocation
			if f.geo.city.Lookup(ip).Decode(&geo) == nil {
				loc[0] = geo.Continent.Code
				if len(geo.Regions) > 0 {
					loc[1] = geo.Regions[0].Code
				}
			}
			locations[r.IP] = loc
		}
		local := r.Country == in.LocationCountry
		if (r.Country == "" && (len(in.Countries)+len(in.ExceptCountries) > 0 || in.LocationCountry != "")) || len(in.Continents) > 0 && loc[0] == "" || local && (len(in.Regions) > 0 && loc[1] == "" || len(in.Cities) > 0 && r.City == "") || len(in.ASNs) > 0 && r.ASN == 0 {
			out.Unknown++
		}
		match := slices.Contains(in.Countries, r.Country) || slices.Contains(in.Continents, loc[0]) || slices.Contains(in.ASNs, strconv.FormatUint(uint64(r.ASN), 10)) || local && (slices.Contains(in.Regions, loc[1]) || slices.Contains(in.Cities, r.City))
		if match == (in.Mode == "only") {
			continue
		}
		out.Matches++
		ips[r.IP] = true
		if r.Country != "" {
			countries[r.Country] = true
		}
		if inNetworks(ip, trusted) {
			visitors[r.IP] = true
		}
		if strings.Contains(strings.ToLower(r.Path), "webhook") {
			out.Webhooks++
		}
		if len(out.Examples) < 25 {
			out.Examples = append(out.Examples, r)
		}
	}
	out.Unique = len(ips)
	out.Trusted = len(visitors)
	out.Countries = len(countries)
	return out, rows.Err()
}
