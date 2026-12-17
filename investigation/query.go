package main

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func escapeDBPath(path string) string {
	u := url.URL{Path: path}
	return u.EscapedPath()
}

type Filters struct {
	exclusions    []netip.Prefix
	where, order  string
	args          []any
	limit, offset int
}

var requestFilters = [][2]string{
	{"service", "service"}, {"method", "method"}, {"country", "country"}, {"provider", "provider"},
	{"browser", "browser"}, {"os", "os"}, {"endpoint", "path"},
}

func filters(values url.Values) (Filters, error) {
	f := Filters{limit: 50, order: "time DESC,id DESC"}
	var parts []string
	add := func(expr string, args ...any) { parts = append(parts, expr); f.args = append(f.args, args...) }
	for k, v := range values {
		maxLength := 1024
		if k == "exclude" {
			maxLength = 2048
		}
		if len(k) > 32 || len(v) != 1 || len(v[0]) > maxLength {
			return f, errors.New("invalid filter")
		}
	}
	var err error
	f.exclusions, err = parseExclusions(values.Get("exclude"))
	if err != nil {
		return f, err
	}
	for _, item := range requestFilters {
		if v := values.Get(item[0]); v != "" && !((item[0] == "country" || item[0] == "provider") && v == "_unknown") {
			add(item[1]+"=?", v)
		}
	}
	for _, key := range []string{"device", "bot", "resource", "referrer", "referrer_host", "campaign", "campaign_source", "campaign_medium", "hour"} {
		if value := values.Get(key); value != "" {
			add(analyticsDimensions[key]+"=?", value)
		}
	}
	if values.Get("country") == "_unknown" {
		add("country=''")
	}
	if values.Get("provider") == "_unknown" {
		add("provider=''")
	}
	if values.Get("asn") == "_unknown" {
		add("asn=0")
	}
	if value := values.Get("flagged"); value != "" {
		if value != "true" {
			return f, errors.New("invalid flagged filter")
		}
		add("indicators NOT IN ('null','[]')")
	}
	for _, item := range [][2]string{{"agent", "agent"}, {"search", "target"}, {"target_search", "target"}} {
		if v := values.Get(item[0]); v != "" {
			add("instr(lower("+item[1]+"),lower(?))>0", v)
		}
	}
	if v := values.Get("severity"); v != "" {
		severity, err := strconv.Atoi(v)
		if err != nil || severity < 1 || severity > 3 {
			return f, errors.New("invalid severity")
		}
		add("EXISTS(SELECT 1 FROM events e JOIN json_each(requests.indicators) i ON e.rule=i.value WHERE e.ip=requests.ip AND e.service=requests.service AND e.severity=?)", severity)
	}
	if v := values.Get("indicator"); v != "" {
		add("EXISTS(SELECT 1 FROM json_each(indicators) WHERE value=?)", v)
	}
	if v := values.Get("watch"); v != "" {
		n, e := strconv.ParseInt(v, 10, 64)
		if e != nil || n < 1 {
			return f, errors.New("invalid watch ID")
		}
		add("id IN (SELECT request FROM matches WHERE watch=?)", n)
	}
	if v := values.Get("ip"); v != "" {
		ip, e := netip.ParseAddr(v)
		if e != nil || ip.Zone() != "" {
			return f, errors.New("invalid source IP")
		}
		add("ip=?", ip.Unmap().String())
	}
	if v := values.Get("cidr"); v != "" {
		p, e := netip.ParsePrefix(v)
		if e != nil || p.Addr().Is4In6() {
			return f, errors.New("invalid network range")
		}
		lo, hi := prefixRange(p)
		add("address BETWEEN ? AND ?", lo[:], hi[:])
		if p.Addr().Is6() {
			add("instr(ip,':')>0")
		}
	}
	if v := values.Get("internal"); v != "" {
		if v != "true" && v != "false" {
			return f, errors.New("invalid traffic classification")
		}
		add("internal=?", v == "true")
	}
	for _, n := range [][3]string{{"status", "status", "599"}, {"category", "status", "5"}, {"asn", "asn", "4294967295"}, {"id", "id", "9223372036854775807"}} {
		if v := values.Get(n[0]); v != "" && !(n[0] == "asn" && v == "_unknown") {
			value, e := strconv.ParseInt(v, 10, 64)
			max, _ := strconv.ParseInt(n[2], 10, 64)
			if e != nil || value < 1 || value > max || (n[0] == "status" && value < 100) {
				return f, errors.New("invalid " + n[0])
			}
			if n[0] == "category" {
				add("status BETWEEN ? AND ?", value*100, value*100+99)
			} else {
				add(n[1]+"=?", value)
			}
		}
	}
	if v := values.Get("after"); v != "" {
		n, e := strconv.ParseInt(v, 10, 64)
		if e != nil || n < 0 {
			return f, errors.New("invalid stream cursor")
		}
		add("id>?", n)
	}
	for _, item := range [][2]string{{"from", "time>=?"}, {"to", "time<=?"}} {
		if v := values.Get(item[0]); v != "" {
			t, e := time.Parse(time.RFC3339, v)
			if e != nil {
				return f, errors.New("time must use RFC3339")
			}
			second := t.Unix()
			if item[0] == "from" && t.Nanosecond() != 0 {
				second++
			}
			add(item[1], second)
		}
	}
	if from, to := values.Get("from"), values.Get("to"); from != "" && to != "" {
		a, _ := time.Parse(time.RFC3339, from)
		b, _ := time.Parse(time.RFC3339, to)
		if a.After(b) {
			return f, errors.New("time range is reversed")
		}
	}
	switch values.Get("sort") {
	case "", "newest":
	case "oldest":
		f.order = "time ASC,id ASC"
	case "size":
		f.order = "size DESC,id DESC"
	case "status":
		f.order = "status DESC,id DESC"
	case "stream":
		f.order = "id ASC"
	default:
		return f, errors.New("unknown sort order")
	}
	for key, spec := range map[string]struct {
		p        *int
		min, max int
	}{"limit": {&f.limit, 1, 500}, "offset": {&f.offset, 0, 100000}} {
		if v := values.Get(key); v != "" {
			n, e := strconv.Atoi(v)
			if e != nil || n < spec.min || n > spec.max {
				return f, errors.New("invalid " + key)
			}
			*spec.p = n
		}
	}
	if len(parts) > 0 {
		f.where = " WHERE " + strings.Join(parts, " AND ")
	}
	return f, nil
}

func prefixRange(prefix netip.Prefix) ([16]byte, [16]byte) {
	lo := prefix.Masked().Addr().As16()
	hi := lo
	bits := prefix.Bits()
	if prefix.Addr().Is4() {
		bits += 96
	}
	for i := bits; i < 128; i++ {
		hi[i/8] |= 1 << (7 - (i % 8))
	}
	return lo, hi
}

func requestRows(ctx context.Context, db queryer, f Filters, limit int) (*sql.Rows, error) {
	args := append(append([]any{}, f.args...), limit, f.offset)
	return db.QueryContext(ctx, "SELECT "+requestColumns+" FROM requests"+f.where+" ORDER BY "+f.order+" LIMIT ? OFFSET ?", args...)
}

type Profile struct {
	WatchlistMatches                                                                               int64
	Key                                                                                            string
	First, Last, Requests, Success, Failed, Bytes, Visitors, Services, Endpoints, Active, Internal int64
	Location                                                                                       *Request
	Groups                                                                                         map[string][]Group
	Events                                                                                         []Event
}

type Group struct {
	Key   string
	Count int64
}

func breakdownColumn(field, kind string) (string, bool) {
	for _, entry := range [][3]string{
		{"ip", "services", "service"}, {"ip", "endpoints", "path"}, {"ip", "browsers", "browser"},
		{"ip", "systems", "os"}, {"ip", "agents", "agent"},
		{"service", "visitors", "ip"}, {"service", "endpoints", "path"},
	} {
		if field == entry[0] && kind == entry[1] {
			return entry[2], true
		}
	}
	return "", false
}

func groupRows(ctx context.Context, db queryer, expression, where, order string, args []any, limit, offset int) ([]Group, error) {
	rows, err := db.QueryContext(ctx, "SELECT CAST("+expression+" AS TEXT) AS key,count(*) AS count FROM requests"+where+" GROUP BY 1 ORDER BY "+order+" LIMIT ? OFFSET ?", append(append([]any{}, args...), limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Group{}
	for rows.Next() {
		var item Group
		if err = rows.Scan(&item.Key, &item.Count); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func profile(ctx context.Context, s *Store, field, key string) (Profile, error) {
	f := Filters{}
	if field != "" {
		f = withCondition(f, field+"=?", key)
	}
	return filteredProfile(ctx, s, field, key, f)
}

func filteredProfile(ctx context.Context, s *Store, field, key string, f Filters) (Profile, error) {
	p := Profile{Key: key, Groups: map[string][]Group{}}
	selected := f.forRequests()
	args, where := selected.args, selected.where
	err := s.reader.QueryRowContext(ctx, "SELECT coalesce(min(time),0),coalesce(max(time),0),count(*),count(*) FILTER(WHERE status BETWEEN 200 AND 399),count(*) FILTER(WHERE status>=400),coalesce(sum(size),0),count(DISTINCT ip),count(DISTINCT service),count(DISTINCT path),count(DISTINCT ip) FILTER(WHERE time>=?),count(*) FILTER(WHERE internal) FROM requests"+where,
		append([]any{time.Now().Add(-time.Duration(s.settingsNow().ActiveMinutes) * time.Minute).Unix()}, args...)...).
		Scan(&p.First, &p.Last, &p.Requests, &p.Success, &p.Failed, &p.Bytes, &p.Visitors, &p.Services, &p.Endpoints, &p.Active, &p.Internal)
	if err != nil {
		return p, err
	}
	if field != "" && p.Requests != 0 {
		err = s.reader.QueryRowContext(ctx, "SELECT count(*) FROM requests"+where+" AND EXISTS(SELECT 1 FROM matches WHERE request=requests.id)", args...).Scan(&p.WatchlistMatches)
		if err != nil {
			return p, err
		}
	}
	if field == "ip" && p.Requests != 0 {
		r, e := scanRequest(s.reader.QueryRowContext(ctx, "SELECT "+requestColumns+" FROM requests"+where+" ORDER BY time DESC,id DESC LIMIT 1", args...))
		if e != nil {
			return p, e
		}
		p.Location = &r
	}
	groups := [][2]string{{"statuses", "status"}, {"timeline", "(time/3600)*3600"}}
	switch field {
	case "ip":
		groups = append(groups, [2]string{"services", "service"}, [2]string{"endpoints", "path"}, [2]string{"browsers", "browser"}, [2]string{"systems", "os"}, [2]string{"agents", "agent"})
	case "service":
		groups = append(groups, [2]string{"visitors", "ip"}, [2]string{"endpoints", "path"})
	default:
		groups = append(groups, [2]string{"services", "service"}, [2]string{"countries", "country"})
	}
	for _, group := range groups {
		order := "count DESC,key ASC"
		if group[0] == "timeline" {
			order = "CAST(key AS INTEGER) DESC"
		}
		list, e := groupRows(ctx, s.reader, group[1], where, order, args, 24, 0)
		if e != nil {
			return p, e
		}
		p.Groups[group[0]] = list
	}
	ef := Filters{}
	if field != "" {
		ef = withCondition(ef, field+"=?", key)
	}
	if f.where != ef.where {
		ef = withCondition(ef, "evidence IN (SELECT id FROM requests"+selected.where+")", selected.args...)
	}
	ef = excludeTargets(ef, "ip", f.exclusions)
	p.Events, err = listEvents(ctx, s.reader, ef.where, ef.args, 10, 0)
	return p, err
}

func listEvents(ctx context.Context, db queryer, where string, args []any, limit, offset int) ([]Event, error) {
	rows, err := db.QueryContext(ctx, "SELECT "+eventColumns+" FROM events"+where+" ORDER BY last DESC,id DESC LIMIT ? OFFSET ?", append(append([]any{}, args...), limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []Event{}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}
