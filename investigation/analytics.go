package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const analyticsSchema = `
ALTER TABLE requests ADD COLUMN referrer TEXT NOT NULL DEFAULT '';
ALTER TABLE requests ADD COLUMN referrer_host TEXT NOT NULL DEFAULT '';
ALTER TABLE requests ADD COLUMN campaign TEXT NOT NULL DEFAULT '';
ALTER TABLE requests ADD COLUMN campaign_source TEXT NOT NULL DEFAULT '';
ALTER TABLE requests ADD COLUMN campaign_medium TEXT NOT NULL DEFAULT '';
ALTER TABLE requests ADD COLUMN known_size INTEGER;
PRAGMA user_version=4;`

const botCase = `CASE WHEN agent='' OR agent='-' THEN 'Unknown'
	WHEN lower(agent) LIKE '%bot%' OR lower(agent) LIKE '%spider%' OR lower(agent) LIKE '%crawler%' THEN 'Likely bot'
	WHEN browser IN ('Chrome','Firefox','Safari','Edge','Opera') THEN 'Browser-like' ELSE 'Unknown' END`
const deviceCase = `CASE WHEN lower(agent) LIKE '%ipad%' OR lower(agent) LIKE '%tablet%' OR (os='Android' AND lower(agent) NOT LIKE '%mobile%') THEN 'Likely tablet'
	WHEN os IN ('Android','iOS') THEN 'Likely phone'
	WHEN os IN ('Windows','macOS','Linux') AND browser IN ('Chrome','Firefox','Safari','Edge','Opera') THEN 'Likely desktop' ELSE 'Unknown' END`
const staticCase = `CASE WHEN lower(path) GLOB '*.css' OR lower(path) GLOB '*.js' OR lower(path) GLOB '*.mjs'
	OR lower(path) GLOB '*.png' OR lower(path) GLOB '*.jpg' OR lower(path) GLOB '*.jpeg' OR lower(path) GLOB '*.gif'
	OR lower(path) GLOB '*.svg' OR lower(path) GLOB '*.ico' OR lower(path) GLOB '*.webp' OR lower(path) GLOB '*.avif'
	OR lower(path) GLOB '*.woff' OR lower(path) GLOB '*.woff2' OR lower(path) GLOB '*.ttf' THEN 'Static' ELSE 'Other' END`

var analyticsDimensions = map[string]string{
	"service": "service", "ip": "ip", "endpoint": "path", "method": "method", "status": "status",
	"country": "country", "provider": "provider", "asn": "asn", "browser": "browser", "os": "os",
	"device": deviceCase, "bot": botCase, "resource": staticCase, "referrer": "referrer", "referrer_host": "referrer_host",
	"campaign": "campaign", "campaign_source": "campaign_source", "campaign_medium": "campaign_medium", "hour": "strftime('%H',time,'unixepoch')",
}
var analyticsSections = map[string][]string{
	"overview":    {"timeline", "service", "status", "country"},
	"traffic":     {"timeline", "hour", "status", "method", "service", "endpoint", "resource"},
	"audience":    {"timeline", "browser", "os", "device", "bot", "country", "asn", "provider", "ip"},
	"acquisition": {"referrer_host", "referrer", "campaign", "campaign_source", "campaign_medium"},
	"activity":    {"timeline", "service", "ip", "endpoint", "method", "status", "country", "bot", "referrer_host"},
}

type AnalyticsTotals struct {
	Requests, Visitors, Bytes, Active, First, Last, UnknownSize int64
}

type AnalyticsGroup struct {
	Key                                             string
	Requests, Visitors, Bytes, Flagged, EventGroups int64
}

type AnalyticsReport struct {
	From, To, Interval, ActiveMinutes int64
	Totals                            AnalyticsTotals
	Previous                          *AnalyticsTotals
	Groups                            map[string][]AnalyticsGroup
	More                              bool
}

func analyticsTotals(ctx context.Context, db *sql.Tx, f Filters, activeSince, activeUntil int64) (AnalyticsTotals, error) {
	var t AnalyticsTotals
	err := db.QueryRowContext(ctx, `SELECT count(*),count(DISTINCT ip),coalesce(sum(size),0),
		count(DISTINCT ip) FILTER(WHERE time BETWEEN ? AND ?),coalesce(min(time),0),coalesce(max(time),0),count(*) FILTER(WHERE known_size=0 OR (known_size IS NULL AND size=0)) FROM requests`+f.where,
		append([]any{activeSince, activeUntil}, f.args...)...).Scan(&t.Requests, &t.Visitors, &t.Bytes, &t.Active, &t.First, &t.Last, &t.UnknownSize)
	return t, err
}

func analyticsGroup(ctx context.Context, db queryer, f Filters, expression, order string, limit, offset int) ([]AnalyticsGroup, error) {
	rows, err := db.QueryContext(ctx, `SELECT CAST(`+expression+` AS TEXT) AS key,count(*) AS requests,
		count(DISTINCT ip) AS visitors,coalesce(sum(size),0) AS bytes,
		count(*) FILTER(WHERE indicators NOT IN ('null','[]')) AS flagged FROM requests`+f.where+
		" GROUP BY 1 ORDER BY "+order+" LIMIT ? OFFSET ?", append(append([]any{}, f.args...), limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []AnalyticsGroup{}
	for rows.Next() {
		var g AnalyticsGroup
		if err := rows.Scan(&g.Key, &g.Requests, &g.Visitors, &g.Bytes, &g.Flagged); err != nil {
			return nil, err
		}
		items = append(items, g)
	}
	return items, rows.Err()
}

func analyticsRange(v url.Values, now time.Time) (int64, int64, int64, error) {
	to := now.Unix()
	if t, err := time.Parse(time.RFC3339, v.Get("to")); err == nil {
		to = t.Unix()
	}
	from := to - 7*86400 + 1
	if t, err := time.Parse(time.RFC3339, v.Get("from")); err == nil {
		from = t.Unix()
		if t.Nanosecond() != 0 {
			from++
		}
	}
	interval := int64(86400)
	switch v.Get("interval") {
	case "":
		if to-from < 3*86400 {
			interval = 3600
		}
	case "15m":
		interval = 900
	case "1h":
		interval = 3600
	case "1d":
	case "1w":
		interval = 604800
	default:
		return 0, 0, 0, errors.New("unknown chart interval")
	}
	if from < 0 || from > to || to/interval-from/interval >= 400 {
		return 0, 0, 0, errors.New("choose a valid range with at most 400 chart intervals")
	}
	return from, to, interval, nil
}

func (s *Server) analytics(w http.ResponseWriter, r *http.Request, v url.Values) {
	ctx := r.Context()
	now := time.Now().UTC()
	from, to, interval, err := analyticsRange(v, now)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	section, dimension := v.Get("section"), v.Get("dimension")
	if section == "" {
		section = "overview"
	}
	dimensions, ok := analyticsSections[section]
	if dimension != "" {
		_, ok = analyticsDimensions[dimension]
		ok = ok || dimension == "timeline"
		dimensions = []string{dimension}
	}
	if !ok {
		fail(w, 400, "unknown analytics section or dimension")
		return
	}
	v.Set("from", time.Unix(from, 0).UTC().Format(time.RFC3339))
	v.Set("to", time.Unix(to, 0).UTC().Format(time.RFC3339))
	f, err := filters(v)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	f, err = s.firewallRequestFilter(ctx, f, v)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	f = f.forRequests()
	var previousFilters Filters
	previousStart := from - (to - from + 1)
	if section == "overview" && dimension == "" && previousStart >= 0 {
		old := make(url.Values, len(v))
		for key, values := range v {
			old[key] = values
		}
		old.Set("from", time.Unix(previousStart, 0).UTC().Format(time.RFC3339))
		old.Set("to", time.Unix(from-1, 0).UTC().Format(time.RFC3339))
		previousFilters, _ = filters(old)
		previousFilters, err = s.firewallRequestFilter(ctx, previousFilters, old)
		previousFilters = previousFilters.forRequests()
		if err != nil {
			dbError(w, err)
			return
		}
	}
	minutes := int64(s.db.settingsNow().ActiveMinutes)
	report := AnalyticsReport{From: from, To: to, Interval: interval, ActiveMinutes: minutes, Groups: make(map[string][]AnalyticsGroup)}
	tx, err := s.db.reader.BeginTx(ctx, nil)
	if err != nil {
		dbError(w, err)
		return
	}
	defer tx.Rollback()
	report.Totals, err = analyticsTotals(ctx, tx, f, now.Unix()-minutes*60, now.Unix())
	if err != nil {
		dbError(w, err)
		return
	}
	if section == "overview" && dimension == "" {
		var first int64
		if err := tx.QueryRowContext(ctx, "SELECT coalesce(min(time),0) FROM requests").Scan(&first); err != nil {
			dbError(w, err)
			return
		}
		if first > 0 && first <= previousStart {
			total, err := analyticsTotals(ctx, tx, previousFilters, 0, 0)
			if err != nil {
				dbError(w, err)
				return
			}
			if err != nil {
				dbError(w, err)
				return
			}
			report.Previous = &total
		}
	}
	for _, key := range dimensions {
		expression, order, limit, offset := analyticsDimensions[key], "requests DESC,key ASC", 12, 0
		switch key {
		case "timeline":
			bucket := strconv.FormatInt(interval, 10)
			expression, order, limit = "(time/"+bucket+")*"+bucket, "CAST(key AS INTEGER) ASC", 400
		case "country":
			limit = 300
		case "hour":
			limit, order = 24, "key ASC"
		case "status":
			limit = 500

		}
		g := f
		if contains(analyticsSections["acquisition"], key) {
			g = withCondition(f, expression+"<>''")
		}
		if dimension != "" && dimension != "timeline" {
			limit, offset = f.limit, f.offset
			switch v.Get("metric") {
			case "bytes", "visitors", "flagged":
				order = v.Get("metric") + " DESC,key ASC"
			}
		}
		items, err := analyticsGroup(ctx, tx, g, expression, order, limit+1, offset)
		if err != nil {
			dbError(w, err)
			return
		}
		if len(items) > limit {
			items = items[:limit]
			report.More = true
		}
		if key == "country" && len(items) > 0 {
			events, err := tx.QueryContext(ctx, "SELECT evidence.country,count(*) FROM events JOIN (SELECT id,country FROM requests"+f.where+") evidence ON evidence.id=events.evidence GROUP BY evidence.country", f.args...)
			if err != nil {
				dbError(w, err)
				return
			}
			counts := make(map[string]int64)
			for events.Next() {
				var country string
				var count int64
				if err = events.Scan(&country, &count); err != nil {
					events.Close()
					dbError(w, err)
					return
				}
				counts[country] = count
			}
			err = events.Err()
			events.Close()
			if err != nil {
				dbError(w, err)
				return
			}
			for i := range items {
				items[i].EventGroups = counts[items[i].Key]
			}
		}
		report.Groups[key] = items
	}
	respond(w, 200, report)
}
