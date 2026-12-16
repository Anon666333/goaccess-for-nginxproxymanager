package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

type Watch struct {
	ID                          int64
	Kind, Pattern, Label, Notes string
	Notify                      bool
	glob                        *regexp.Regexp
	prefix                      netip.Prefix
}

func (w *Watch) compile() error {
	w.Pattern = strings.TrimSpace(w.Pattern)
	bad := fmt.Errorf("invalid watchlist entry")
	if w.Pattern == "" || len(w.Pattern) > 256 || len(w.Label) > 120 || len(w.Notes) > 1000 {
		return bad
	}
	switch w.Kind {
	case "ip":
		ip, err := netip.ParseAddr(w.Pattern)
		if err != nil || ip.Zone() != "" {
			return bad
		}
		w.Pattern = ip.Unmap().String()
	case "cidr":
		p, err := netip.ParsePrefix(w.Pattern)
		if err != nil || p.Addr().Is4In6() {
			return bad
		}
		w.prefix = p.Masked()
		w.Pattern = w.prefix.String()
	case "service", "path", "agent":
		pattern := regexp.QuoteMeta(w.Pattern)
		pattern = strings.ReplaceAll(strings.ReplaceAll(pattern, "\\*", ".*"), "\\?", ".")
		if w.Kind == "service" {
			pattern = "(?i)" + pattern
		}
		w.glob = regexp.MustCompile("^" + pattern + "$")
	default:
		return bad
	}
	return nil
}

func (w Watch) matches(r Request, ip netip.Addr) bool {
	switch w.Kind {
	case "ip":
		return r.IP == w.Pattern
	case "cidr":
		return w.prefix.Contains(ip)
	case "service":
		return w.glob.MatchString(r.Service)
	case "path":
		return w.glob.MatchString(r.Path)
	case "agent":
		return w.glob.MatchString(r.Agent)
	}
	return false
}

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func watches(ctx context.Context, db queryer) ([]Watch, error) {
	rows, err := db.QueryContext(ctx, "SELECT id,kind,pattern,label,notes,notify FROM watches ORDER BY id LIMIT 128")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Watch{}
	for rows.Next() {
		var w Watch
		if err = rows.Scan(&w.ID, &w.Kind, &w.Pattern, &w.Label, &w.Notes, &w.Notify); err != nil {
			return nil, err
		}
		if err = w.compile(); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

type Event struct {
	ID                                             int64
	IP, Service, Rule, Explanation                 string
	Severity                                       int
	First, Last, Occurrences, Evidence, DetectedAt int64
	Acknowledged                                   bool
}

const eventColumns = "id,ip,service,rule,explanation,severity,first,last,occurrences,coalesce(evidence,0),acknowledged,detected"

func scanEvent(row scanner) (Event, error) {
	var e Event
	err := row.Scan(&e.ID, &e.IP, &e.Service, &e.Rule, &e.Explanation, &e.Severity, &e.First, &e.Last, &e.Occurrences, &e.Evidence, &e.Acknowledged, &e.DetectedAt)
	return e, err
}

type indicator struct {
	rule        string
	severity    int
	description string
	notify      bool
}

var sensitive = regexp.MustCompile(`(?i)(^|/)(\.env(?:[./]|$)|\.git(?:/|$)|wp-login\.php$|xmlrpc\.php$|phpmyadmin(?:/|$)|actuator(?:/|$)|server-status$)`)
var authPath = regexp.MustCompile(`(?i)(^|/)(login|log-in|signin|sign-in|auth|token|session)(/|$)`)
var scannerAgent = regexp.MustCompile(`(?i)(sqlmap|nikto|masscan|nuclei|zgrab|gobuster|dirbuster|wpscan)`)

func classify(r Request, matched []Watch) []indicator {
	out := []indicator{}
	if sensitive.MatchString(r.Path) {
		out = append(out, indicator{"sensitive-path", 2, "Request targeted a commonly probed path", true})
	}
	if scannerAgent.MatchString(r.Agent) {
		out = append(out, indicator{"scanner-agent", 2, "User agent matched a known scanner signature", true})
	}
	switch r.Method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT":
	default:
		out = append(out, indicator{"unexpected-method", 1, "Method fell outside the common HTTP and WebDAV methods", true})
	}
	for _, w := range matched {
		out = append(out, indicator{"watch:" + strconv.FormatInt(w.ID, 10), 1, "Matched a watchlist entry", w.Notify})
	}
	return out
}

func windowSignals(ctx context.Context, tx *sql.Tx, r Request, cfg Settings) ([]indicator, error) {
	var unauth, forbid, missing, auth, probes, rate, endpoints, services int
	// The index bounds the visit to the newest observations for this address.
	err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE status=401 AND service=?),
		count(*) FILTER(WHERE status=403 AND service=?),
		count(*) FILTER(WHERE status=404 AND service=?),
		count(*) FILTER(WHERE status IN(401,403) AND method='POST' AND service=?),
		count(*) FILTER(WHERE status IN(403,404) AND service=?),
		count(*), count(DISTINCT path) FILTER(WHERE service=?), count(DISTINCT service)
		FROM (SELECT status,service,method,path FROM requests WHERE ip=? AND time BETWEEN ? AND ?
		ORDER BY time DESC,id DESC LIMIT 2000)`, r.Service, r.Service, r.Service, r.Service, r.Service, r.Service, r.IP, r.Time-int64(cfg.WindowSeconds), r.Time).
		Scan(&unauth, &forbid, &missing, &auth, &probes, &rate, &endpoints, &services)
	if err != nil {
		return nil, err
	}
	specs := []struct {
		key                        string
		threshold, count, severity int
		label                      string
		relevant                   bool
	}{
		{"repeated-401", cfg.Unauthorized, unauth, 2, "HTTP 401 responses", r.Status == 401},
		{"repeated-403", cfg.Forbidden, forbid, 2, "HTTP 403 responses", r.Status == 403},
		{"excessive-404", cfg.Missing, missing, 1, "HTTP 404 responses", r.Status == 404},
		{"possible-brute-force", cfg.BruteForce, auth, 3, "failed POST requests near an authentication route", (r.Status == 401 || r.Status == 403) && r.Method == "POST" && authPath.MatchString(r.Path)},
		{"possible-scanning", cfg.Scan, min(probes, endpoints), 2, "denied or missing requests with endpoint diversity", r.Status == 403 || r.Status == 404},
		{"high-rate", cfg.Rate, rate, 2, "requests from this address", true},
		{"many-endpoints", cfg.Endpoints, endpoints, 1, "distinct endpoints on this service", true},
		{"many-services", cfg.Services, services, 1, "distinct services from this address", true},
	}
	out := []indicator{}
	for _, s := range specs {
		if s.relevant && s.threshold > 0 && s.count >= s.threshold {
			out = append(out, indicator{s.key, s.severity, fmt.Sprintf("Observed %d %s in %d seconds (threshold %d)", s.count, s.label, cfg.WindowSeconds, s.threshold), true})
		}
	}
	return out, nil
}

func recordEvent(ctx context.Context, tx *sql.Tx, r Request, i indicator, cfg Settings, now int64) (*Event, error) {
	var event Event
	event, err := scanEvent(tx.QueryRowContext(ctx, `INSERT INTO events(ip,service,rule,severity,explanation,first,last,occurrences,evidence,detected)
		VALUES(?,?,?,?,?,?,?,1,?,?)
		ON CONFLICT(ip,service,rule) DO UPDATE SET
		first=min(events.first,excluded.first), last=max(events.last,excluded.last),
		occurrences=events.occurrences+1,
		explanation=CASE WHEN excluded.last>=events.last THEN excluded.explanation ELSE events.explanation END,
		evidence=CASE WHEN excluded.last>=events.last THEN excluded.evidence ELSE events.evidence END,
		acknowledged=CASE WHEN excluded.last-events.last>=? THEN 0 ELSE events.acknowledged END
		RETURNING `+eventColumns, r.IP, r.Service, i.rule, i.severity, i.description, r.Time, r.Time, r.ID, now, cfg.CooldownSeconds))
	if err != nil {
		return nil, err
	}
	kind := "security"
	if strings.HasPrefix(i.rule, "watch:") {
		kind = "watchlist"
	}
	if !cfg.WebhookEnabled || !i.notify || i.severity < cfg.WebhookSeverity || r.Time < now-90 || !contains(cfg.WebhookEvents, kind) {
		return nil, nil
	}
	result, err := tx.ExecContext(ctx, "UPDATE events SET notified=? WHERE id=? AND notified<=?", now, event.ID, now-int64(cfg.CooldownSeconds))
	if err != nil {
		return nil, err
	}
	n, err := result.RowsAffected()
	if n == 0 || err != nil {
		return nil, err
	}
	return &event, nil
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
