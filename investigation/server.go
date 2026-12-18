package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed web/*
var ui embed.FS

const version = "0.4.10"
const apiPath = "/api/v1/"

// Broadcast closes the current generation on commit. Slow clients share one
// invalidation and do not enqueue individual request data.
type Broadcast struct {
	mu         sync.Mutex
	generation chan struct{}
}

func (b *Broadcast) current() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.generation == nil {
		b.generation = make(chan struct{})
	}
	return b.generation
}

func (b *Broadcast) publish() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.generation != nil {
		close(b.generation)
		b.generation = nil
	}
}

type Server struct {
	firewall                        *firewall
	updates                         *Broadcast
	db                              *Store
	metrics                         *Metrics
	notify                          *Notifier
	user, password, edgeKey         string
	authRequired                    bool
	ingestionEnabled, archives      bool
	connections, streams, expensive chan struct{}
	lastTest                        atomic.Int64
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-src 'none'; frame-ancestors 'none'; img-src 'self'; base-uri 'none'; form-action 'self'")
	if r.URL.Path == "/__ready" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if len(r.URL.RawQuery) > 4096 {
		fail(w, 400, "Query is too large")
		return
	}
	if !take(s.connections) {
		fail(w, 429, "Too many requests")
		return
	}
	defer func() { <-s.connections }()
	route := strings.TrimPrefix(r.URL.Path, apiPath)
	isAPI := strings.HasPrefix(r.URL.Path, apiPath)
	write := r.Method != http.MethodGet && r.Method != http.MethodHead
	authorization := r.Header.Get("Authorization")
	var operator bool
	actor := s.user
	if s.edgeKey != "" {
		actor = r.Header.Get("X-Investigation-User")
	}
	bearerWrite := false
	if isAPI && strings.HasPrefix(authorization, "Bearer ") {
		credential := strings.TrimPrefix(authorization, "Bearer ")
		scope, allowedRoute := scopes[route]
		if write {
			scope, allowedRoute = firewallWrite, firewallOperation(r.Method, route)
		}
		var id int64
		id, bearerWrite = s.tokenScope(r.Context(), credential, scope)
		if !allowedRoute || !bearerWrite {
			w.Header().Set("WWW-Authenticate", "Bearer")
			fail(w, 401, "A valid credential with the required scope is required")
			return
		}
		actor = fmt.Sprintf("api:%d", id)
	} else {
		operator = s.webOperator(r)
		if !operator {
			w.Header().Set("WWW-Authenticate", `Basic realm="GoAccess", charset="UTF-8"`)
			fail(w, 401, "Authentication required")
			return
		}
	}
	if write && !bearerWrite {
		if !isAPI || !operator || r.Header.Get("X-Investigation-Action") != "1" || crossSite(r) {
			fail(w, 403, "Same-origin operator action required")
			return
		}
	}
	if !isAPI {
		s.serveUI(w, r)
		return
	}
	if route == "stream" && !write {
		if crossSite(r) {
			fail(w, 403, "Same-origin stream required")
			return
		}
		s.stream(w, r)
		return
	}
	timeout := 4 * time.Second
	if route == "export" {
		timeout = 15 * time.Second
	}
	if strings.HasPrefix(route, "firewall/") {
		timeout = 9 * time.Second
	}
	if route == "test-webhook" {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	r = r.WithContext(ctx)
	if strings.HasPrefix(route, "webhooks/") {
		s.serveWebhooks(w, r, route, operator, actor)
		return
	}
	if strings.HasPrefix(route, "firewall/") {
		s.serveFirewall(w, r, route, operator, clean(actor, 100))
		return
	}
	if route == "saved-filters" {
		if !operator {
			fail(w, 403, "Operator access required")
			return
		}
		s.serveSavedFilters(w, r)
		return
	}
	if write {
		s.mutate(w, r, route)
		return
	}
	s.read(w, r, route, operator)
}

func take(sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func constantEqual(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

func (s *Server) webOperator(r *http.Request) bool {
	if s.edgeKey != "" {
		return s.authRequired && constantEqual(r.Header.Get("X-Investigation-Edge"), s.edgeKey) &&
			r.Header.Get("X-Investigation-User") != ""
	}
	user, pass, ok := r.BasicAuth()
	return ok && s.password != "" && constantEqual(user, s.user) && constantEqual(pass, s.password)
}

func crossSite(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return true
	}
	origin := r.Header.Get("Origin")
	return origin != "" && origin != "http://"+r.Host && origin != "https://"+r.Host
}

var scopes = map[string]string{
	"webhooks/health": "webhooks:read", "webhooks/deliveries": "webhooks:read",
	"analytics":       "analytics",
	"firewall/blocks": firewallRead, "firewall/status": firewallRead, "firewall/reputation": firewallRead,
	"firewall/trusted": firewallRead, "firewall/rules": firewallRead, "firewall/executions": firewallRead,
	"firewall/audit": firewallRead, "firewall/health": firewallRead, "firewall/activity": firewallRead,
	"firewall/automation": firewallRead, "firewall/automation-preview": firewallRead,
	"requests": "requests", "recent": "requests", "export": "export", "stream": "live", "visitors": "visitors", "visitor": "visitors", "visitor-breakdown": "visitors", "service-breakdown": "services",
	"services": "services", "service": "services", "events": "security", "event": "security", "matches": "watchlist", "health": "health", "summary": "summary",
}

func (s *Server) allowToken(ctx context.Context, token, route string) bool {
	scope, ok := scopes[route]
	if !ok {
		return false
	}
	_, allowed := s.tokenScope(ctx, token, scope)
	return allowed
}

func (s *Server) tokenScope(ctx context.Context, token, scope string) (int64, bool) {
	if !s.authRequired || scope == "" || len(token) != 64 {
		return 0, false
	}
	raw, e := hex.DecodeString(token)
	if e != nil {
		return 0, false
	}
	sum := sha256.Sum256(raw)
	var list string
	var id int64
	err := s.db.reader.QueryRowContext(ctx, "SELECT id,scopes FROM tokens WHERE digest=?", hex.EncodeToString(sum[:])).Scan(&id, &list)
	return id, err == nil && contains(strings.Split(list, ","), scope)
}

func (s *Server) serveUI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		fail(w, 405, "Method not allowed")
		return
	}
	file, typ := "index.html", "text/html; charset=utf-8"
	switch r.URL.Path {
	case "/investigate/app.js":
		file, typ = "app.js", "application/javascript; charset=utf-8"
	case "/investigate/world.json":
		file, typ = "world.json", "application/json"
	case "/investigate/favicon.ico":
		file, typ = "favicon.ico", "image/x-icon"
	case "/investigate/styles.css":
		file, typ = "styles.css", "text/css; charset=utf-8"
	case "/", "/investigate", "/investigate/", "/investigate/live", "/investigate/analytics", "/investigate/visitors", "/investigate/services", "/investigate/requests", "/investigate/security", "/investigate/watchlist", "/investigate/firewall", "/investigate/settings":
	default:
		fail(w, 404, "Page not found")
		return
	}
	body, err := ui.ReadFile("web/" + file)
	if err != nil {
		fail(w, 500, "Application asset unavailable")
		return
	}
	w.Header().Set("Content-Type", typ)
	_, _ = w.Write(body)
}

func respond(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, code int, message string) {
	respond(w, code, map[string]string{"error": message})
}

func dbError(w http.ResponseWriter, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "No retained record matched")
		return
	}
	fail(w, 503, "The database is busy or unavailable. Try again shortly.")
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	if !take(s.streams) {
		fail(w, 429, "Live connection limit reached")
		return
	}
	defer func() { <-s.streams }()
	if _, ok := w.(http.Flusher); !ok {
		fail(w, 500, "Streaming unavailable")
		return
	}
	controller := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	send := func(text string) bool {
		_ = controller.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err := io.WriteString(w, text)
		return err == nil && controller.Flush() == nil
	}
	changes := s.updates.current()
	if !send("retry: 2000\n: connected\n\n") {
		return
	}
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	timer := time.NewTimer(90 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-timer.C:
			return
		case <-changes:
			changes = s.updates.current()
			if !send("event: requests\ndata: changed\n\n") {
				return
			}
		case <-ticker.C:
			if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok &&
				!s.allowToken(r.Context(), token, "stream") {
				return
			}
			if !send(": keepalive\n\n") {
				return
			}
		}
	}
}

func (s *Server) health(ctx context.Context) map[string]any {
	totalWebhooks, _ := s.notify.stats(ctx)
	m := s.metrics
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	var last int64
	_ = s.db.reader.QueryRowContext(ctx, "SELECT coalesce(max(time),0) FROM requests").Scan(&last)
	return map[string]any{
		"Version": version, "DatabaseBytes": s.db.diskBytes(), "LiveSize": s.db.settingsNow().LiveSize,
		"Indexed": m.Indexed.Load(), "Malformed": m.Malformed.Load(), "Expired": m.Expired.Load(), "ReadBytes": m.Bytes.Load(),
		"IngestionErrors": m.Errors.Load(), "Files": m.Files.Load(), "LastScan": m.LastScan.Load(), "LastProgress": m.LastProgress.Load(),
		"LastRequest": last, "StoragePressure": m.Pressure.Load(), "GoHeapBytes": mem.HeapAlloc, "GoSystemBytes": mem.Sys,
		"Archives": s.archives, "IngestionEnabled": s.ingestionEnabled, "WebhookConfigured": totalWebhooks != 0, "WebhookDestinations": totalWebhooks,
		"DroppedNotifications": m.DroppedNotifications.Load(), "AuthenticationEnabled": s.authRequired,
	}
}

func (s *Server) read(w http.ResponseWriter, r *http.Request, route string, operator bool) {
	ctx := r.Context()
	v, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil {
		fail(w, 400, "Invalid query encoding")
		return
	}
	f, e := filters(v)
	if e != nil {
		fail(w, 400, e.Error())
		return
	}
	if route != "analytics" && route != "events" && route != "event" {
		f, e = s.firewallRequestFilter(ctx, f, v)
		if e != nil {
			fail(w, 400, e.Error())
			return
		}
	}
	switch route {
	case "analytics", "summary", "visitor", "service", "visitors", "services", "export", "visitor-breakdown", "service-breakdown":
		if !take(s.expensive) {
			fail(w, 429, "Another investigation is running")
			return
		}
		defer func() { <-s.expensive }()
	}
	switch route {
	case "analytics":
		s.analytics(w, r, v)
	case "requests", "recent", "matches", "export":
		f = f.forRequests()
		if route == "export" {
			s.export(w, r, f)
			return
		}
		if route == "recent" {
			f.limit = min(f.limit, s.db.settingsNow().LiveSize)
		}
		if route == "matches" {
			f = withCondition(f, "id IN (SELECT request FROM matches)")
		}
		rows, err := requestRows(ctx, s.db.reader, f, f.limit+1)
		if err != nil {
			dbError(w, err)
			return
		}
		defer rows.Close()
		items := []Request{}
		for rows.Next() {
			item, err := scanRequest(rows)
			if err != nil {
				dbError(w, err)
				return
			}
			items = append(items, item)
		}
		if err = rows.Err(); err != nil {
			dbError(w, err)
			return
		}
		respond(w, 200, page(items, f.limit))
	case "summary", "visitor", "service":
		field, key := "", ""
		if route == "visitor" {
			field, key = "ip", v.Get("ip")
		}
		if route == "service" {
			field, key = "service", v.Get("service")
		}
		if field != "" && key == "" {
			fail(w, 400, "Profile key required")
			return
		}
		if field == "ip" {
			ip, _ := netip.ParseAddr(key)
			key = ip.Unmap().String()
		}
		result, err := filteredProfile(ctx, s.db, field, key, f)
		if err != nil {
			dbError(w, err)
			return
		}
		respond(w, 200, result)
	case "visitor-breakdown", "service-breakdown":
		field, key := "ip", v.Get("ip")
		if route == "service-breakdown" {
			field, key = "service", v.Get("service")
		}
		if field == "ip" && key != "" {
			ip, err := netip.ParseAddr(key)
			if err != nil || ip.Zone() != "" {
				fail(w, 400, "Invalid source IP")
				return
			}
			key = ip.Unmap().String()
		}
		group, ok := breakdownColumn(field, v.Get("group"))
		if !ok || key == "" {
			fail(w, 400, "Invalid breakdown or missing profile key")
			return
		}
		f = f.forRequests()
		result, err := groupRows(ctx, s.db.reader, group, f.where, "count DESC,key ASC", f.args, f.limit+1, f.offset)
		if err != nil {
			dbError(w, err)
			return
		}
		respond(w, 200, page(result, f.limit))
	case "visitors", "services":
		field := "ip"
		if route == "services" {
			field = "service"
		}
		v.Del("search")
		where, _ := filters(v)
		where, e = s.firewallRequestFilter(ctx, where, v)
		if e != nil {
			fail(w, 400, e.Error())
			return
		}
		q := r.URL.Query().Get("directory_search")
		if q == "" {
			q = r.URL.Query().Get("search")
		}
		if q != "" {
			where = withCondition(where, "instr(lower("+field+"),lower(?))>0", q)
		}
		order := "count DESC,key ASC"
		if v.Get("sort") == "oldest" {
			order = "key ASC"
		}
		if v.Get("sort") == "newest" {
			order = "max(time) DESC,key ASC"
		}
		where = where.forRequests()
		result, err := groupRows(ctx, s.db.reader, field, where.where, order, where.args, f.limit+1, f.offset)
		if err != nil {
			dbError(w, err)
			return
		}
		respond(w, 200, page(result, f.limit))
	case "events":
		eventFilter := excludeTargets(Filters{}, "ip", f.exclusions)
		for _, k := range []string{"ip", "service", "rule"} {
			if a := v.Get(k); a != "" {
				eventFilter = withCondition(eventFilter, k+"=?", a)
			}
		}
		if a := v.Get("severity"); a == "1" || a == "2" || a == "3" {
			eventFilter = withCondition(eventFilter, "severity=?", a)
		}
		eventContext := r.URL.Query()
		for _, k := range []string{"id", "rule", "ack", "severity", "limit", "offset", "sort", "exclude"} {
			eventContext.Del(k)
		}
		if len(eventContext) > 0 {
			contextFilters, err := filters(eventContext)
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			contextFilters, err = s.firewallRequestFilter(ctx, contextFilters, eventContext)
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			if contextFilters.where != "" && !(len(eventContext) == 1 && (eventContext.Has("ip") || eventContext.Has("service"))) {
				eventFilter = withCondition(eventFilter, "evidence IN (SELECT id FROM requests"+contextFilters.where+")", contextFilters.args...)
			}
		}
		if a := v.Get("ack"); a == "true" || a == "false" {
			eventFilter = withCondition(eventFilter, "acknowledged=?", a == "true")
		}
		events, err := listEvents(ctx, s.db.reader, eventFilter.where, eventFilter.args, f.limit+1, f.offset)
		if err != nil {
			dbError(w, err)
			return
		}
		respond(w, 200, page(events, f.limit))
	case "event":
		ef := excludeTargets(withCondition(Filters{}, "id=?", v.Get("id")), "ip", f.exclusions)
		item, err := scanEvent(s.db.reader.QueryRowContext(ctx, "SELECT "+eventColumns+" FROM events"+ef.where, ef.args...))
		if err != nil {
			dbError(w, err)
			return
		}
		respond(w, 200, item)
	case "health":
		respond(w, 200, s.health(ctx))
	case "watchlist":
		if !operator {
			fail(w, 403, "Operator access required")
			return
		}
		items, err := watches(ctx, s.db.reader)
		if err != nil {
			dbError(w, err)
			return
		}
		respond(w, 200, items)
	case "settings":
		if !operator {
			fail(w, 403, "Operator access required")
			return
		}
		respond(w, 200, s.db.settingsNow())
	case "tokens":
		if !operator {
			fail(w, 403, "Operator access required")
			return
		}
		rows, err := s.db.reader.QueryContext(ctx, "SELECT id,label,scopes,created FROM tokens ORDER BY id LIMIT 64")
		if err != nil {
			dbError(w, err)
			return
		}
		defer rows.Close()
		items := []Token{}
		for rows.Next() {
			var t Token
			var list string
			if err = rows.Scan(&t.ID, &t.Label, &list, &t.Created); err != nil {
				dbError(w, err)
				return
			}
			t.Scopes = strings.Split(list, ",")
			items = append(items, t)
		}
		if err = rows.Err(); err != nil {
			dbError(w, err)
			return
		}
		respond(w, 200, items)
	default:
		fail(w, 404, "API route not found")
	}
}

func withCondition(f Filters, sql string, args ...any) Filters {
	if f.where == "" {
		f.where = " WHERE " + sql
	} else {
		f.where += " AND " + sql
	}
	f.args = append(f.args, args...)
	return f
}

func page[T any](items []T, limit int) map[string]any {
	return map[string]any{"items": items[:min(limit, len(items))], "more": len(items) > limit}
}

func sheetSafe(s string) string {
	// Defend against spreadsheet formula evaluation regardless of CSV quoting.
	if strings.ContainsAny(strings.TrimSpace(s[:min(len(s), 1)]), "=+-@") || strings.HasPrefix(s, "\t") ||
		strings.HasPrefix(s, "\r") || strings.HasPrefix(s, "\n") {
		return "'" + s
	}
	trim := strings.TrimSpace(s)
	if len(trim) > 0 && strings.ContainsAny(trim[:1], "=+-@") {
		return "'" + s
	}
	return s
}

func (s *Server) export(w http.ResponseWriter, r *http.Request, f Filters) {
	const cap = 10000
	if f.offset != 0 {
		fail(w, 400, "Exports do not accept an offset")
		return
	}
	rows, err := requestRows(r.Context(), s.db.reader, f, cap)
	if err != nil {
		dbError(w, err)
		return
	}
	defer rows.Close()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="goaccess-requests.csv"`)
	w.Header().Set("X-Export-Row-Limit", strconv.Itoa(cap))
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(16 * time.Second))
	out := csv.NewWriter(w)
	_ = out.Write([]string{"time", "ip", "service", "target", "method", "status", "bytes", "country", "city", "asn", "provider", "browser", "os", "internal", "upstream", "agent", "indicators"})
	for rows.Next() {
		item, err := scanRequest(rows)
		if err != nil {
			break
		}
		record := []string{time.Unix(item.Time, 0).UTC().Format(time.RFC3339), item.IP, item.Service, item.Target, item.Method, strconv.Itoa(item.Status),
			strconv.FormatInt(item.Size, 10), item.Country, item.City, strconv.FormatUint(uint64(item.ASN), 10), item.Provider, item.Browser, item.OS, strconv.FormatBool(item.Internal),
			item.Upstream, item.Agent, strings.Join(item.Indicators, " ")}
		for j, v := range record {
			record[j] = sheetSafe(v)
		}
		if err = out.Write(record); err != nil {
			break
		}
	}
	out.Flush()
}

type Token struct {
	ID, Created int64
	Label       string
	Scopes      []string
}

func readJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	if media := r.Header.Get("Content-Type"); media != "application/json" && !strings.HasPrefix(media, "application/json;") {
		fail(w, 415, "Expected application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
		fail(w, 400, "Invalid JSON or body exceeds 8 KiB")
		return false
	}
	return true
}

func (s *Server) mutate(w http.ResponseWriter, r *http.Request, route string) {
	ctx := r.Context()
	var err error
	if r.Method == http.MethodDelete && (route == "watchlist" || route == "tokens") {
		id, e := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if e != nil || id < 1 {
			fail(w, 400, "Invalid ID")
			return
		}
		table := "watches"
		if route == "tokens" {
			table = "tokens"
		}
		_, err = s.db.writer.ExecContext(ctx, "DELETE FROM "+table+" WHERE id=?", id)
		if err != nil {
			dbError(w, err)
			return
		}
		w.WriteHeader(204)
		return
	}
	if r.Method != http.MethodPost {
		fail(w, 405, "Method not allowed")
		return
	}
	switch route {
	case "settings":
		var cfg Settings
		if !readJSON(w, r, &cfg) {
			return
		}
		if err = cfg.validate(); err != nil {
			fail(w, 400, err.Error())
			return
		}
		err = s.db.saveSettings(ctx, cfg)
	case "watchlist":
		var watch Watch
		if !readJSON(w, r, &watch) {
			return
		}
		if err = watch.compile(); err != nil {
			fail(w, 400, err.Error())
			return
		}
		if watch.ID == 0 {
			var result sql.Result
			result, err = s.db.writer.ExecContext(ctx, "INSERT INTO watches(kind,pattern,label,notes,notify) SELECT ?,?,?,?,? WHERE (SELECT count(*) FROM watches)<128 ON CONFLICT DO NOTHING", watch.Kind, watch.Pattern, watch.Label, watch.Notes, watch.Notify)
			if err == nil {
				watch.ID, err = result.LastInsertId()
				n, _ := result.RowsAffected()
				if n != 1 {
					fail(w, 409, "Duplicate entry or watchlist limit reached")
					return
				}
			}
		} else {
			var result sql.Result
			result, err = s.db.writer.ExecContext(ctx, "UPDATE OR IGNORE watches SET kind=?,pattern=?,label=?,notes=?,notify=? WHERE id=?", watch.Kind, watch.Pattern, watch.Label, watch.Notes, watch.Notify, watch.ID)
			if err == nil {
				n, _ := result.RowsAffected()
				if n != 1 {
					fail(w, 409, "Entry is missing or duplicates another watch")
					return
				}
			}
		}
		if err == nil {
			respond(w, 200, watch)
			return
		}
	case "ack":
		var data struct {
			ID           int64
			Acknowledged bool
		}
		if !readJSON(w, r, &data) {
			return
		}
		if data.ID < 1 {
			fail(w, 400, "Invalid event ID")
			return
		}
		_, err = s.db.writer.ExecContext(ctx, "UPDATE events SET acknowledged=? WHERE id=?", data.Acknowledged, data.ID)
	case "tokens":
		if !s.authRequired {
			fail(w, 403, "Enable dashboard authentication before creating integration credentials")
			return
		}
		var input Token
		if !readJSON(w, r, &input) {
			return
		}
		if strings.TrimSpace(input.Label) == "" || len(input.Label) > 100 || len(input.Scopes) == 0 || len(input.Scopes) > 16 {
			fail(w, 400, "Provide a label and valid credential scopes")
			return
		}
		for _, a := range input.Scopes {
			valid := a == firewallWrite
			for _, b := range scopes {
				valid = valid || a == b
			}
			if !valid {
				fail(w, 400, "Unknown credential scope")
				return
			}
		}
		raw := make([]byte, 32)
		if _, err = rand.Read(raw); err != nil {
			break
		}
		digest := sha256.Sum256(raw)
		var createdID int64
		err = s.db.writer.QueryRowContext(ctx, "INSERT INTO tokens(label,digest,scopes,created) SELECT ?,?,?,? WHERE (SELECT count(*) FROM tokens)<64 RETURNING id",
			input.Label, hex.EncodeToString(digest[:]), strings.Join(input.Scopes, ","), time.Now().Unix()).Scan(&createdID)
		if err == nil {
			respond(w, 201, map[string]any{"id": createdID, "token": hex.EncodeToString(raw)})
			return
		}
	case "test-webhook":
		now := time.Now().Unix()
		last := s.lastTest.Load()
		if now-last < 15 || !s.lastTest.CompareAndSwap(last, now) {
			fail(w, 429, "Wait 15 seconds before sending another test")
			return
		}
		if err = s.notify.testAll(ctx, Event{First: now, Last: now}); err != nil {
			fail(w, 502, err.Error())
			return
		}
	default:
		fail(w, 404, "Action not found")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	w.WriteHeader(204)
}

func newServer(db *Store, m *Metrics, n *Notifier) *Server {
	return &Server{firewall: newFirewall(db, n), updates: &Broadcast{}, db: db, metrics: m, notify: n, connections: make(chan struct{}, 24), streams: make(chan struct{}, 8), expensive: make(chan struct{}, 2)}
}

func invalidAuthConfiguration(s *Server) error {
	if s.edgeKey == "" && (s.user == "" || s.password == "") {
		return fmt.Errorf("standalone mode requires BASIC_AUTH_USERNAME and BASIC_AUTH_PASSWORD")
	}
	return nil
}
