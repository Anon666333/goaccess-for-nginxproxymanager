package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

const fixtureTime = "02/Jan/2006:15:04:05 -0700"

func fixture(at time.Time, ip, host, path, agent string, status int) string {
	return fmt.Sprintf("[%s] - %d %d - GET https %s %q [Client %s] [Length 534] [Gzip -] [Sent-to app:80] %q \"-\"\n",
		at.Format(fixtureTime), status, status, host, path, ip, agent)
}

func TestParseAndPrivacy(t *testing.T) {
	cfg := defaults()
	cfg.QueryKeys = []string{"page"}
	if e := cfg.validate(); e != nil {
		t.Fatal(e)
	}
	at := time.Date(2026, 1, 15, 8, 9, 10, 0, time.FixedZone("Toronto", -5*3600))
	line := fixture(at, "2001:db8::1", "Docs.Example.test", "/docs?page=2&access_token=secret", "Mozilla/5.0 (Windows) Firefox/123", 403)
	r, ip, err := parseLine([]byte(strings.TrimSuffix(line, "\n")), cfg)
	if err != nil || ip.String() != "2001:db8::1" || r.Service != "docs.example.test" || r.Target != "/docs?page=2" || r.Path != "/docs" ||
		r.Time != at.Unix() || r.Browser != "Firefox" || r.OS != "Windows" || r.Status != 403 || r.Size != 534 || r.Internal {
		t.Fatalf("parsed %+v %s %v", r, ip, err)
	}
	r, _, err = parseLine([]byte(strings.TrimSuffix(fixture(at, "::ffff:192.168.2.8", "app.example.test", "/%3Cscript%3E?password=hidden", "agent", 200), "\n")), cfg)
	if err != nil || r.IP != "192.168.2.8" || !r.Internal || strings.Contains(r.Target, "hidden") || r.Path != "/<script>" {
		t.Fatalf("parsed %+v %v", r, err)
	}
	for _, bad := range []string{"broken", strings.Replace(line, "2001:db8::1", "spoofed address", 1), strings.Replace(line, " 403 - GET", " 999 - GET", 1)} {
		if _, _, err = parseLine([]byte(strings.TrimSpace(bad)), cfg); err == nil {
			t.Errorf("accepted malformed %q", bad)
		}
	}
	cfg.QueryKeys = []string{"access_token"}
	if cfg.validate() == nil {
		t.Fatal("accepted sensitive allowlist key")
	}
}

func TestBundledGeoDatabases(t *testing.T) {
	city, err := maxminddb.Open(filepath.Join("..", "assests", "maxmind", "GeoLite2-City.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	defer city.Close()
	asn, err := maxminddb.Open(filepath.Join("..", "assests", "maxmind", "GeoLite2-ASN.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	defer asn.Close()
	var request Request
	(Geo{city: city, asn: asn}).enrich(&request, netip.MustParseAddr("8.8.8.8"))
	if request.Country == "" || request.ASN == 0 || request.Provider == "" {
		t.Fatalf("missing local enrichment: %+v", request)
	}
}

func setupIngest(t *testing.T) (*Ingestor, string, string) {
	t.Helper()
	dir, logs := t.TempDir(), t.TempDir()
	s, e := openStore(dir)
	if e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(logs)
	if e != nil {
		t.Fatal(e)
	}
	i := &Ingestor{db: s, root: root, metrics: &Metrics{}, enabled: true, backfill: 2 << 20}
	t.Cleanup(func() {
		i.root.Close()
		i.db.reader.Close()
		i.db.writer.Close()
		if i.archive != nil {
			i.archive.Close()
		}
	})
	return i, logs, dir
}

func writeFixture(t *testing.T, path, content string, appendMode bool) {
	t.Helper()
	mode := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if appendMode {
		mode = os.O_WRONLY | os.O_CREATE | os.O_APPEND
	}
	f, e := os.OpenFile(path, mode, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.WriteString(content); e != nil {
		f.Close()
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
}

func poll(t *testing.T, i *Ingestor, at time.Time) {
	t.Helper()
	if err := i.poll(context.Background(), at); err != nil {
		t.Fatal(err)
	}
}

func rowsCount(t *testing.T, s *Store, table string) int {
	t.Helper()
	var n int
	if e := s.reader.QueryRow("SELECT count(*) FROM " + table).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

func TestCheckpointRestartRenameTruncateAndPartial(t *testing.T) {
	i, logs, dir := setupIngest(t)
	now := time.Now().UTC()
	name := filepath.Join(logs, "proxy-host-2_access.log")
	a := fixture(now, "203.0.113.21", "test.example", "/alpha", "browser", 200)
	b := fixture(now, "203.0.113.21", "test.example", "/beta", "browser", 200)
	writeFixture(t, name, a+strings.TrimSuffix(b, "\n"), false)
	poll(t, i, now)
	if got := rowsCount(t, i.db, "requests"); got != 1 {
		t.Fatalf("partial line committed: %d", got)
	}
	writeFixture(t, name, "\n", true)
	poll(t, i, now)
	i.db.reader.Close()
	i.db.writer.Close()
	var err error
	i.db, err = openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	poll(t, i, now)
	if got := rowsCount(t, i.db, "requests"); got != 2 {
		t.Fatalf("restart count %d", got)
	}
	if err = os.Rename(name, name+".1"); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, name+".1", a, true)
	writeFixture(t, name, b+b+b, false)
	poll(t, i, now)
	if got := rowsCount(t, i.db, "requests"); got != 6 {
		t.Fatalf("rename count %d", got)
	}
	writeFixture(t, name, a, false)
	poll(t, i, now)
	if got := rowsCount(t, i.db, "requests"); got != 7 {
		t.Fatalf("truncate count %d", got)
	}
	writeFixture(t, name, strings.Repeat("x", maxLine*2)+"\n"+b, true)
	poll(t, i, now)
	poll(t, i, now)
	if got := rowsCount(t, i.db, "requests"); got != 8 || i.metrics.Malformed.Load() != 1 {
		t.Fatalf("oversized count %d / malformed %d", got, i.metrics.Malformed.Load())
	}
}

func TestCopyTruncateRetainsUnseenSuffix(t *testing.T) {
	i, logs, _ := setupIngest(t)
	now := time.Now().UTC()
	name := filepath.Join(logs, "proxy-host-2_access.log")
	old := strings.Repeat(fixture(now, "192.0.2.1", "test.example", "/before", "fixture", 200), 3)
	suffix := fixture(now, "192.0.2.1", "test.example", "/unseen", "fixture", 200)
	writeFixture(t, name, old, false)
	poll(t, i, now)
	writeFixture(t, name+".1", old+suffix, false)
	writeFixture(t, name, fixture(now, "192.0.2.1", "test.example", "/after", "fixture", 200), false)
	poll(t, i, now)
	poll(t, i, now)
	if n := rowsCount(t, i.db, "requests"); n != 5 {
		t.Fatalf("copy-truncate stored %d requests, expected five", n)
	}
}

func TestAtomicCheckpointAndRetention(t *testing.T) {
	i, logs, _ := setupIngest(t)
	db := i.db
	ctx := context.Background()
	now := time.Now().UTC()
	name := filepath.Join(logs, "proxy-host-2_access.log")
	writeFixture(t, name, fixture(now, "192.0.2.1", "test.example", "/first", "ua", 200), false)
	_, err := db.writer.Exec("CREATE TRIGGER checkpoint_fail BEFORE INSERT ON checkpoint BEGIN SELECT raise(ABORT,'test transaction rollback'); END;")
	if err != nil {
		t.Fatal(err)
	}
	if err = i.poll(ctx, now); err == nil {
		t.Fatal("expected injected transaction failure")
	}
	if rowsCount(t, db, "requests") != 0 || rowsCount(t, db, "checkpoint") != 0 {
		t.Fatal("transaction advanced despite checkpoint failure")
	}
	if _, err = db.writer.Exec("DROP TRIGGER checkpoint_fail"); err != nil {
		t.Fatal(err)
	}
	poll(t, i, now)
	if rowsCount(t, db, "requests") != 1 {
		t.Fatal("retry failed")
	}
	if _, err = db.maintain(ctx, now.AddDate(0, 0, 31)); err != nil {
		t.Fatal(err)
	}
	if rowsCount(t, db, "requests") != 0 {
		t.Fatal("retention failed")
	}
	var version int
	if err = db.reader.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 5 {
		t.Fatalf("schema %d %v", version, err)
	}
	pressure := filepath.Join(logs, "proxy-host-3_access.log")
	writeFixture(t, pressure, fixture(now, "192.0.2.3", "test.example", "/under-pressure", "ua", 200), false)
	wal := db.path + "-wal"
	// Simulate storage pressure with a separate SQLite side file rather than corrupting live database pages.
	f, e := os.Create(db.path + "-journal")
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Truncate(512 << 20); e != nil {
		f.Close()
		t.Fatal(e)
	}
	f.Close()
	defer os.Remove(db.path + "-journal")
	poll(t, i, now)
	if !i.metrics.Pressure.Load() || rowsCount(t, db, "requests") != 0 {
		t.Fatalf("storage pressure did not pause ingestion (%s)", wal)
	}
}

func TestSchemaUpgradePreservesEventHistory(t *testing.T) {
	i, logs, dir := setupIngest(t)
	now := time.Now().UTC()
	writeFixture(t, filepath.Join(logs, "proxy-host-1_access.log"), fixture(now, "192.0.2.1", "test.example", "/.env", "fixture", 403), false)
	poll(t, i, now)
	if _, err := i.db.writer.Exec("ALTER TABLE events DROP COLUMN detected; ALTER TABLE requests DROP COLUMN referrer; ALTER TABLE requests DROP COLUMN referrer_host; ALTER TABLE requests DROP COLUMN campaign; ALTER TABLE requests DROP COLUMN campaign_source; ALTER TABLE requests DROP COLUMN campaign_medium; ALTER TABLE requests DROP COLUMN known_size; PRAGMA user_version=1"); err != nil {
		t.Fatal(err)
	}
	i.db.reader.Close()
	i.db.writer.Close()
	var err error
	i.db, err = openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	event, err := scanEvent(i.db.reader.QueryRow("SELECT " + eventColumns + " FROM events LIMIT 1"))
	if err != nil || event.First != now.Unix() || event.DetectedAt != event.First || event.Rule != "sensitive-path" {
		t.Fatalf("migration produced %+v (%v)", event, err)
	}
}

func TestArchiveAndWatchRules(t *testing.T) {
	i, logs, _ := setupIngest(t)
	i.archives = true
	now := time.Now().UTC()
	cfg := i.db.settingsNow()
	cfg.Unauthorized = 2
	if err := i.db.saveSettings(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := i.db.writer.Exec("INSERT INTO watches(kind,pattern,label,notes,notify) VALUES('cidr','2001:db8::/32','Lab','',1)"); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(logs, "proxy-host-4_access.log.1.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	item := fixture(now, "2001:db8::2", "test.example", "/health", "synthetic", 401)
	if _, err = gz.Write([]byte(strings.Repeat(item, 5))); err != nil {
		t.Fatal(err)
	}
	if err = gz.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	poll(t, i, now)
	poll(t, i, now)
	if rowsCount(t, i.db, "requests") != 5 || rowsCount(t, i.db, "matches") != 5 || rowsCount(t, i.db, "events") != 2 {
		t.Fatal("archive, pattern matching, or event grouping failed")
	}
	var hits int
	if err = i.db.reader.QueryRow("SELECT occurrences FROM events WHERE rule='repeated-401'").Scan(&hits); err != nil || hits != 4 {
		t.Fatalf("event hits %d %v", hits, err)
	}
	filt, err := filters(url.Values{"cidr": {"2001:db8::/32"}, "watch": {"1"}, "indicator": {"repeated-401"}, "category": {"4"}, "limit": {"2"}, "offset": {"1"}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := requestRows(context.Background(), i.db.reader, filt, filt.limit)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for pos := 0; pos < 2; pos++ {
		if !r.Next() {
			t.Fatal("missing filtered request")
		}
		req, err := scanRequest(r)
		if err != nil || req.IP != "2001:db8::2" {
			t.Fatalf("request %+v %v", req, err)
		}
	}
	if r.Next() {
		t.Fatal("pagination exceeded limit")
	}
}

func TestAuthenticationAuthorizationAndExport(t *testing.T) {
	i, logs, _ := setupIngest(t)
	now := time.Now()
	writeFixture(t, filepath.Join(logs, "proxy-host-1_access.log"), fixture(now, "192.0.2.1", "test.example", "/requests?password=secret", "=test", 200), false)
	poll(t, i, now)
	server := newServer(i.db, i.metrics, &Notifier{})
	server.user, server.password, server.authRequired = "operator", "test-password", true
	call := func(method, path, user, token, body string, origin string, action bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if user != "" {
			req.SetBasicAuth(user, "test-password")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if action {
			req.Header.Set("X-Investigation-Action", "1")
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		return w
	}
	for _, path := range []string{"/", "/investigate/app.js", apiPath + "stream", apiPath + "export", apiPath + "requests"} {
		if w := call("GET", path, "", "", "", "", false); w.Code != 401 {
			t.Fatalf("%s returned %d", path, w.Code)
		}
	}
	for _, origin := range []string{"https://other.example", ""} {
		if w := call("POST", apiPath+"ack", "operator", "", `{"ID":1}`, origin, origin != ""); w.Code != 403 {
			t.Fatalf("CSRF returned %d", w.Code)
		}
	}
	w := call("POST", apiPath+"tokens", "operator", "", `{"Label":"Synthetic Test","Scopes":["requests"]}`, "", true)
	var token struct {
		ID    int64
		Token string
	}
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &token) != nil || token.Token == "" {
		t.Fatalf("token create %d", w.Code)
	}
	w = call("GET", apiPath+"requests?search=%27%20OR%201%3D1", "", token.Token, "", "", false)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("unsafe filter: %d %s", w.Code, w.Body)
	}
	if w := call("GET", apiPath+"health", "", token.Token, "", "", false); w.Code != 401 {
		t.Fatal("token scope was bypassed")
	}
	if w := call("GET", apiPath+"stream", "", token.Token, "", "", false); w.Code != 401 {
		t.Fatal("stream scope was bypassed")
	}
	if w := call("DELETE", apiPath+"tokens?id=1", "operator", "", "", "", true); w.Code != 204 {
		t.Fatalf("revoke %d", w.Code)
	}
	if w := call("GET", apiPath+"requests", "", token.Token, "", "", false); w.Code != 401 {
		t.Fatal("revocation failed")
	}
	w = call("GET", apiPath+"export", "operator", "", "", "", false)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "'=test") || strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("unsafe export: %d %s", w.Code, w.Body)
	}
}

func TestEdgeAuthenticationRequiresConfiguredOperator(t *testing.T) {
	s := &Server{edgeKey: "fixture-edge"}
	r := httptest.NewRequest(http.MethodGet, apiPath+"requests", nil)
	r.Header.Set("X-Investigation-Edge", s.edgeKey)
	r.Header.Set("X-Investigation-User", "operator")
	if s.webOperator(r) {
		t.Fatal("disabled authentication allowed request API access")
	}
	s.authRequired = true
	r.Header.Set("X-Investigation-Edge", "wrong-edge")
	if s.webOperator(r) {
		t.Fatal("untrusted edge header allowed request API access")
	}
	r.Header.Set("X-Investigation-Edge", s.edgeKey)
	if !s.webOperator(r) {
		t.Fatal("authenticated Nginx operator was rejected")
	}
}

func TestAuthenticatedStreamEmitsCommittedUpdate(t *testing.T) {
	i, logs, _ := setupIngest(t)
	server := newServer(i.db, i.metrics, &Notifier{})
	server.user, server.password, server.authRequired = "operator", "test-password", true
	i.updates = server.updates
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+apiPath+"stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(server.user, server.password)
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("stream returned %d", response.StatusCode)
	}
	now := time.Now()
	writeFixture(t, filepath.Join(logs, "proxy-host-1_access.log"), fixture(now, "192.0.2.1", "test.example", "/streamed", "ua", 200), false)
	poll(t, i, now)
	reader := bufio.NewScanner(response.Body)
	for reader.Scan() {
		if reader.Text() == "event: requests" {
			return
		}
	}
	t.Fatalf("committed SSE update was not emitted: %v", reader.Err())
}

func TestWebhookDeliveryAndAddressPolicy(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "100.64.0.1", "192.168.1.9", "64:ff9b::a9fe:a9fe"} {
		if webhookIP(netip.MustParseAddr(addr), netip.Addr{}) {
			t.Fatalf("permitted %s", addr)
		}
	}
	if !webhookIP(netip.MustParseAddr("192.168.1.9"), netip.MustParseAddr("192.168.1.9")) {
		t.Fatal("explicit private destination rejected")
	}
	received := make(chan []byte, 8)
	var code atomic.Int32
	code.Store(200)
	test := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b bytes.Buffer
		_, _ = b.ReadFrom(r.Body)
		received <- b.Bytes()
		w.WriteHeader(int(code.Load()))
	}))
	defer test.Close()
	kind, event := securityWebhook(Event{Rule: "watch:1", IP: "192.0.2.1"}, false)
	payload, err := deliveryJSON(event, "fixture-event")
	if err != nil || kind != "watchlist" {
		t.Fatal(kind, err)
	}
	if _, err = sendWebhook(context.Background(), test.Client(), webhookSecrets{URL: test.URL}, "fixture-event", []byte(payload)); err != nil || !bytes.Contains(<-received, []byte("watchlist")) {
		t.Fatalf("delivery: %v", err)
	}
	code.Store(503)
	if _, err = sendWebhook(context.Background(), test.Client(), webhookSecrets{URL: test.URL}, "fixture-event", []byte(payload)); err == nil {
		t.Fatal("failed webhook treated as delivered")
	}
}
