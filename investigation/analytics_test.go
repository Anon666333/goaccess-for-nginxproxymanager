package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func operatorRequest(s *Server, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, apiPath+path, strings.NewReader(body))
	r.SetBasicAuth(s.user, s.password)
	r.Header.Set("X-Investigation-Action", "1")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestNativeAnalyticsMatchesRequests(t *testing.T) {
	i, logs, _ := setupIngest(t)
	ctx := context.Background()
	cfg := defaults()
	cfg.ReferrerAnalytics = true
	cfg.QueryKeys = []string{"utm_campaign", "utm_source", "utm_medium"}
	if err := i.db.saveSettings(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	to := now.Add(-time.Minute)
	from := to.Add(-3599 * time.Second)
	request := func(at time.Time, ip, path, agent string, status int) string {
		return fixture(at, ip, "example.test", path, agent, status)
	}
	referrer := func(line, v string) string {
		return strings.Replace(line, " \"-\"\n", " \""+v+"\"\n", 1)
	}
	writeFixture(t, filepath.Join(logs, "proxy-host-1_access.log"),
		request(from.Add(-time.Hour), "8.8.8.8", "/previous", "bot", 200)+
			referrer(request(from, "8.8.8.8", "/.env?token=secret&utm_campaign=launch&utm_source=search&utm_medium=email", "TestBot", 403), "https://source.test/private-secret?token=private-secret#fragment")+
			strings.Replace(request(from.Add(20*time.Minute), "8.8.8.8", "/site.css", "TestBot", 200), "Length 534", "Length -", 1)+
			referrer(request(to, "192.168.0.2", "/missing", "Firefox/1 Windows", 404), "https://user:secret@others.test/secret")+
			request(to.Add(time.Second), "8.8.8.8", "/next", "TestBot", 200), false)
	poll(t, i, now)
	if _, err := i.db.writer.Exec("UPDATE requests SET country='BE',asn=15169,provider='Fixture Network' WHERE ip='8.8.8.8'"); err != nil {
		t.Fatal(err)
	}
	s := newServer(i.db, i.metrics, &Notifier{})
	s.user, s.password, s.authRequired = "operator", "fixture", true
	get := func(path string, v url.Values, out any) {
		t.Helper()
		w := operatorRequest(s, http.MethodGet, path+"?"+v.Encode(), "")
		if w.Code != 200 {
			t.Fatalf("%s returned %d: %s", path, w.Code, w.Body)
		}
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
	v := url.Values{"from": {from.Format(time.RFC3339)}, "to": {to.Format(time.RFC3339)}, "interval": {"15m"}}
	var report AnalyticsReport
	get("analytics", v, &report)
	if want := (AnalyticsTotals{Requests: 3, Visitors: 2, Bytes: 1068, First: from.Unix(), Last: to.Unix(), UnknownSize: 1}); report.Totals.Requests != want.Requests || report.Totals.Visitors != want.Visitors || report.Totals.Bytes != want.Bytes ||
		report.Totals.First != want.First || report.Totals.Last != want.Last || report.Totals.UnknownSize != want.UnknownSize ||
		report.Previous == nil || report.Previous.Requests != 1 {
		t.Fatalf("report totals %+v previous %+v", report.Totals, report.Previous)
	}
	var hits, transfer int64
	for _, bucket := range report.Groups["timeline"] {
		hits += bucket.Requests
		transfer += bucket.Bytes
	}
	if hits != 3 || transfer != 1068 || report.Groups["country"][0].EventGroups != 1 {
		t.Fatalf("unexpected group sums %+v", report.Groups)
	}
	v.Set("section", "acquisition")
	get("analytics", v, &report)
	for key, want := range map[string]string{"referrer": "https://source.test", "referrer_host": "source.test", "campaign": "launch", "campaign_source": "search", "campaign_medium": "email"} {
		rows := report.Groups[key]
		if len(rows) != 1 || rows[0].Key != want || rows[0].Requests != 1 {
			t.Fatalf("%s %#v", key, rows)
		}
	}
	v.Del("section")
	v.Set("country", "BE")
	v.Set("service", "example.test")
	v.Set("status", "403")
	v.Set("bot", "Likely bot")
	v.Set("campaign", "launch")
	v.Set("firewall", "unconfigured")
	get("analytics", v, &report)
	var page struct{ Items []Request }
	get("requests", v, &page)
	if report.Totals.Requests != 1 || len(page.Items) != 1 || page.Items[0].Size != 534 ||
		strings.Contains(page.Items[0].Target, "secret") {
		t.Fatalf("inconsistent drilldown %+v %+v", report.Totals, page.Items)
	}
	v.Set("from", from.Add(time.Millisecond).Format(time.RFC3339Nano))
	get("analytics", v, &report)
	get("requests", v, &page)
	if report.Totals.Requests != 0 || len(page.Items) != 0 {
		t.Fatal("fractional-second lower bound included an earlier value")
	}
}

func TestAnalyticsFirewallFilterUsesFreshSnapshot(t *testing.T) {
	f, _ := firewallFixture(t)
	now := time.Now().Truncate(time.Second).Unix()
	ctx := context.Background()
	body := `[{"ID":"fixture","Target":"203.0.113.0/24"}]`
	_, err := f.db.writer.Exec("INSERT INTO firewall_snapshot VALUES(?,?,?,'',?)", testScope.Kind, testScope.ID, now, body)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := f.db.writer.Prepare(insertSQL)
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	for _, value := range []string{"203.0.113.7", "198.51.100.8"} {
		r := Request{IP: value, Time: now, Service: "example.test", Path: "/", Method: "GET", Status: 200}
		if err = insertRequest(ctx, stmt, &r, netip.MustParseAddr(value)); err != nil {
			t.Fatal(err)
		}
	}
	s := newServer(f.db, &Metrics{}, &Notifier{})
	s.firewall = f
	s.user, s.password, s.authRequired = "operator", "fixture", true
	w := operatorRequest(s, "GET", "requests?firewall=blocked", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "203.0.113.7") || strings.Contains(w.Body.String(), "198.51.100.8") {
		t.Fatalf("unexpected filtered requests %d %s", w.Code, w.Body)
	}
	if _, err := f.db.writer.Exec("UPDATE firewall_snapshot SET checked=0"); err != nil {
		t.Fatal(err)
	}
	w = operatorRequest(s, "GET", "requests?firewall=blocked", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("stale snapshot marked blocked %d %s", w.Code, w.Body)
	}
}
func TestReferrerPrivacyAndExactPublicPath(t *testing.T) {
	cfg := defaults()
	cfg.ReferrerAnalytics = true
	cfg.ReferrerURLs = []string{"https://search.test/resources"}
	cfg.QueryKeys = []string{"utm_campaign"}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{
		"https://search.test/resources?token=hidden#session":  "https://search.test/resources",
		"https://search.test/other-private-path?token=hidden": "https://search.test",
		"https://user:password@search.test/resources":         "",
	} {
		line := strings.Replace(fixture(time.Now(), "192.0.2.1", "example.test", "/?utm_campaign=%40unsafe", "client", 200), " \"-\"\n", " \""+ref+"\"", 1)
		r, _, err := parseLine([]byte(line), cfg)
		if err != nil || r.referrer != want || r.campaign != "" || r.Target != "/" {
			t.Fatalf("referrer or campaign privacy: %+v %v", r, err)
		}
	}
	cfg.ReferrerURLs = []string{"https://search.test/resources?token=hidden"}
	if err := cfg.validate(); err == nil {
		t.Fatal("allowlisted a referrer query")
	}
}
