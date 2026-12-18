package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testScope = firewallScope{Kind: "zones", ID: strings.Repeat("1", 32), Name: "Example zone"}

const fixtureToken = "test-cloudflare-secret"

func firewallFixture(t *testing.T) (*firewall, firewallConfig) {
	t.Helper()
	t.Setenv("INVESTIGATION_FIREWALL_KEY", strings.Repeat("67", 32))
	db, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.reader.Close(); db.writer.Close() })
	f := newFirewall(db, nil)
	cfg := firewallConfig{Scopes: []firewallScope{testScope}, SyncSeconds: 60, ReputationHours: 24, ReputationDaily: 1}
	if err = f.save(context.Background(), cfg, firewallSecrets{Cloudflare: fixtureToken, AbuseIPDB: "test-abuse-secret"}); err != nil {
		t.Fatal(err)
	}
	return f, cfg
}

type fakeAccessRules struct {
	lock              sync.Mutex
	rules             map[string]cfRule
	posts, deletes    atomic.Int32
	reject, ambiguous atomic.Bool
}

func cfResult(w http.ResponseWriter, result any, page any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result, "result_info": page})
}

func (m *fakeAccessRules) serve(w http.ResponseWriter, r *http.Request) {
	m.lock.Lock()
	defer m.lock.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+fixtureToken {
		w.WriteHeader(401)
		return
	}
	if r.URL.Path == "/accounts" {
		cfResult(w, []any{}, nil)
		return
	}
	if r.URL.Path == "/zones" {
		cfResult(w, []map[string]string{{"id": testScope.ID, "name": testScope.Name}}, nil)
		return
	}
	if !strings.HasPrefix(r.URL.Path, testScope.path()) {
		w.WriteHeader(404)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, testScope.path()+"/")
	switch r.Method {
	case http.MethodGet:
		if r.URL.Path == testScope.path() {
			list := []cfRule{}
			for _, rule := range m.rules {
				list = append(list, rule)
			}
			cfResult(w, list, nil)
			return
		}
		rule, ok := m.rules[id]
		if !ok {
			w.WriteHeader(404)
			return
		}
		cfResult(w, rule, nil)
	case http.MethodPost:
		if m.reject.Load() {
			w.WriteHeader(403)
			return
		}
		var rule cfRule
		if json.NewDecoder(r.Body).Decode(&rule) != nil {
			w.WriteHeader(400)
			return
		}
		rule.ID = fmt.Sprintf("%032x", m.posts.Add(1))
		rule.Created = "2026-12-16T00:00:00Z"
		rule.Scope.ID = testScope.ID
		m.rules[rule.ID] = rule
		if m.ambiguous.Load() {
			w.WriteHeader(502)
			return
		}
		cfResult(w, rule, nil)
	case http.MethodDelete:
		if _, ok := m.rules[id]; !ok {
			w.WriteHeader(404)
			return
		}
		delete(m.rules, id)
		m.deletes.Add(1)
		cfResult(w, map[string]string{"id": id}, nil)
	default:
		w.WriteHeader(405)
	}
}

func (m *fakeAccessRules) install(t *testing.T, f *firewall) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(m.serve))
	t.Cleanup(server.Close)
	f.cf.base = server.URL
}

func TestFirewallCloudflareOwnershipAndRestart(t *testing.T) {
	f, cfg := firewallFixture(t)
	var external cfRule
	external.ID = strings.Repeat("e", 32)
	external.Mode = "block"
	external.Configuration.Target = "ip_range"
	external.Configuration.Value = "9.9.9.0/24"
	remote := &fakeAccessRules{rules: map[string]cfRule{external.ID: external}}
	remote.install(t, f)
	ctx := context.Background()
	discovered, err := f.cf.discover(ctx, fixtureToken)
	if err != nil || len(discovered) != 1 || discovered[0].ID != testScope.ID {
		t.Fatalf("discovery %v %v", discovered, err)
	}
	if err = f.block(ctx, fixtureToken, testScope, "8.8.4.4", "temporary block", "operator", "manual", 3600); err != nil {
		t.Fatal(err)
	}
	blocks, _, failure, err := f.snapshot(ctx, testScope)
	if err != nil || failure != "" || len(blocks) != 2 {
		t.Fatalf("snapshot %v %s %v", blocks, failure, err)
	}
	if err = f.block(ctx, fixtureToken, testScope, "8.8.4.4/32", "duplicate", "operator", "manual", 0); err == nil {
		t.Fatal("duplicate accepted")
	}
	if err = f.remove(ctx, fixtureToken, testScope, external.ID, "operator", "unblock"); err == nil {
		t.Fatal("external removal accepted")
	}
	if _, err = f.db.writer.Exec("UPDATE firewall_owned SET expires=?", time.Now().Unix()-1); err != nil {
		t.Fatal(err)
	}
	if err = f.db.writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err = f.db.reader.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := openStore(filepath.Dir(f.db.path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.writer.Close()
	defer db.reader.Close()
	f.db = db
	restart := newFirewall(db, nil)
	restart.cf = f.cf
	restart.background(ctx)
	blocks, _, failure, err = restart.snapshot(ctx, testScope)
	if err != nil || failure != "" || len(blocks) != 1 || blocks[0].Origin != "external" || remote.posts.Load() != 1 || remote.deletes.Load() != 1 {
		t.Fatalf("restart expiration %v %s %v, posts %d deletes %d", blocks, failure, err, remote.posts.Load(), remote.deletes.Load())
	}
	remote.lock.Lock()
	delete(remote.rules, external.ID)
	remote.lock.Unlock()
	if err = restart.sync(ctx, fixtureToken, testScope); err != nil {
		t.Fatal(err)
	}
	blocks, _, failure, err = restart.snapshot(ctx, testScope)
	if err != nil || failure != "" || len(blocks) != 0 {
		t.Fatalf("external removal still active %+v %s %v", blocks, failure, err)
	}
	var sealed string
	if err = f.db.reader.QueryRow("SELECT hex(secrets) FROM firewall_config").Scan(&sealed); err != nil || strings.Contains(strings.ToLower(sealed), hex.EncodeToString([]byte(fixtureToken))) {
		t.Fatal("credential was not encrypted")
	}
	persisted, secrets, err := restart.config(ctx)
	if err != nil || secrets.Cloudflare != fixtureToken || persisted.SyncSeconds != cfg.SyncSeconds {
		t.Fatal("credentials were not recovered")
	}
	t.Setenv("INVESTIGATION_FIREWALL_KEY", strings.Repeat("89", 32))
	if _, _, err = newFirewall(f.db, nil).config(ctx); err == nil || strings.Contains(err.Error(), fixtureToken) {
		t.Fatal("wrong encryption key was accepted")
	}
}

func TestFirewallCloudflareRejectedAndAmbiguousWrites(t *testing.T) {
	f, _ := firewallFixture(t)
	remote := &fakeAccessRules{rules: map[string]cfRule{}}
	remote.install(t, f)
	ctx := context.Background()
	remote.reject.Store(true)
	if err := f.block(ctx, fixtureToken, testScope, "8.8.8.8", "test", "operator", "manual", 0); err == nil {
		t.Fatal("rejection was ignored")
	}
	blocks, _, failure, err := f.snapshot(ctx, testScope)
	if err != nil || failure == "" || len(blocks) != 0 {
		t.Fatalf("rejection reported as active %v %q %v", blocks, failure, err)
	}
	remote.reject.Store(false)
	remote.ambiguous.Store(true)
	if err = f.block(ctx, fixtureToken, testScope, "8.8.8.8", "ambiguous", "operator", "manual", 3600); err == nil {
		t.Fatal("ambiguous response was ignored")
	}
	if err = f.db.writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err = f.db.reader.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := openStore(filepath.Dir(f.db.path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.writer.Close()
	defer db.reader.Close()
	f.db = db
	restart := newFirewall(db, nil)
	restart.cf = f.cf
	restart.background(ctx)
	blocks, _, failure, err = restart.snapshot(ctx, testScope)
	if err != nil || len(blocks) != 1 || blocks[0].Origin != "manual" || failure != "" {
		t.Fatalf("failed to recover ownership %v %q %v", blocks, failure, err)
	}
	if err = restart.remove(ctx, fixtureToken, testScope, blocks[0].ID, "operator", "unblock"); err != nil {
		t.Fatal(err)
	}
	if remote.deletes.Load() != 1 {
		t.Fatal("reconciled block was not removed")
	}
}

func TestFirewallProtectedAddresses(t *testing.T) {
	f, _ := firewallFixture(t)
	t.Setenv("INVESTIGATION_FIREWALL_ADMIN_IPS", "9.9.9.9")
	if _, err := f.db.writer.Exec("INSERT INTO firewall_trusted VALUES('8.8.8.0/24','test')"); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"127.0.0.1", "10.0.0.0/8", "::1", "::ffff:192.168.1.1", "8.8.8.8", "9.9.0.0/16", "2001:db8::/32", "fc00::/64"} {
		p, err := canonicalTarget(input)
		if err != nil {
			t.Fatal(err)
		}
		if f.safe(context.Background(), p) == nil {
			t.Errorf("protected target allowed: %s", input)
		}
	}
	p, _ := canonicalTarget("2606:4700:4700::1111")
	kind, _, err := targetValue(p)
	if err != nil || kind != "ip6" || f.safe(context.Background(), p) != nil {
		t.Fatal("public IPv6 was rejected")
	}
}

func TestCloudflarePaginationAndBackoff(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			cfResult(w, []int{1}, map[string]int{"per_page": 1, "total_count": 2})
		case 2:
			cfResult(w, []int{2}, map[string]int{"per_page": 1, "total_count": 2})
		default:
			w.Header().Set("Retry-After", "4")
			w.WriteHeader(429)
		}
	}))
	defer server.Close()
	c := cloudflare{base: server.URL, http: providerClient()}
	all, err := cfList[int](context.Background(), &c, "token", "/zones")
	if err != nil || len(all) != 2 || all[1] != 2 {
		t.Fatalf("pagination %v %v", all, err)
	}
	for range 2 {
		if _, err = c.call(context.Background(), "token", "GET", "/zones", nil, nil); statusError(err) != 429 {
			t.Fatalf("expected rate limiting, received %v", err)
		}
	}
	if calls.Load() != 3 || time.Until(c.retryAt) <= 0 {
		t.Fatal("Retry-After was not honored")
	}
}

func TestFirewallReputationBudgetAndCache(t *testing.T) {
	f, cfg := firewallFixture(t)
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Key") != "test-abuse-secret" {
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"ipAddress": r.URL.Query().Get("ipAddress"), "abuseConfidenceScore": 92, "totalReports": 15}})
	}))
	defer s.Close()
	f.reputationURL = s.URL
	for range 2 {
		rep, err := f.reputation(context.Background(), cfg, "test-abuse-secret", "8.8.8.8", true)
		if err != nil || rep.AbuseConfidenceScore != 92 || rep.Checked == 0 {
			t.Fatalf("lookup %v %v", rep, err)
		}
	}
	if _, err := f.reputation(context.Background(), cfg, "test-abuse-secret", "8.8.4.4", true); statusError(err) != 429 || calls.Load() != 1 {
		t.Fatalf("budget failed: %v (%d calls)", err, calls.Load())
	}
}

func TestFirewallAutomationDryRunAndEvidence(t *testing.T) {
	f, cfg := firewallFixture(t)
	remote := &fakeAccessRules{rules: map[string]cfRule{}}
	remote.install(t, f)
	ctx := context.Background()
	cfg.Automation = true
	if err := f.save(ctx, cfg, firewallSecrets{Cloudflare: fixtureToken}); err != nil {
		t.Fatal(err)
	}
	rule := firewallAutomation{Name: "Sustained scan", Kind: testScope.Kind, Scope: testScope.ID, Logic: "AND", Enabled: true, DryRun: true,
		Duration: 3600, Window: 300, Cooldown: 600, Hourly: 2, Daily: 3, Conditions: []firewallCondition{{Field: "severity", Minimum: 2}, {Field: "detection", Value: "sensitive-path"}}}
	if err := rule.validate(cfg); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(rule)
	if _, err := f.db.writer.Exec("INSERT INTO firewall_automation(body) VALUES(?)", body); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	ip := "8.8.8.8"
	target, _ := canonicalTarget(ip)
	stmt, err := f.db.writer.Prepare(insertSQL)
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	addEvidence := func(ts int64) {
		r := Request{IP: ip, Time: ts, Path: "/.env", Service: "example", Method: "GET", Status: 403, Indicators: []string{"sensitive-path"}}
		if err := insertRequest(ctx, stmt, &r, target.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	addEvidence(now)
	if _, err = f.db.writer.Exec(`INSERT INTO events(ip,service,rule,severity,explanation,first,last,occurrences,detected)
 VALUES(?,'example','sensitive-path',2,'test',?,?,1,?)`, ip, now, now, now); err != nil {
		t.Fatal(err)
	}
	countActions := func(action string) int {
		var n int
		if err := f.db.reader.QueryRow("SELECT count(*) FROM firewall_audit WHERE action=?", action).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	f.evaluate(ctx, ip)
	if countActions("dry-run") != 0 || f.evaluations[0].Rules[0].Outcome != "Insufficient local evidence" {
		t.Fatalf("single signal evaluation: %+v", f.evaluations[0])
	}
	addEvidence(now - 1)
	f.evaluate(ctx, ip)
	f.evaluate(ctx, ip)
	if countActions("dry-run") != 1 || remote.posts.Load() != 0 || f.evaluations[0].Rules[0].Outcome != "IP cooldown active" {
		t.Fatal("dry-run or cooldown failed")
	}
	rule.Duration = 0
	rule.DryRun = false
	body, _ = json.Marshal(rule)
	if _, err = f.db.writer.Exec("UPDATE firewall_automation SET body=?; UPDATE firewall_audit SET time=0", body); err != nil {
		t.Fatal(err)
	}
	// A preview with both automatic controls enabled uses cached reputation and cannot consume a block attempt.
	cfg.AutoReputation = true
	var lookups atomic.Int32
	abuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lookups.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer abuse.Close()
	f.reputationURL = abuse.URL
	preview, err := f.evaluateIP(ctx, cfg, firewallSecrets{Cloudflare: fixtureToken, AbuseIPDB: "test-abuse-secret"}, ip, false)
	if err != nil || len(preview.Rules) != 1 || preview.Rules[0].Outcome != "Eligible for block attempt" {
		t.Fatalf("preview: %+v (%v)", preview, err)
	}
	if remote.posts.Load() != 0 || lookups.Load() != 0 || countActions("automation") != 0 {
		t.Fatal("preview had side effects")
	}
	f.evaluate(ctx, ip)
	if remote.posts.Load() != 1 || countActions("automation") != 1 || f.evaluations[0].Rules[0].Outcome != "Block accepted by Cloudflare" {
		t.Fatal("enabled automation failed")
	}
	var expires int64
	if err := f.db.reader.QueryRow("SELECT expires FROM firewall_owned WHERE origin='automated'").Scan(&expires); err != nil || expires != 0 {
		t.Fatalf("permanent expiry %d: %v", expires, err)
	}
	rule.Conditions = append(rule.Conditions, firewallCondition{Field: "occurrences", Minimum: 5})
	d := f.evaluateRule(ctx, cfg, firewallSecrets{}, ip, rule, map[int]automationEvidence{}, reputation{}, false)
	if d.Outcome != "Conditions not met" || len(d.Checks) != 3 || !d.Checks[0].Met || d.Checks[2].Met || d.Checks[2].Observed != "2" || d.Checks[2].Minimum != 5 {
		t.Fatalf("missing evidence: %+v", d)
	}

}

func TestFirewallActivityDegradesWithoutGroupedCounts(t *testing.T) {
	f, _ := firewallFixture(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/graphql" || r.Header.Get("Authorization") != "Bearer "+fixtureToken {
			w.WriteHeader(403)
			return
		}
		var query struct{ Query string }
		if json.NewDecoder(r.Body).Decode(&query) != nil {
			w.WriteHeader(400)
			return
		}
		if strings.Contains(query.Query, "firewallEventsAdaptiveGroups") {
			_, _ = w.Write([]byte(`{"errors":[{"message":"dataset unavailable"}]}`))
		} else {
			_, _ = w.Write([]byte(`{"data":{"viewer":{"zones":[{"items":[{"action":"block","clientIP":"8.8.8.8"}]}]}}}`))
		}
	}))
	defer server.Close()
	f.cf.base = server.URL
	for range 2 {
		result, err := f.activity(context.Background(), fixtureToken, testScope)
		if err != nil || !strings.Contains(string(result.Events), "8.8.8.8") || result.CountError == "" || result.Counts != nil {
			t.Fatalf("unexpected activity result %+v %v", result, err)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("analytics cache missed (%d calls)", calls.Load())
	}
}

func TestFirewallAutomatedCleanupRetainsManualRules(t *testing.T) {
	f, cfg := firewallFixture(t)
	remote := &fakeAccessRules{rules: map[string]cfRule{}}
	remote.install(t, f)
	ctx := context.Background()
	if err := f.block(ctx, fixtureToken, testScope, "8.8.8.8", "manual", "operator", "manual", 0); err != nil {
		t.Fatal(err)
	}
	if err := f.block(ctx, fixtureToken, testScope, "8.8.4.4", "auto", "automation:1", "automated", 3600); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/v1/firewall/cleanup", strings.NewReader(`{"Confirm":true}`))
	req.Header.Set("Content-Type", "application/json")
	if _, err := f.mutate(httptest.NewRecorder(), req, "firewall/cleanup", cfg, firewallSecrets{Cloudflare: fixtureToken}, "operator"); err != nil {
		t.Fatal(err)
	}
	restart := newFirewall(f.db, nil)
	restart.cf = f.cf
	if !restart.cleanupPending(ctx) {
		t.Fatal("cleanup was not retained after restart")
	}
	restart.background(ctx)
	blocks, _, failure, err := restart.snapshot(ctx, testScope)
	if err != nil || failure != "" || len(blocks) != 1 || blocks[0].Origin != "manual" || restart.cleanupPending(ctx) {
		t.Fatalf("unexpected cleanup outcome %+v %s %v", blocks, failure, err)
	}
}

func TestFirewallAPIScopesAndCSRF(t *testing.T) {
	f, _ := firewallFixture(t)
	s := newServer(f.db, &Metrics{}, &Notifier{})
	s.user, s.password, s.authRequired = "operator", "test-password", true
	token := func(scope string, octet string) string {
		raw, _ := hex.DecodeString(strings.Repeat(octet, 32))
		digest := sha256.Sum256(raw)
		if _, err := f.db.writer.Exec("INSERT INTO tokens(label,digest,scopes,created) VALUES(?,?,?,0)", scope, hex.EncodeToString(digest[:]), scope); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(raw)
	}
	reader := token(firewallRead, "00")
	writer := token(firewallWrite, "11")
	existing := token("visitors", "22")
	for _, tc := range []struct {
		method, route, token string
		csrf                 bool
		expected             int
	}{
		{"GET", "firewall/blocks", reader, false, 200},
		{"GET", "firewall/settings", reader, false, 401},
		{"POST", "firewall/trusted", reader, false, 401},
		{"POST", "firewall/trusted", existing, false, 401},
		{"POST", "firewall/trusted", writer, false, 204},
		{"POST", "firewall/settings", writer, false, 401},
		{"POST", "watchlist", writer, false, 401},
		{"POST", "firewall/trusted", "", false, 403},
		{"POST", "firewall/trusted", "", true, 400},
	} {
		req := httptest.NewRequest(tc.method, "/api/v1/"+tc.route, strings.NewReader(`{"Target":"8.8.8.8","Reason":"test"}`))
		req.Header.Set("Content-Type", "application/json")
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		} else {
			req.SetBasicAuth(s.user, s.password)
		}
		if tc.csrf {
			req.Header.Set("X-Investigation-Action", "1")
		}
		recorder := httptest.NewRecorder()
		s.ServeHTTP(recorder, req)
		if recorder.Code != tc.expected || strings.Contains(recorder.Body.String(), fixtureToken) {
			t.Errorf("%+v returned %d %s", tc, recorder.Code, recorder.Body.String())
		}
	}
}
