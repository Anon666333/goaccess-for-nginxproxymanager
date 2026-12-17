package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInvestigationExclusionsAcrossAPI(t *testing.T) {
	i, logs, _ := setupIngest(t)
	now := time.Now().UTC().Truncate(time.Second)
	var content strings.Builder
	for _, record := range []struct{ ip, service string }{
		{"8.8.8.8", "excluded.example"},
		{"192.168.10.7", "excluded.example"},
		{"2001:db8::7", "excluded.example"},
		{"2001:4860::7", "excluded.example"},
		{"9.9.9.9", "included.example"},
	} {
		content.WriteString(fixture(now, record.ip, record.service, "/.env", "test", 403))
	}
	writeFixture(t, filepath.Join(logs, "proxy-host-1_access.log"), content.String(), false)
	poll(t, i, now)
	s := newServer(i.db, i.metrics, &Notifier{})
	s.user, s.password, s.authRequired = "operator", "fixture", true
	exclusion := url.QueryEscape(" 8.8.8.8,192.168.10.192/24,2001:db8::4/48,2001:4860::7")
	for _, path := range []string{"requests", "recent", "visitors", "services", "events", "export", "service-breakdown?service=excluded.example&group=visitors"} {
		separator := "?"
		if strings.Contains(path, "?") {
			separator = "&"
		}
		w := operatorRequest(s, "GET", path+separator+"exclude="+exclusion, "")
		if w.Code != 200 || strings.Contains(w.Body.String(), "excluded.example") || strings.Contains(w.Body.String(), "8.8.8.8") {
			t.Fatalf("%s leaked an excluded record: %d %s", path, w.Code, w.Body)
		}
	}
	for _, path := range []string{"analytics", "summary", "service?service=included.example"} {
		separator := "?"
		if strings.Contains(path, "?") {
			separator = "&"
		}
		w := operatorRequest(s, "GET", path+separator+"exclude="+exclusion, "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"Requests":1`) || strings.Contains(w.Body.String(), "excluded.example") {
			t.Fatalf("%s aggregates mismatch: %d %s", path, w.Code, w.Body)
		}
	}
	w := operatorRequest(s, "GET", "requests?exclude="+url.QueryEscape("::/0"), "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "2001:") || !strings.Contains(w.Body.String(), "8.8.8.8") {
		t.Fatalf("IPv6 exclusion affected IPv4: %d %s", w.Code, w.Body)
	}
	var excludedID, keptID int64
	for ip, id := range map[string]*int64{"8.8.8.8": &excludedID, "9.9.9.9": &keptID} {
		if err := i.db.reader.QueryRow("SELECT id FROM events WHERE ip=?", ip).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range []struct {
		id     int64
		status int
	}{{excludedID, 404}, {keptID, 200}} {
		w = operatorRequest(s, "GET", fmt.Sprintf("event?id=%d&exclude=%s", target.id, exclusion), "")
		if w.Code != target.status {
			t.Fatalf("event %d got %d", target.id, w.Code)
		}
	}
	if _, err := i.db.writer.Exec("DELETE FROM requests WHERE ip='9.9.9.9'"); err != nil {
		t.Fatal(err)
	}
	w = operatorRequest(s, "GET", "events?exclude="+exclusion, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "9.9.9.9") {
		t.Fatalf("exclusions hid a retained event with expired evidence: %s", w.Body)
	}
	var requests, events int
	_ = i.db.reader.QueryRow("SELECT count(*) FROM requests").Scan(&requests)
	_ = i.db.reader.QueryRow("SELECT count(*) FROM events").Scan(&events)
	if requests != 4 || events != 5 {
		t.Fatalf("history changed %d %d", requests, events)
	}
	w = operatorRequest(s, "GET", "analytics?exclude=203.0.113.0/99", "")
	if w.Code != 400 {
		t.Fatalf("invalid exclusion: %d", w.Code)
	}
}

func TestFirewallPermanentDefaultAndInPlaceEdit(t *testing.T) {
	f, cfg := firewallFixture(t)
	remote := &fakeAccessRules{rules: map[string]cfRule{}}
	remote.install(t, f)
	ctx := context.Background()
	s := newServer(f.db, &Metrics{}, &Notifier{})
	s.firewall = f
	s.user, s.password, s.authRequired = "operator", "fixture", true
	cfg.Scopes = append(cfg.Scopes, firewallScope{Kind: "zones", ID: strings.Repeat("2", 32)})
	save := func() {
		t.Helper()
		if err := f.save(ctx, cfg, firewallSecrets{Cloudflare: fixtureToken}); err != nil {
			t.Fatal(err)
		}
	}
	save()
	if w := operatorRequest(s, "POST", "firewall/blocks", `{"Target":"8.8.8.8"}`); w.Code != 400 || remote.posts.Load() != 0 {
		t.Fatalf("ambiguous scope was used %d %s", w.Code, w.Body)
	}
	cfg.DefaultBlockScope = "zones/" + testScope.ID
	save()
	if w := operatorRequest(s, "POST", "firewall/blocks", `{"Target":"8.8.8.8"}`); w.Code != 204 {
		t.Fatalf("default block failed %d %s", w.Code, w.Body)
	}
	persisted, _, _ := f.config(ctx)
	if persisted.DefaultBlockScope != cfg.DefaultBlockScope {
		t.Fatal("default scope wasn't persisted")
	}
	requireBlock := func(reason string, expires int64) firewallBlock {
		t.Helper()
		blocks, _, _, err := f.snapshot(ctx, testScope)
		if err != nil || len(blocks) != 1 || blocks[0].Reason != reason || blocks[0].Expires != expires || blocks[0].Target != "8.8.8.8" || remote.posts.Load() != 1 || remote.deletes.Load() != 0 {
			t.Fatalf("block replaced or unexpectedly changed: %+v %v", blocks, err)
		}
		return blocks[0]
	}
	original := requireBlock("", 0)
	expires := time.Now().Add(time.Hour).Unix()
	patch := func(fields string, want int) {
		t.Helper()
		body := fmt.Sprintf(`{"Kind":"zones","Scope":%q,"ID":%q,%s}`, testScope.ID, original.ID, fields)
		w := operatorRequest(s, http.MethodPatch, "firewall/blocks", body)
		if w.Code != want {
			t.Fatalf("edit %d %s", w.Code, w.Body)
		}
	}
	patch(fmt.Sprintf(`"Reason":"review","Expires":%d`, expires), 200)
	if block := requireBlock("review", expires); block.ID != original.ID {
		t.Fatal("edit changed rule identifier")
	}
	patch(`"Reason":"","Expires":1`, 400)
	requireBlock("review", expires)
	patch(`"Reason":""`, 200)
	requireBlock("", expires)
	patch(`"Expires":0`, 200)
	requireBlock("", 0)
	if err := f.sync(ctx, fixtureToken, testScope); err != nil {
		t.Fatal(err)
	}
	requireBlock("", 0)
	w := operatorRequest(s, "GET", "firewall/blocks?exclude=8.8.8.0/24", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "8.8.8.8") {
		t.Fatalf("firewall exclusions failed %d %s", w.Code, w.Body)
	}
	w = operatorRequest(s, "GET", "firewall/audit?exclude=8.8.8.0/24", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "8.8.8.8") {
		t.Fatalf("audit exclusions failed %d %s", w.Code, w.Body)
	}
	account := firewallScope{Kind: "accounts", ID: strings.Repeat("3", 32)}
	cfg.Scopes = append(cfg.Scopes, account)
	cfg.DefaultBlockScope = ""
	save()
	for _, scope := range cfg.Scopes[1:] {
		body := "[]"
		if scope.Kind == "accounts" {
			body = `[{"Target":"1.0.0.0/24"}]`
		}
		if _, err := f.db.writer.ExecContext(ctx, "INSERT OR REPLACE INTO firewall_snapshot VALUES(?,?,?,'',?)",
			scope.Kind, scope.ID, time.Now().Unix(), body); err != nil {
			t.Fatal(err)
		}
	}
	w = operatorRequest(s, "GET", "firewall/status?ips=8.8.8.8,9.9.9.9,1.0.0.7,1.1.1.1&exclude=1.1.1.0/24", "")
	var batch struct {
		DefaultBlockScope string
		States            map[string]string
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &batch) != nil ||
		batch.DefaultBlockScope != "accounts/"+account.ID || batch.States["8.8.8.8"] != "blocked" ||
		batch.States["9.9.9.9"] != "no_matching_block" || batch.States["1.0.0.7"] != "blocked" ||
		batch.States["1.1.1.1"] != "excluded" {
		t.Fatalf("unexpected batch status %d %s", w.Code, w.Body)
	}
}

func TestCloudflareActivityExclusionsCountMatchingSample(t *testing.T) {
	activity := securityActivity{
		Events: json.RawMessage(`[{"clientIP":"8.8.8.8","action":"block","rayName":"redacted"},{"clientIP":"9.9.9.9","action":"block","rayName":"kept"}]`),
		Counts: json.RawMessage(`[{"count":100,"dimensions":{"action":"block"}}]`),
	}
	prefixes, _ := parseExclusions("8.8.8.0/24")
	r, err := activity.exclude(prefixes)
	if err != nil || !r.CountsFromRecentEvents || !strings.Contains(string(r.Counts), `"count":1,`) ||
		strings.Contains(string(r.Events), "redacted") || !strings.Contains(string(activity.Events), "redacted") {
		t.Fatalf("filtered sampled activity %+v %v", r, err)
	}
}
