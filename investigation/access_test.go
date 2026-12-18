package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAccessDraft(t *testing.T) {
	z := testScope
	z.Name = "example.test"
	for _, in := range []countryInput{
		{Mode: "only", Countries: []string{"GB", "CA"}, WholeZone: true},
		{Mode: "only", Action: "challenge", LocationCountry: "CA", Cities: []string{"New Westminster", "Toronto"}, Regions: []string{"ON"}, ExceptCountries: []string{"GB"}, WholeZone: true},
		{Mode: "block", Action: "managed_challenge", Disabled: true, Hosts: []string{"*.example.test", "example.test"}, Countries: []string{"GB"}, Continents: []string{"AS"}, Methods: []string{"GET", "POST"}, Paths: []string{"/login", "/admin/*"}, ExceptPaths: []string{"/admin/hook", "/admin/api/*"}, ExceptIPs: []string{"192.0.2.0/24", "2001:db8::1"}, ExceptCountries: []string{"JP"}, VerifiedBots: true, ASNs: []string{"64500"}},
		{Mode: "only", Hosts: []string{"app.example.test"}, Continents: []string{"NA"}, ExceptPaths: []string{"/hook/*"}, ExceptCountries: []string{"FR"}},
	} {
		r, err := in.build(z)
		if err != nil {
			t.Fatal(err)
		}
		in.Zone = z.ID
		in.Ref = r.Ref
		in.Action = r.Action
		if d := r.draft(z); d == nil || !reflect.DeepEqual(*d, in) {
			t.Fatalf("%s\n%+v != %+v", r.Expression, d, in)
		}
	}
	for _, bad := range []countryInput{
		{Mode: "block", WholeZone: true, ASNs: []string{"1} or true"}},
		{Mode: "only", WholeZone: true, Countries: []string{"CA"}, ExceptIPs: []string{"192.0.2.5/24"}},
		{Mode: "only", WholeZone: true, Countries: []string{"CA"}, Paths: []string{"/login\" or true"}},
		{Mode: "only", WholeZone: true, Cities: []string{"Toronto"}},
	} {
		if _, err := bad.build(z); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestLocalImpact(t *testing.T) {
	f, cfg := firewallFixture(t)
	cfg.Scopes[0].Name = "example.test"
	ctx := t.Context()
	if _, err := f.db.writer.Exec("INSERT INTO firewall_trusted VALUES('8.8.8.0/24','test')"); err != nil {
		t.Fatal(err)
	}
	stmt, err := f.db.writer.Prepare(insertSQL)
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	for _, p := range []string{"/api/webhook/run", "/api/ping", "/api/skip", "/other"} {
		r := Request{IP: "8.8.8.8", Time: time.Now().Unix(), Country: "US", ASN: 64500, Path: p, Service: "app.example.test", Method: "POST", Status: 200}
		ip, _ := canonicalTarget(r.IP)
		if err := insertRequest(ctx, stmt, &r, ip.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	in := countryInput{Zone: testScope.ID, Mode: "only", Countries: []string{"CA"}, Hosts: []string{"*.example.test"}, Paths: []string{"/api/*"}, ExceptPaths: []string{"/api/skip"}, Methods: []string{"POST"}}
	p, err := f.accessPreview(ctx, cfg, in)
	if err != nil || p.Matches != 2 || p.Webhooks != 1 || p.Trusted != 1 || p.Unique != 1 || p.Countries != 1 || len(p.Examples) != 2 {
		t.Fatal(p, err)
	}
	in.ExceptIPs = []string{"8.8.8.0/24"}
	if p, err = f.accessPreview(ctx, cfg, in); err != nil || p.Matches != 0 {
		t.Fatal(p, err)
	}
}

func TestAccessUpdate(t *testing.T) {
	f, cfg := firewallFixture(t)
	in := countryInput{Zone: testScope.ID, Mode: "block", Countries: []string{"GB"}, WholeZone: true, Action: "block"}
	r, _ := in.build(testScope)
	r.ID = strings.Repeat("a", 32)
	set := countrySet{ID: strings.Repeat("e", 32), Rules: []countryRule{r, {ID: strings.Repeat("d", 32), Action: "skip"}}}
	dry, writes := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == "PATCH" && strings.HasSuffix(req.URL.Path, "/rules/"+r.ID) {
			if req.URL.Query().Get("dry_run") == "true" {
				dry++
				w.Write([]byte(`{"success":true,"result":null}`))
				return
			}
			writes++
			var update countryRule
			if err := json.NewDecoder(req.Body).Decode(&update); err != nil {
				t.Error(err)
			}
			update.ID = r.ID
			set.Rules[0] = update
		} else if req.Method != "GET" {
			t.Error(req.Method)
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": set})
	}))
	defer server.Close()
	f.cf.base = server.URL
	in.ID = r.ID
	in.Ref = r.Ref
	in.Check = true
	in.Inventory = true
	in.Action = "managed_challenge"
	call := func() (any, error) { return f.countries(t.Context(), cfg, fixtureToken, "operator", "PATCH", in) }
	if _, err := call(); err != nil || dry != 1 || writes != 0 {
		t.Fatal(err, dry, writes)
	}
	in.Check = false
	for _, disabled := range []bool{false, true, false} {
		in.Disabled = disabled
		res, err := call()
		if err != nil {
			t.Fatal(err)
		}
		out := res.(map[string]any)
		if out["Used"] != 2 || len(out["Rules"].([]countryRule)) != 1 {
			t.Fatal(out)
		}
		saved := out["Rules"].([]countryRule)[0]
		if saved.Enabled == disabled || saved.Action != in.Action {
			t.Fatal(saved)
		}
		in.Ref = saved.Ref
	}
	in.Ref = r.Ref
	if _, err := call(); err == nil || writes != 3 {
		t.Fatal("stale update accepted")
	}
}
