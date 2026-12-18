package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCountryRestrictions(t *testing.T) {
	f, cfg := firewallFixture(t)
	z := testScope
	z.Name = "example.test"
	cfg.Scopes = []firewallScope{z}
	in := countryInput{Zone: z.ID, Mode: "only", Hosts: []string{"app.example.test"}, Countries: []string{"US", "CA"}}
	rule, err := in.build(z)
	if err != nil || rule.Expression != `(http.host in {"app.example.test"}) and not (ip.src.country in {"CA" "US"})` {
		t.Fatal(rule, err)
	}
	for _, h := range []string{"foo.*.example.test", "badexample.test", "a.example.test/path", "x..example.test", "!.example.test"} {
		bad := in
		bad.Hosts = []string{h}
		if _, err := bad.build(z); err == nil {
			t.Fatal(h)
		}
	}
	base := "/zones/" + z.ID + "/rulesets"
	id := strings.Repeat("a", 32)
	external := countryRule{ID: strings.Repeat("d", 32), Description: "external", Action: "block"}
	set := countrySet{ID: id, Rules: []countryRule{external}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("dry_run") == "true" {
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": nil})
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET " + base + "/phases/" + countryPhase + "/entrypoint":
		case "POST " + base + "/" + id + "/rules":
			var added countryRule
			if json.NewDecoder(r.Body).Decode(&added) != nil || added != rule {
				t.Error(added)
			}
			added.ID = strings.Repeat("b", 32)
			set.Rules = append(set.Rules, added)
		case "DELETE " + base + "/" + id + "/rules/" + strings.Repeat("b", 32):
			set.Rules = set.Rules[:1]
		default:
			t.Error(r.Method, r.URL.Path)
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": set})
	}))
	defer server.Close()
	f.cf.base = server.URL
	call := func(method string) (any, error) {
		return f.countries(t.Context(), cfg, fixtureToken, "test", method, in)
	}
	result, err := call("POST")
	if err != nil || len(result.([]countryRule)) != 1 {
		t.Fatal(result, err)
	}
	if _, err = call("POST"); err == nil {
		t.Fatal("duplicate accepted")
	}
	in.ID = external.ID
	if _, err = call("DELETE"); err == nil {
		t.Fatal("removed external rule")
	}
	in.ID = result.([]countryRule)[0].ID
	in.Ref = rule.Ref
	if result, err = call("DELETE"); err != nil || len(result.([]countryRule)) != 0 {
		t.Fatal(result, err)
	}
}

func TestFirstCountryRule(t *testing.T) {
	f, cfg := firewallFixture(t)
	base := "/zones/" + testScope.ID + "/rulesets"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("dry_run") == "true" {
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": nil})
			return
		}
		if r.Method == "GET" {
			w.WriteHeader(404)
			return
		}
		var body struct {
			Kind, Phase string
			Rules       []countryRule
		}
		if r.Method != "POST" || r.URL.Path != base || json.NewDecoder(r.Body).Decode(&body) != nil || body.Kind != "zone" || body.Phase != countryPhase || len(body.Rules) != 1 || body.Rules[0].Expression != `(ip.src.country in {"GB"})` {
			t.Error("unexpected ruleset", body)
			w.WriteHeader(400)
			return
		}
		body.Rules[0].ID = strings.Repeat("b", 32)
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": countrySet{ID: strings.Repeat("c", 32), Rules: body.Rules}})
	}))
	defer server.Close()
	f.cf.base = server.URL
	in := countryInput{Zone: testScope.ID, Mode: "block", Countries: []string{"GB"}}
	if _, err := in.build(testScope); err == nil {
		t.Fatal("missing hosts implicitly selected whole zone")
	}
	in.WholeZone = true
	if _, err := f.countries(t.Context(), cfg, fixtureToken, "test", "POST", in); err != nil {
		t.Fatal(err)
	}
}
