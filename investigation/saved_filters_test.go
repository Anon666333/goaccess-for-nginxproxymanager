package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSavedFiltersSurviveReopeningStore(t *testing.T) {
	dir := t.TempDir()
	open := func() (*Store, *Server) {
		t.Helper()
		db, err := openStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			db.reader.Close()
			db.writer.Close()
		})
		s := newServer(db, &Metrics{}, &Notifier{})
		s.user, s.password, s.authRequired = "fixture", "fixture-pass", true
		return db, s
	}
	call := func(s *Server, method, suffix, body string, action bool, code int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, apiPath+"saved-filters"+suffix, strings.NewReader(body))
		r.SetBasicAuth("fixture", "fixture-pass")
		r.Header.Set("Content-Type", "application/json")
		if action {
			r.Header.Set("X-Investigation-Action", "1")
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s returned %d, want %d: %s", method, w.Code, code, w.Body.String())
		}
		return w
	}

	db, s := open()
	initial := `{"id":"old-browser-id","name":"Denied","values":{"status":"403"}}`
	call(s, "POST", "", initial, false, 403)
	call(s, "POST", "", initial, true, 204)
	call(s, "PUT", "", `{"id":"old-browser-id","name":"Successful","values":{"status":"200","exclude":"10.0.0.0/8"}}`, true, 204)
	call(s, "POST", "", initial, true, 204)
	if err := db.reader.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.writer.Close(); err != nil {
		t.Fatal(err)
	}

	_, s = open()
	w := call(s, "GET", "", "", false, 200)
	var items []savedFilter
	if err := json.Unmarshal(w.Body.Bytes(), &items); err != nil || len(items) != 1 || items[0].Name != "Successful" ||
		items[0].Values["status"] != "200" || items[0].Values["exclude"] != "10.0.0.0/8" {
		t.Fatalf("saved filters after reopening: %s (%v)", w.Body.String(), err)
	}
	call(s, "DELETE", "?id=old-browser-id", "", true, 204)
	call(s, "PUT", "", initial, true, 404)
	if w := call(s, "GET", "", "", false, 200); strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("saved filters after deletion: %s", w.Body.String())
	}
}
