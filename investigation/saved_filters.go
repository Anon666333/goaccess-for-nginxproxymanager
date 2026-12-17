package main

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"
)

// This additive table is compatible with older builds that do not use it.
const savedFiltersSchema = `CREATE TABLE IF NOT EXISTS saved_filters (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, criteria TEXT NOT NULL
) WITHOUT ROWID`

type savedFilter struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Values map[string]string `json:"values"`
}

var savedFilterID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,80}$`)
var savedFilterKey = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

func (f savedFilter) valid() bool {
	if !savedFilterID.MatchString(f.ID) || f.Name == "" || utf8.RuneCountInString(f.Name) > 80 || len(f.Values) > 64 {
		return false
	}
	for key, value := range f.Values {
		limit := 1024
		if key == "exclude" {
			limit = 2048
		}
		if !savedFilterKey.MatchString(key) || len(value) > limit {
			return false
		}
	}
	return true
}

func (s *Store) savedFilters(ctx context.Context) ([]savedFilter, error) {
	rows, err := s.reader.QueryContext(ctx, "SELECT id,name,criteria FROM saved_filters ORDER BY name COLLATE NOCASE,id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []savedFilter{}
	for rows.Next() {
		var f savedFilter
		var body []byte
		if err := rows.Scan(&f.ID, &f.Name, &body); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(body, &f.Values); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Server) serveSavedFilters(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		items, err := s.db.savedFilters(ctx)
		if err != nil {
			dbError(w, err)
			return
		}
		respond(w, 200, items)
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if !savedFilterID.MatchString(id) {
			fail(w, 400, "Invalid saved filter ID")
			return
		}
		if _, err := s.db.writer.ExecContext(ctx, "DELETE FROM saved_filters WHERE id=?", id); err != nil {
			dbError(w, err)
			return
		}
		w.WriteHeader(204)
	case http.MethodPost, http.MethodPut:
		var f savedFilter
		if !readJSON(w, r, &f) {
			return
		}
		f.Name = strings.TrimSpace(f.Name)
		if !f.valid() {
			fail(w, 400, "Invalid saved filter name or criteria")
			return
		}
		body, err := json.Marshal(f.Values)
		if err != nil {
			dbError(w, err)
			return
		}
		if r.Method == http.MethodPost {
			// Retrying a create or importing a browser copy cannot overwrite a server edit.
			result, err := s.db.writer.ExecContext(ctx, `INSERT INTO saved_filters(id,name,criteria)
 SELECT ?,?,? WHERE (SELECT count(*) FROM saved_filters)<256 ON CONFLICT(id) DO NOTHING`, f.ID, f.Name, body)
			if err != nil {
				dbError(w, err)
				return
			}
			n, _ := result.RowsAffected()
			if n == 0 {
				var exists bool
				if err := s.db.reader.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM saved_filters WHERE id=?)", f.ID).Scan(&exists); err != nil {
					dbError(w, err)
					return
				}
				if !exists {
					fail(w, 409, "The dashboard has reached its saved filter limit")
					return
				}
			}
			w.WriteHeader(204)
			return
		}
		result, err := s.db.writer.ExecContext(ctx, "UPDATE saved_filters SET name=?,criteria=? WHERE id=?", f.Name, body, f.ID)
		if err != nil {
			dbError(w, err)
			return
		}
		n, _ := result.RowsAffected()
		if n == 0 {
			fail(w, 404, "This saved filter was deleted")
			return
		}
		w.WriteHeader(204)
	default:
		fail(w, 405, "Method not allowed")
	}
}
