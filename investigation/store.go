package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE config (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL);
CREATE TABLE checkpoint (
 id TEXT PRIMARY KEY, generation INTEGER NOT NULL, position INTEGER NOT NULL,
 anchor TEXT NOT NULL, prefix TEXT NOT NULL, family TEXT NOT NULL,
 seen INTEGER NOT NULL, complete INTEGER NOT NULL, discarding INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX checkpoint_family ON checkpoint(family,prefix);
CREATE TABLE requests (
 id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL, ip TEXT NOT NULL, address BLOB NOT NULL,
 service TEXT NOT NULL, path TEXT NOT NULL, target TEXT NOT NULL, method TEXT NOT NULL, status INTEGER NOT NULL,
 upstream TEXT NOT NULL, size INTEGER NOT NULL, country TEXT NOT NULL, city TEXT NOT NULL, asn INTEGER NOT NULL,
 provider TEXT NOT NULL, agent TEXT NOT NULL, browser TEXT NOT NULL, os TEXT NOT NULL, internal INTEGER NOT NULL,
 indicators TEXT NOT NULL
);
CREATE INDEX requests_time ON requests(time DESC,id DESC);
CREATE INDEX requests_ip ON requests(ip,time DESC,id DESC);
CREATE INDEX requests_service ON requests(service,time DESC,id DESC);
CREATE INDEX requests_address ON requests(address,time DESC);
CREATE TABLE events (
 id INTEGER PRIMARY KEY, ip TEXT NOT NULL, service TEXT NOT NULL, rule TEXT NOT NULL, severity INTEGER NOT NULL,
 explanation TEXT NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL, occurrences INTEGER NOT NULL,
 evidence INTEGER, acknowledged INTEGER NOT NULL DEFAULT 0, notified INTEGER NOT NULL DEFAULT 0,
 detected INTEGER NOT NULL,
 UNIQUE(ip,service,rule)
);
CREATE INDEX events_last ON events(last DESC);
CREATE TABLE watches (
 id INTEGER PRIMARY KEY, kind TEXT NOT NULL, pattern TEXT NOT NULL, label TEXT NOT NULL, notes TEXT NOT NULL,
 notify INTEGER NOT NULL, UNIQUE(kind,pattern)
);
CREATE TABLE matches (
 request INTEGER NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
 watch INTEGER NOT NULL REFERENCES watches(id) ON DELETE CASCADE,
 PRIMARY KEY(request,watch)
) WITHOUT ROWID;
CREATE INDEX matches_watch ON matches(watch,request);
CREATE TABLE tokens (
 id INTEGER PRIMARY KEY, label TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL,
 created INTEGER NOT NULL
);
PRAGMA user_version=2;`

type Store struct {
	reader, writer *sql.DB
	path           string
	settingsMu     sync.RWMutex
	settings       Settings
}

func openStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "requests.sqlite")
	dsn := "?_pragma=busy_timeout(1500)&_pragma=foreign_keys(1)&_pragma=temp_store(1)&_pragma=cache_size(-3072)"
	// Pass an escaped URI so path punctuation cannot alter SQLite settings.
	path := filepath.ToSlash(p)
	if filepath.VolumeName(p) != "" {
		path = "/" + path
	}
	uri := "file:" + escapeDBPath(path)
	writer, err := sql.Open("sqlite", uri+dsn)
	if err != nil {
		return nil, err
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)
	s := &Store{writer: writer, path: p, settings: defaults()}
	if err = s.initialize(); err != nil {
		writer.Close()
		return nil, err
	}
	s.reader, err = sql.Open("sqlite", uri+dsn+"&_pragma=query_only(1)")
	if err != nil {
		writer.Close()
		return nil, err
	}
	s.reader.SetMaxOpenConns(4)
	s.reader.SetMaxIdleConns(2)
	return s, nil
}

func (s *Store) initialize() error {
	// auto_vacuum must be set before creating the first table.
	if _, err := s.writer.Exec("PRAGMA auto_vacuum=INCREMENTAL; PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=256; PRAGMA journal_size_limit=1048576"); err != nil {
		return err
	}
	var version int
	if err := s.writer.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > 5 {
		return fmt.Errorf("database schema %d requires a newer release", version)
	}
	if version < 5 {
		migration := ""
		if version == 0 {
			migration = schema
		}
		if version == 1 {
			migration = "ALTER TABLE events ADD COLUMN detected INTEGER NOT NULL DEFAULT 0; UPDATE events SET detected=first; PRAGMA user_version=2;"
		}
		if version < 3 {
			migration += "\n" + firewallSchema
		}
		if version < 4 {
			migration += "\n" + analyticsSchema
		}
		migration += "\n" + webhookSchema
		tx, err := s.writer.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err = tx.Exec(migration); err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
	}
	if _, err := s.writer.Exec(savedFiltersSchema); err != nil {
		return err
	}
	var config string
	err := s.writer.QueryRow("SELECT body FROM config WHERE id=1").Scan(&config)
	if err == nil {
		if err = json.Unmarshal([]byte(config), &s.settings); err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return s.settings.validate()
}

func (s *Store) settingsNow() Settings {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return s.settings
}

func (s *Store) saveSettings(ctx context.Context, settings Settings) error {
	if err := settings.validate(); err != nil {
		return err
	}
	b, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	if _, err = s.writer.ExecContext(ctx, "INSERT INTO config VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body", b); err != nil {
		return err
	}
	s.settings = settings
	return nil
}

func (s *Store) diskBytes() int64 {
	var total int64
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if info, err := os.Stat(s.path + suffix); err == nil {
			total += info.Size()
		}
	}
	return total
}

func (s *Store) maintain(ctx context.Context, now time.Time) (bool, error) {
	settings := s.settingsNow()
	cut := now.AddDate(0, 0, -settings.RetentionDays).Unix()
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	max := int64(settings.DatabaseMiB) << 20
	pressure := s.diskBytes() > max*7/8
	if pressure {
		// A group may be much larger than the corresponding retained request
		// set when an old index is pruned. Reclaim both classes under pressure.
		if _, err = tx.ExecContext(ctx, "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY last,id LIMIT 512)"); err != nil {
			return pressure, err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM requests WHERE id IN (SELECT id FROM requests ORDER BY time,id LIMIT 2048)")
	} else {
		_, err = tx.ExecContext(ctx, "DELETE FROM requests WHERE id IN (SELECT id FROM requests WHERE time<? ORDER BY time,id LIMIT 4096)", cut)
	}
	if err != nil {
		return pressure, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE last<? LIMIT 2048)", cut); err != nil {
		return pressure, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM checkpoint WHERE id IN (SELECT id FROM checkpoint WHERE seen<? LIMIT 128)", now.AddDate(0, 0, -365).Unix()); err != nil {
		return pressure, err
	}
	if err = tx.Commit(); err != nil {
		return pressure, err
	}
	vacuumPages := 128
	if pressure {
		vacuumPages = 1024
	}
	if _, err = s.writer.ExecContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", vacuumPages)); err != nil {
		return pressure, err
	}
	var busy, logPages, done int
	err = s.writer.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &done)
	return pressure, err
}

const requestColumns = "id,time,ip,service,path,target,method,status,upstream,size,country,city,asn,provider,agent,browser,os,internal,indicators,known_size"

type scanner interface{ Scan(...any) error }

func scanRequest(row scanner) (Request, error) {
	var r Request
	var indicators string
	err := row.Scan(&r.ID, &r.Time, &r.IP, &r.Service, &r.Path, &r.Target, &r.Method, &r.Status, &r.Upstream, &r.Size, &r.Country, &r.City, &r.ASN, &r.Provider, &r.Agent, &r.Browser, &r.OS, &r.Internal, &indicators, &r.SizeKnown)
	if err == nil {
		err = json.Unmarshal([]byte(indicators), &r.Indicators)
	}
	return r, err
}

func insertRequest(ctx context.Context, stmt *sql.Stmt, r *Request, ip netip.Addr) error {
	js, err := json.Marshal(r.Indicators)
	if err != nil {
		return err
	}
	address := ip.As16()
	result, err := stmt.ExecContext(ctx, r.Time, r.IP, address[:], r.Service, r.Path, r.Target, r.Method, r.Status, r.Upstream, r.Size, r.Country, r.City, r.ASN, r.Provider, r.Agent, r.Browser, r.OS, r.Internal, string(js), r.referrer, r.referrerHost, r.campaign, r.campaignSource, r.campaignMedium, r.SizeKnown)
	if err != nil {
		return err
	}
	r.ID, err = result.LastInsertId()
	return err
}

const insertSQL = "INSERT INTO requests(time,ip,address,service,path,target,method,status,upstream,size,country,city,asn,provider,agent,browser,os,internal,indicators,referrer,referrer_host,campaign,campaign_source,campaign_medium,known_size) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
