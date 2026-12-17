package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const firewallSchema = `
CREATE TABLE IF NOT EXISTS firewall_config (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL, secrets BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS firewall_snapshot (kind TEXT NOT NULL, scope TEXT NOT NULL, checked INTEGER NOT NULL, failure TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(kind,scope)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS firewall_owned (marker TEXT PRIMARY KEY, kind TEXT NOT NULL, scope TEXT NOT NULL, target TEXT NOT NULL, id TEXT NOT NULL DEFAULT '', origin TEXT NOT NULL, reason TEXT NOT NULL, expires INTEGER NOT NULL, created INTEGER NOT NULL, UNIQUE(kind,scope,target));
CREATE INDEX IF NOT EXISTS firewall_owned_origin ON firewall_owned(origin,kind,scope,id);
CREATE INDEX IF NOT EXISTS firewall_expirations ON firewall_owned(expires) WHERE expires>0;
CREATE TABLE IF NOT EXISTS firewall_trusted (target TEXT PRIMARY KEY, reason TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS firewall_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, kind TEXT NOT NULL, scope TEXT NOT NULL, target TEXT NOT NULL, reason TEXT NOT NULL, result TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS firewall_reputation (ip TEXT PRIMARY KEY, checked INTEGER NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS firewall_state (key TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS firewall_automation (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS firewall_automation_history ON firewall_audit(actor,time DESC);
PRAGMA user_version=3;`

type firewallConfig struct {
	Scopes                                        []firewallScope
	DefaultBlockScope                             string
	SyncSeconds, ReputationHours, ReputationDaily int
	Automation, AutoReputation, SecurityActivity  bool
}

type firewallSecrets struct{ Cloudflare, AbuseIPDB string }

type firewall struct {
	activityCache  map[string]securityActivity
	db             *Store
	cf             cloudflare
	lock           sync.Mutex
	key            cipher.AEAD
	geo            Geo
	notify         *Notifier
	reputationHTTP *http.Client
	reputationURL  string
	wake           chan struct{}
	detections     chan string
	observe        atomic.Bool
	evaluationMu   sync.Mutex
	evaluations    []automationEvaluation
	dropped        atomic.Uint64
}

func newFirewall(db *Store, notify *Notifier) *firewall {
	f := &firewall{activityCache: make(map[string]securityActivity), db: db, notify: notify, cf: cloudflare{base: cloudflareURL, http: providerClient()}, reputationHTTP: providerClient(),
		reputationURL: "https://api.abuseipdb.com/api/v2/check", wake: make(chan struct{}, 1), detections: make(chan string, 128)}
	if raw, err := hex.DecodeString(os.Getenv("INVESTIGATION_FIREWALL_KEY")); err == nil && len(raw) == 32 {
		block, _ := aes.NewCipher(raw)
		f.key, _ = cipher.NewGCM(block)
	}
	cfg, _, err := f.config(context.Background())
	f.observe.Store(err == nil && (cfg.Automation || cfg.AutoReputation))
	return f
}

func (f *firewall) config(ctx context.Context) (firewallConfig, firewallSecrets, error) {
	cfg := firewallConfig{SyncSeconds: 300, ReputationHours: 24, ReputationDaily: 250}
	var secrets firewallSecrets
	var body, sealed []byte
	err := f.db.reader.QueryRowContext(ctx, "SELECT body,secrets FROM firewall_config WHERE id=1").Scan(&body, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, secrets, nil
	}
	if err != nil {
		return cfg, secrets, err
	}
	if err = json.Unmarshal(body, &cfg); err != nil {
		return cfg, secrets, err
	}
	if f.key == nil || len(sealed) < f.key.NonceSize() {
		return cfg, secrets, errors.New("Firewall encryption key is missing or invalid")
	}
	n := f.key.NonceSize()
	plain, err := f.key.Open(nil, sealed[:n], sealed[n:], []byte("firewall credentials v1"))
	if err != nil || json.Unmarshal(plain, &secrets) != nil {
		return cfg, secrets, errors.New("Firewall credentials could not be decrypted")
	}
	return cfg, secrets, nil
}

func (f *firewall) save(ctx context.Context, cfg firewallConfig, secrets firewallSecrets) error {
	if f.key == nil {
		return errors.New("Set INVESTIGATION_FIREWALL_KEY to 32 random bytes encoded as hex")
	}
	body, _ := json.Marshal(cfg)
	plain, _ := json.Marshal(secrets)
	nonce := make([]byte, f.key.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := f.key.Seal(nonce, nonce, plain, []byte("firewall credentials v1"))
	_, err := f.db.writer.ExecContext(ctx, "INSERT INTO firewall_config VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body,secrets=excluded.secrets", body, sealed)
	if err == nil {
		clear(f.activityCache)
		f.observe.Store(cfg.Automation || cfg.AutoReputation)
	}
	return err
}

type firewallBlock struct {
	ID, Target, Reason, Origin, Created, Country, Provider string
	ASN                                                    uint
	Scope                                                  firewallScope
	Expires                                                int64
}

type ownedRule struct {
	Marker, ID, Origin, Reason, Target string
	Expires                            int64
}

func (f *firewall) owned(ctx context.Context, scope firewallScope) (map[string]ownedRule, error) {
	rows, err := f.db.reader.QueryContext(ctx, "SELECT marker,id,origin,reason,target,expires FROM firewall_owned WHERE kind=? AND scope=?", scope.Kind, scope.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]ownedRule)
	for rows.Next() {
		var v ownedRule
		if err := rows.Scan(&v.Marker, &v.ID, &v.Origin, &v.Reason, &v.Target, &v.Expires); err != nil {
			return nil, err
		}
		out[v.Marker] = v
	}
	return out, rows.Err()
}

type firewallAuditWriter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (f *firewall) audit(ctx context.Context, actor, action string, scope firewallScope, target, reason, result string) error {
	return writeFirewallAudit(ctx, f.db.writer, actor, action, scope, target, reason, result)
}

func writeFirewallAudit(ctx context.Context, db firewallAuditWriter, actor, action string, scope firewallScope, target, reason, result string) error {
	_, err := db.ExecContext(ctx, "INSERT INTO firewall_audit(time,actor,action,kind,scope,target,reason,result) VALUES(?,?,?,?,?,?,?,?)",
		time.Now().Unix(), actor, action, scope.Kind, scope.ID, target, reason, result)
	return err
}

func (f *firewall) snapshot(ctx context.Context, scope firewallScope) ([]firewallBlock, int64, string, error) {
	var blocks []firewallBlock
	var checked int64
	var failure, body string
	err := f.db.reader.QueryRowContext(ctx, "SELECT checked,failure,body FROM firewall_snapshot WHERE kind=? AND scope=?", scope.Kind, scope.ID).Scan(&checked, &failure, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, "Synchronization pending", nil
	}
	if err != nil {
		return nil, 0, "", err
	}
	err = json.Unmarshal([]byte(body), &blocks)
	return blocks, checked, failure, err
}

func (f *firewall) invalidate(ctx context.Context, scope firewallScope, message string) {
	_, _ = f.db.writer.ExecContext(ctx, `INSERT INTO firewall_snapshot VALUES(?,?,0,?,'[]')
 ON CONFLICT(kind,scope) DO UPDATE SET failure=excluded.failure`, scope.Kind, scope.ID, message)
}

func (f *firewall) sync(ctx context.Context, token string, scope firewallScope) (err error) {
	defer func() {
		if err != nil {
			record, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			_, _, previous, _ := f.snapshot(record, scope)
			f.invalidate(record, scope, err.Error())
			if previous != err.Error() {
				_ = f.audit(record, "system", "sync", scope, "", "", err.Error())
				f.emit("firewall.sync_failed", "system", scope, "", err.Error())
			}
		}
	}()
	remote, err := cfList[cfRule](ctx, &f.cf, token, scope.path()+"?mode=block&match=all")
	if err != nil {
		return err
	}
	owned, err := f.owned(ctx, scope)
	if err != nil {
		return err
	}
	old, checked, _, err := f.snapshot(ctx, scope)
	if err != nil {
		return err
	}
	previous := make(map[string]firewallBlock, len(old))
	for _, b := range old {
		previous[b.ID] = b
	}
	blocks := make([]firewallBlock, 0, min(len(remote), 1000))
	now := time.Now().Unix()
	tx, err := f.db.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, rule := range remote {
		if !cloudflareID.MatchString(rule.ID) || rule.Mode != "block" {
			continue
		}
		if rule.Configuration.Target != "ip" && rule.Configuration.Target != "ip6" && rule.Configuration.Target != "ip_range" {
			continue
		}
		prefix, parseErr := canonicalTarget(rule.Configuration.Value)
		if parseErr != nil {
			continue
		}
		target := prefix.String()
		if prefix.Bits() == prefix.Addr().BitLen() {
			target = prefix.Addr().String()
		}
		b := firewallBlock{ID: rule.ID, Target: target, Reason: clean(rule.Notes, 500), Origin: "external", Created: rule.Created, Scope: scope}
		if prefix.Bits() == prefix.Addr().BitLen() {
			var r Request
			f.geo.enrich(&r, prefix.Addr())
			b.Country, b.Provider, b.ASN = r.Country, r.Provider, uint(r.ASN)
		}
		if v, ok := owned[rule.Notes]; ok && v.Target == target && (v.ID == "" || v.ID == rule.ID) {
			b.Origin, b.Reason, b.Expires = v.Origin, v.Reason, v.Expires
			if v.ID == "" {
				if _, err = tx.ExecContext(ctx, "UPDATE firewall_owned SET id=? WHERE marker=?", rule.ID, v.Marker); err != nil {
					return err
				}
			}
			delete(owned, rule.Notes)
		} else {
			if scope.Kind == "zones" && scope.Account != "" && rule.Scope.ID == scope.Account {
				b.Scope = firewallScope{Kind: "accounts", ID: scope.Account, Account: scope.Account}
			}
			if before, exists := previous[rule.ID]; checked > 0 && (!exists || before != b) {
				if _, err = tx.ExecContext(ctx, "INSERT INTO firewall_audit(time,actor,action,kind,scope,target,reason,result) VALUES(?,'cloudflare','detected',?,?,?,?,'observed')", now, scope.Kind, scope.ID, target, b.Reason); err != nil {
					return err
				}
			}
		}
		delete(previous, rule.ID)
		blocks = append(blocks, b)
	}
	for _, b := range previous {
		if _, err = tx.ExecContext(ctx, "INSERT INTO firewall_audit(time,actor,action,kind,scope,target,reason,result) VALUES(?,'cloudflare','removed',?,?,?,?,'observed')", now, scope.Kind, scope.ID, b.Target, b.Reason); err != nil {
			return err
		}
	}
	for marker, o := range owned {
		// An ambiguous POST can complete after the client disconnects.
		if o.ID == "" {
			if _, err = tx.ExecContext(ctx, "DELETE FROM firewall_owned WHERE marker=? AND created<?", marker, now-300); err != nil {
				return err
			}
		} else if _, err = tx.ExecContext(ctx, "DELETE FROM firewall_owned WHERE marker=?", marker); err != nil {
			return err
		}
	}
	body, err := json.Marshal(blocks)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO firewall_snapshot VALUES(?,?,?,'',?) ON CONFLICT(kind,scope)
 DO UPDATE SET checked=excluded.checked,failure='',body=excluded.body`, scope.Kind, scope.ID, now, body)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func overlaps(a, b netip.Prefix) bool { return a.Contains(b.Addr()) || b.Contains(a.Addr()) }

func (f *firewall) safe(ctx context.Context, target netip.Prefix) error {
	if !target.Addr().IsGlobalUnicast() {
		return errors.New("Only public Internet addresses can be blocked")
	}
	for _, p := range nonPublic {
		if overlaps(target, p) {
			return errors.New("Target overlaps an internal or reserved address range")
		}
	}
	for _, p := range deniedNetworks {
		if overlaps(target, p) {
			return errors.New("Target overlaps a reserved address range")
		}
	}
	cfg := f.db.settingsNow()
	protected := append(append([]string{}, cfg.InternalCIDRs...), strings.FieldsFunc(os.Getenv("INVESTIGATION_FIREWALL_ADMIN_IPS"), func(r rune) bool { return r == ',' || r == ' ' })...)
	for _, value := range protected {
		p, err := canonicalTarget(value)
		if err != nil {
			return errors.New("Invalid administrator address configuration")
		}
		if overlaps(target, p) {
			return errors.New("Target overlaps a protected administrator address")
		}
	}
	rows, err := f.db.reader.QueryContext(ctx, "SELECT target FROM firewall_trusted")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var value string
		if err = rows.Scan(&value); err != nil {
			return err
		}
		p, err := canonicalTarget(value)
		if err != nil {
			return err
		}
		if overlaps(target, p) {
			return errors.New("Target overlaps the trusted IP allowlist")
		}
	}
	return rows.Err()
}

func findScope(cfg firewallConfig, kind, id string) (firewallScope, error) {
	for _, s := range cfg.Scopes {
		if s.Kind == kind && s.ID == id {
			return s, nil
		}
	}
	return firewallScope{}, errors.New("Select a managed Cloudflare scope")
}

func (f *firewall) block(ctx context.Context, token string, scope firewallScope, value, reason, actor, origin string, duration int64) (err error) {
	prefix, err := canonicalTarget(value)
	if err != nil {
		return err
	}
	kind, target, err := targetValue(prefix)
	if err != nil {
		return err
	}
	reason = strings.TrimSpace(clean(reason, 300))
	if duration < 0 || duration > 365*86400 || (duration > 0 && duration < 60) {
		return errors.New("Choose a duration between one minute and 365 days, or use permanent")
	}
	if err = f.safe(ctx, prefix); err != nil {
		return err
	}
	if err = f.sync(ctx, token, scope); err != nil {
		return err
	}
	active, _, _, err := f.snapshot(ctx, scope)
	if err != nil {
		return err
	}
	for _, b := range active {
		if b.Target == target {
			return errors.New("This target already has a Cloudflare block in the selected scope")
		}
	}
	random := make([]byte, 16)
	if _, err = rand.Read(random); err != nil {
		return err
	}
	marker := "goaccess:" + hex.EncodeToString(random)
	now := time.Now().Unix()
	var expires int64
	if duration > 0 {
		expires = now + duration
	}
	result, err := f.db.writer.ExecContext(ctx, "INSERT OR IGNORE INTO firewall_owned(marker,kind,scope,target,origin,reason,expires,created) VALUES(?,?,?,?,?,?,?,?)",
		marker, scope.Kind, scope.ID, target, origin, reason, expires, now)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return errors.New("A block operation for this target is awaiting reconciliation")
	}
	if err = f.audit(ctx, actor, "block", scope, target, reason, "requested"); err != nil {
		return err
	}
	f.invalidate(ctx, scope, "Cloudflare block operation pending reconciliation")
	var created cfRule
	_, err = f.cf.call(ctx, token, http.MethodPost, scope.path(), map[string]any{"mode": "block", "notes": marker, "configuration": map[string]string{"target": kind, "value": target}}, &created)
	record, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err != nil {
		var e providerError
		if errors.As(err, &e) && e.Status >= 400 && e.Status < 500 {
			_, _ = f.db.writer.ExecContext(record, "DELETE FROM firewall_owned WHERE marker=?", marker)
		}
		_ = f.audit(record, actor, "block", scope, target, reason, err.Error())
		return err
	}
	if !cloudflareID.MatchString(created.ID) {
		return errors.New("Cloudflare returned an invalid rule identifier; synchronization will reconcile the operation")
	}
	if _, err = f.db.writer.ExecContext(record, "UPDATE firewall_owned SET id=? WHERE marker=?", created.ID, marker); err != nil {
		return err
	}
	if err = f.audit(record, actor, "block", scope, target, reason, "accepted"); err != nil {
		return err
	}
	f.emit("firewall.blocked", actor, scope, target, reason)
	if err := f.sync(ctx, token, scope); err != nil {
		f.signal()
	}
	return nil
}

func (f *firewall) remove(ctx context.Context, token string, scope firewallScope, id, actor, action string) error {
	if !cloudflareID.MatchString(id) {
		return errors.New("Invalid Cloudflare rule ID")
	}
	owned, err := f.owned(ctx, scope)
	if err != nil {
		return err
	}
	var found ownedRule
	for _, o := range owned {
		if o.ID == id {
			found = o
			break
		}
	}
	if found.Marker == "" {
		return errors.New("Only GoAccess-managed blocks can be removed here")
	}
	var rule cfRule
	_, err = f.cf.call(ctx, token, http.MethodGet, scope.path()+"/"+id, nil, &rule)
	var e providerError
	missing := errors.As(err, &e) && e.Status == 404
	if err != nil && !missing {
		return err
	}
	remoteTarget, remoteErr := canonicalTarget(rule.Configuration.Value)
	localTarget, localErr := canonicalTarget(found.Target)
	if !missing && (rule.ID != id || rule.Notes != found.Marker || rule.Mode != "block" || remoteErr != nil || localErr != nil || remoteTarget != localTarget) {
		return errors.New("Cloudflare rule ownership changed; synchronize before continuing")
	}
	if err = f.audit(ctx, actor, action, scope, found.Target, found.Reason, "requested"); err != nil {
		return err
	}
	f.invalidate(ctx, scope, "Cloudflare removal operation pending reconciliation")
	if !missing {
		_, err = f.cf.call(ctx, token, http.MethodDelete, scope.path()+"/"+id, nil, nil)
	}
	if err != nil && !(errors.As(err, &e) && e.Status == 404) {
		_ = f.audit(ctx, actor, action, scope, found.Target, found.Reason, err.Error())
		return err
	}
	record, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if _, err = f.db.writer.ExecContext(record, "DELETE FROM firewall_owned WHERE marker=?", found.Marker); err != nil {
		return err
	}
	if err = f.audit(record, actor, action, scope, found.Target, found.Reason, "accepted"); err != nil {
		return err
	}
	kind := "firewall.unblocked"
	if action == "expire" {
		kind = "firewall.expired"
	}
	f.emit(kind, actor, scope, found.Target, found.Reason)
	return f.sync(ctx, token, scope)
}

func (f *firewall) signal() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

func (f *firewall) run(ctx context.Context) {
	f.background(ctx)
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			f.background(ctx)
		case <-f.wake:
			f.background(ctx)
		case ip := <-f.detections:
			f.evaluate(ctx, ip)
		}
	}
}

func (f *firewall) background(ctx context.Context) {
	cfg, _, err := f.config(ctx)
	if err != nil {
		return
	}
	for _, s := range cfg.Scopes {
		f.maintainScope(ctx, s)
	}
}

func (f *firewall) cleanupPending(ctx context.Context) bool {
	var pending int
	_ = f.db.reader.QueryRowContext(ctx, "SELECT value FROM firewall_state WHERE key='cleanup_pending'").Scan(&pending)
	return pending == 1
}

func (f *firewall) maintainScope(ctx context.Context, s firewallScope) {
	if ctx.Err() != nil || !f.lock.TryLock() {
		return
	}
	defer f.lock.Unlock()
	cfg, secrets, err := f.config(ctx)
	if err != nil || secrets.Cloudflare == "" {
		return
	}
	s, err = findScope(cfg, s.Kind, s.ID)
	if err != nil {
		return
	}
	now := time.Now().Unix()
	work, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_, checked, failure, err := f.snapshot(work, s)
	if err == nil && (now-checked >= int64(cfg.SyncSeconds) || failure != "") {
		err = f.sync(work, secrets.Cloudflare, s)
	}
	if err == nil {
		var id, target, action string
		cleanup := f.cleanupPending(work) && !cfg.Automation
		err = f.db.reader.QueryRowContext(work, `SELECT id,target,CASE WHEN expires>0 AND expires<=? THEN 'expire' ELSE 'cleanup' END
    FROM firewall_owned WHERE kind=? AND scope=? AND id<>'' AND ((expires>0 AND expires<=?) OR (? AND origin='automated'))
    ORDER BY expires>0 DESC,expires,id LIMIT 1`, now, s.Kind, s.ID, now, cleanup).Scan(&id, &target, &action)
		if err == nil {
			if err = f.remove(work, secrets.Cloudflare, s, id, "system", action); err != nil {
				_ = f.audit(work, "system", action, s, target, "", err.Error())
				f.invalidate(work, s, err.Error())
			}
		}
		if cleanup {
			_, _ = f.db.writer.ExecContext(work, "DELETE FROM firewall_state WHERE key='cleanup_pending' AND NOT EXISTS (SELECT 1 FROM firewall_owned WHERE origin='automated')")
		}
	}

}

func (f *firewall) emit(event, actor string, scope firewallScope, target, reason string) {
	if f.notify != nil {
		f.notify.enqueueFirewall(firewallDelivery{event, actor, scope, target, reason, time.Now().Unix()})
	}
}

func statusError(err error) int {
	var upstream providerError
	if errors.As(err, &upstream) {
		if upstream.Status == 429 {
			return 429
		}
		return 502
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return 504
	}
	return 400
}

func validateSecret(value string) error {
	if len(value) > 512 || strings.ContainsAny(value, "\r\n\t ") {
		return fmt.Errorf("Invalid credential format")
	}
	return nil
}
