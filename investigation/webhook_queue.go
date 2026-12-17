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
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const webhookSchema = `
CREATE TABLE IF NOT EXISTS webhook_destinations (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL, body TEXT NOT NULL, encrypted BLOB NOT NULL,
 last_success INTEGER NOT NULL DEFAULT 0, last_failure INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS webhook_config (
 id INTEGER PRIMARY KEY CHECK(id=1), imported INTEGER NOT NULL DEFAULT 0,
 concurrency INTEGER NOT NULL DEFAULT 2, retention INTEGER NOT NULL DEFAULT 14,
 capacity INTEGER NOT NULL DEFAULT 1024
);
INSERT OR IGNORE INTO webhook_config(id) VALUES(1);
CREATE TABLE IF NOT EXISTS webhook_deliveries (
 id INTEGER PRIMARY KEY AUTOINCREMENT, destination TEXT NOT NULL REFERENCES webhook_destinations(id) ON DELETE CASCADE,
 event_id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL, created INTEGER NOT NULL, due INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'queued', status INTEGER NOT NULL DEFAULT 0,
 result TEXT NOT NULL DEFAULT '', updated INTEGER NOT NULL, UNIQUE(destination,event_id)
);
CREATE INDEX IF NOT EXISTS webhook_due ON webhook_deliveries(state,due,id);
CREATE INDEX IF NOT EXISTS webhook_destination_history ON webhook_deliveries(destination,id DESC);
CREATE TABLE IF NOT EXISTS webhook_audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
 destination TEXT NOT NULL, name TEXT NOT NULL
);
PRAGMA user_version=5;`

type Notifier struct {
	db      *Store
	key     cipher.AEAD
	metrics *Metrics
	wake    chan struct{}
	// Serialize edits with delivery so disabling or changing a destination takes effect
	// before another outbound request can use the previous configuration.
	mu sync.RWMutex
}

type webhookLimits struct{ Concurrency, RetentionDays, Capacity int }

type deliveryHistory struct {
	ID                                        int64
	Destination, EventID, Kind, State, Result string
	Created, Due, Updated                     int64
	Attempts, Status                          int
}

func webhookKey(db *Store) (cipher.AEAD, error) {
	path := filepath.Join(filepath.Dir(db.path), "webhook.key")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		var count int
		if err = db.reader.QueryRow("SELECT count(*) FROM webhook_destinations").Scan(&count); err != nil {
			return nil, err
		}
		if count > 0 {
			return nil, errors.New("restore webhook.key from backup before using existing destinations")
		}
		raw = make([]byte, 32)
		if _, err = rand.Read(raw); err != nil {
			return nil, err
		}
		file, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return nil, e
		}
		_, err = file.Write(raw)
		if err == nil {
			err = file.Sync()
		}
		if e = file.Close(); err == nil {
			err = e
		}
	}
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 {
		return nil, errors.New("invalid webhook.key")
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func openNotifier(db *Store, m *Metrics, target, additional, private string) (*Notifier, error) {
	n := &Notifier{db: db, metrics: m, wake: make(chan struct{}, 1)}
	key, err := webhookKey(db)
	if err != nil {
		return n, err
	}
	n.key = key
	return n, n.importLegacy(target, additional, private)
}

func randomWebhookID() (string, error) {
	var raw [16]byte
	_, err := rand.Read(raw[:])
	return hex.EncodeToString(raw[:]), err
}

func (n *Notifier) importLegacy(target, additional, private string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := n.db.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var imported bool
	if err = tx.QueryRowContext(ctx, "SELECT imported FROM webhook_config WHERE id=1").Scan(&imported); err != nil {
		return err
	}
	if imported {
		return nil
	}
	addresses := []string{}
	for _, address := range append([]string{target}, strings.Split(additional, ",")...) {
		address = strings.TrimSpace(address)
		if address != "" && !contains(addresses, address) {
			addresses = append(addresses, address)
		}
	}
	if len(addresses) > 4 {
		return errors.New("import supports at most four legacy destinations")
	}
	cfg := n.db.settingsNow()
	for i, address := range addresses {
		d := webhookDestination{Name: fmt.Sprintf("Imported webhook %d", i+1), Enabled: cfg.WebhookEnabled, Events: cfg.WebhookEvents,
			Severity: cfg.WebhookSeverity, Attempts: 3, BackoffSeconds: 2}
		if private != "" {
			ip, e := netip.ParseAddr(private)
			if e != nil || !ip.Unmap().IsPrivate() {
				return errors.New("invalid legacy private webhook IP")
			}
			ip = ip.Unmap()
			d.ApprovedHost = "*legacy*"
			d.PrivateCIDR = netip.PrefixFrom(ip, ip.BitLen()).String()
		}
		input := webhookInput{webhookDestination: d, webhookSecrets: webhookSecrets{URL: address}}
		u, e := validWebhook(input, true)
		if e != nil {
			return e
		}
		if _, err = n.putDestination(ctx, tx, input, u, "migration", nil); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE webhook_config SET imported=1 WHERE id=1"); err != nil {
		return err
	}
	return tx.Commit()
}

func scanDestination(row scanner) (webhookDestination, []byte, error) {
	var d webhookDestination
	var body string
	var encrypted []byte
	var id, name string
	var enabled bool
	var success, failure int64
	err := row.Scan(&id, &name, &enabled, &body, &encrypted, &success, &failure)
	if err == nil {
		err = json.Unmarshal([]byte(body), &d)
	}
	d.ID, d.Name, d.Enabled, d.LastSuccess, d.LastFailure = id, name, enabled, success, failure
	return d, encrypted, err
}

const destinationFields = "id,name,enabled,body,encrypted,last_success,last_failure"

func (n *Notifier) secret(id string, encrypted []byte) (webhookSecrets, error) {
	var s webhookSecrets
	if n.key == nil || len(encrypted) < n.key.NonceSize() {
		return s, errors.New("webhook credentials are unavailable")
	}
	size := n.key.NonceSize()
	data, err := n.key.Open(nil, encrypted[:size], encrypted[size:], []byte(id))
	if err != nil {
		return s, errors.New("webhook credentials could not be decrypted")
	}
	return s, json.Unmarshal(data, &s)
}

func (n *Notifier) putDestination(ctx context.Context, tx *sql.Tx, input webhookInput, u *url.URL, actor string, old *webhookSecrets) (string, error) {
	d := input.webhookDestination
	id, action := d.ID, "update"
	var err error
	if id == "" {
		action = "create"
		id, err = randomWebhookID()
		if err != nil {
			return "", err
		}
	}
	d.Origin = u.Scheme + "://" + u.Host
	d.HeadersSet, d.Signed = len(input.Headers) > 0, input.Signing != ""
	d.ID, d.Name, d.Enabled, d.LastSuccess, d.LastFailure = "", "", false, 0, 0
	body, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(input.webhookSecrets)
	if err != nil {
		return "", err
	}
	if n.key == nil {
		return "", errors.New("webhook credentials are unavailable")
	}
	nonce := make([]byte, n.key.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", err
	}
	encrypted := n.key.Seal(nonce, nonce, plain, []byte(id))
	res, err := tx.ExecContext(ctx, `INSERT INTO webhook_destinations(id,name,enabled,body,encrypted)
		SELECT ?,?,?,?,? WHERE ?='update' OR (SELECT count(*) FROM webhook_destinations)<16
		ON CONFLICT(id) DO UPDATE SET name=excluded.name,enabled=excluded.enabled,body=excluded.body,encrypted=excluded.encrypted`,
		id, input.Name, input.Enabled, string(body), encrypted, action)
	if err != nil {
		return "", err
	}
	if count, _ := res.RowsAffected(); count != 1 {
		return "", errors.New("maximum of 16 webhook destinations")
	}
	if old != nil && old.URL != input.URL {
		if _, err = tx.ExecContext(ctx, "UPDATE webhook_deliveries SET state='cancelled',result='destination URL changed',updated=? WHERE destination=? AND state IN ('queued','failed')", time.Now().Unix(), id); err != nil {
			return "", err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE webhook_destinations SET last_success=0,last_failure=0 WHERE id=?", id); err != nil {
			return "", err
		}
	}
	return id, webhookAudit(ctx, tx, actor, action, id, input.Name)
}

func webhookAudit(ctx context.Context, tx *sql.Tx, actor, action, id, name string) error {
	if _, err := tx.ExecContext(ctx, "INSERT INTO webhook_audit(time,actor,action,destination,name) VALUES(?,?,?,?,?)",
		time.Now().Unix(), clean(actor, 128), action, id, name); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM webhook_audit WHERE id <= (SELECT max(id)-2000 FROM webhook_audit)")
	return err
}

func (n *Notifier) stats(ctx context.Context) (int, int) {
	if n == nil || n.db == nil {
		return 0, 0
	}
	var total, enabled int
	_ = n.db.reader.QueryRowContext(ctx, "SELECT count(*),count(*) FILTER(WHERE enabled) FROM webhook_destinations").Scan(&total, &enabled)
	return total, enabled
}

func (n *Notifier) signal() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

func (n *Notifier) enqueue(ctx context.Context, tx *sql.Tx, kind string, severity int, payload any, destination string) (int64, error) {
	id, err := randomWebhookID()
	if err != nil {
		return 0, err
	}
	body, err := deliveryJSON(payload, id)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := tx.ExecContext(ctx, `INSERT INTO webhook_deliveries(destination,event_id,kind,payload,created,due,updated)
		SELECT id,?,?,?,?,?,? FROM webhook_destinations WHERE
		(?='test' AND (id=? OR ?='')) OR
		(?<>'test' AND enabled AND ?>=json_extract(body,'$.Severity') AND EXISTS(SELECT 1 FROM json_each(body,'$.Events') WHERE value=?))
		ORDER BY id LIMIT max(0,(SELECT capacity FROM webhook_config WHERE id=1)-(SELECT count(*) FROM webhook_deliveries WHERE state='queued'))`,
		id, kind, body, now, now, now, kind, destination, destination, kind, severity, kind)
	if err != nil {
		return 0, err
	}
	count, err := res.RowsAffected()
	if count == 0 && kind != "test" && n.metrics != nil {
		var eligible bool
		_ = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM webhook_destinations WHERE enabled
			AND ?>=json_extract(body,'$.Severity') AND EXISTS(SELECT 1 FROM json_each(body,'$.Events') WHERE value=?))`, severity, kind).Scan(&eligible)
		if eligible {
			n.metrics.DroppedNotifications.Add(1)
		}
	}
	return count, err
}

func (n *Notifier) enqueueFirewall(event firewallDelivery) {
	if n == nil || n.db == nil || n.key == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	tx, err := n.db.writer.BeginTx(ctx, nil)
	if err == nil {
		defer tx.Rollback()
		_, err = n.enqueue(ctx, tx, event.Type, 3, event, "")
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		n.metrics.DroppedNotifications.Add(1)
		return
	}
	n.signal()
}

func (n *Notifier) limits(ctx context.Context) (webhookLimits, error) {
	var limits webhookLimits
	err := n.db.reader.QueryRowContext(ctx, "SELECT concurrency,retention,capacity FROM webhook_config WHERE id=1").
		Scan(&limits.Concurrency, &limits.RetentionDays, &limits.Capacity)
	return limits, err
}

func (n *Notifier) cleanup(ctx context.Context, l webhookLimits) {
	cut := time.Now().AddDate(0, 0, -l.RetentionDays).Unix()
	_, _ = n.db.writer.ExecContext(ctx, `DELETE FROM webhook_deliveries WHERE id IN
		(SELECT id FROM webhook_deliveries WHERE created<? ORDER BY id LIMIT 1024)
		OR id IN (SELECT id FROM webhook_deliveries WHERE state<>'queued' ORDER BY id DESC LIMIT 1024 OFFSET 4096)`, cut)
}

func (n *Notifier) run(ctx context.Context) {
	if n.key == nil {
		return
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var lastCleanup time.Time
	for {
		l, err := n.limits(ctx)
		if err == nil {
			if time.Since(lastCleanup) >= time.Minute {
				n.cleanup(ctx, l)
				lastCleanup = time.Now()
			}
			n.deliverBatch(ctx, l)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-n.wake:
		}
	}
}

func (n *Notifier) deliverBatch(ctx context.Context, l webhookLimits) {
	rows, err := n.db.reader.QueryContext(ctx, `SELECT q.id FROM webhook_deliveries q JOIN webhook_destinations d ON d.id=q.destination
		WHERE q.state='queued' AND q.due<=? AND (d.enabled OR q.kind='test') ORDER BY q.due,q.id LIMIT ?`, time.Now().Unix(), l.Concurrency)
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	var batch sync.WaitGroup
	for _, id := range ids {
		batch.Go(func() { n.deliver(ctx, id) })
	}
	batch.Wait()
}

func (n *Notifier) deliver(ctx context.Context, id int64) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	var destination, eventID, kind, payload string
	var attempts int
	err := n.db.reader.QueryRowContext(ctx, "SELECT destination,event_id,kind,payload,attempts FROM webhook_deliveries WHERE id=? AND state='queued'", id).
		Scan(&destination, &eventID, &kind, &payload, &attempts)
	if err != nil {
		return
	}
	d, encrypted, err := scanDestination(n.db.reader.QueryRowContext(ctx, "SELECT "+destinationFields+" FROM webhook_destinations WHERE id=?", destination))
	if err != nil || (!d.Enabled && kind != "test") {
		return
	}
	secret, err := n.secret(d.ID, encrypted)
	var status int
	if err == nil {
		u, e := url.Parse(secret.URL)
		if e == nil {
			status, err = sendWebhook(ctx, webhookClient(u, d), secret, eventID, []byte(payload))
		} else {
			err = errors.New("invalid stored destination")
		}
	}
	if ctx.Err() != nil {
		return
	}
	now, state, result, due := time.Now().Unix(), "delivered", "accepted", int64(0)
	column := "last_success"
	attempts++
	if err != nil {
		column = "last_failure"
		result = err.Error()
		state = "failed"
		if attempts < d.Attempts && kind != "test" && (status == 0 || status == 408 || status == 429 || status >= 500) {
			state = "queued"
			due = now + min(3600, int64(d.BackoffSeconds)<<(attempts-1))
		}
	}
	tx, err := n.db.writer.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, "UPDATE webhook_deliveries SET state=?,result=?,status=?,updated=?,due=?,attempts=? WHERE id=?", state, result, status, now, due, attempts, id)
	if err == nil {
		_, err = tx.ExecContext(ctx, "UPDATE webhook_destinations SET "+column+"=? WHERE id=?", now, destination)
	}
	if err == nil {
		_ = tx.Commit()
	}
}

func (n *Notifier) testAll(ctx context.Context, e Event) error {
	if n == nil || n.key == nil {
		return errors.New("webhook credentials are unavailable")
	}
	tx, err := n.db.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	kind, body := securityWebhook(e, true)
	count, err := n.enqueue(ctx, tx, kind, 3, body, "")
	if err != nil {
		return err
	}
	if count == 0 {
		return errors.New("configure a destination or wait for space in the webhook queue")
	}
	var eventID string
	if err = tx.QueryRowContext(ctx, "SELECT event_id FROM webhook_deliveries WHERE id=last_insert_rowid()").Scan(&eventID); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	n.signal()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		var delivered, failed int64
		err = n.db.reader.QueryRowContext(ctx, "SELECT count(*) FILTER(WHERE state='delivered'),count(*) FILTER(WHERE state='failed') FROM webhook_deliveries WHERE kind='test' AND event_id=?", eventID).Scan(&delivered, &failed)
		if err != nil {
			return errors.New("test delivery result is unavailable")
		}
		if failed > 0 {
			return errors.New("a test delivery failed; check webhook delivery history")
		}
		if delivered == count {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("test delivery is queued; check webhook delivery history for its result")
		case <-ticker.C:
		}
	}
}
