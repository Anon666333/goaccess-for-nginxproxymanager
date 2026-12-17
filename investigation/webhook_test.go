package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func privateListener(t *testing.T) (net.Listener, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("private-interface integration runs on Linux to avoid a Windows Firewall prompt")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		p, e := netip.ParsePrefix(addr.String())
		if e != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() {
			continue
		}
		host := p.Addr().String()
		if l, e := net.Listen("tcp4", net.JoinHostPort(host, "0")); e == nil {
			return l, host
		}
	}
	t.Skip("no bindable private IPv4 address on this test runner")
	return nil, ""
}

func TestWebhookAddressValidation(t *testing.T) {
	u, _ := url.Parse("http://n8n:5678/webhook/goaccess-security")
	d := webhookDestination{ApprovedHost: "n8n", PrivateCIDR: "172.23.0.0/24", AllowHTTP: true}
	approved1 := netip.MustParseAddr("172.23.0.21")
	approved2 := netip.MustParseAddr("172.23.0.22")
	for _, c := range []struct {
		addresses []netip.Addr
		allowed   bool
	}{
		{[]netip.Addr{approved1}, true}, {[]netip.Addr{approved2}, true},
		{[]netip.Addr{approved1, netip.MustParseAddr("127.0.0.1")}, false},
		{[]netip.Addr{approved1, netip.MustParseAddr("169.254.169.254")}, false},
		{[]netip.Addr{netip.MustParseAddr("172.24.0.2")}, false},
		{[]netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}, false},
		{[]netip.Addr{netip.MustParseAddr("8.8.8.8")}, false}, {nil, false},
	} {
		ips, err := webhookAddresses(context.Background(), func(_ context.Context, network, host string) ([]netip.Addr, error) {
			if host != "n8n" || network != "ip" {
				t.Fatalf("unexpected lookup for %s %s", network, host)
			}
			return c.addresses, nil
		}, u, d)
		if (err == nil) != c.allowed || (err == nil && len(ips) != 1) {
			t.Fatalf("unexpected policy result %v %v", ips, err)
		}
	}
	input := webhookInput{webhookDestination: webhookDestination{Name: "n8n", Enabled: true, Attempts: 3, BackoffSeconds: 2, Severity: 1}}
	for _, address := range []string{"http://n8n:5678/webhook/goaccess", "https://127.0.0.1/", "https://169.254.169.254/", "https://[fd00:ec2::254]/", "https://metadata.google.internal/", "https://user:password@example.net/", "https://example.net:25/", "https://example.net/?token=secret", "file:///etc/passwd"} {
		input.URL = address
		if _, err := validWebhook(input, false); err == nil {
			t.Fatalf("accepted invalid webhook address %s", address)
		}
	}
}

func TestWebhookRejectsUntrustedHTTPSAndRedirects(t *testing.T) {
	l, host := privateListener(t)
	replied := atomic.Int32{}
	tls := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		replied.Add(1)
		w.WriteHeader(204)
	}))
	tls.Listener.Close()
	tls.Listener = l
	tls.StartTLS()
	defer tls.Close()
	u, _ := url.Parse(tls.URL)
	d := webhookDestination{ApprovedHost: host}
	if _, err := sendWebhook(context.Background(), webhookClient(u, d), webhookSecrets{URL: tls.URL}, "tls", []byte("{}")); err == nil || replied.Load() != 0 {
		t.Fatal("an untrusted certificate reached the webhook handler")
	}
	l, host = privateListener(t)
	httpServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/next" {
			replied.Add(1)
			w.WriteHeader(204)
			return
		}
		http.Redirect(w, r, "/next", http.StatusTemporaryRedirect)
	}))
	httpServer.Listener.Close()
	httpServer.Listener = l
	httpServer.Start()
	defer httpServer.Close()
	u, _ = url.Parse(httpServer.URL)
	d = webhookDestination{ApprovedHost: host, AllowHTTP: true}
	code, err := sendWebhook(context.Background(), webhookClient(u, d), webhookSecrets{URL: httpServer.URL}, "redirect", []byte("{}"))
	if err == nil || code != 307 || replied.Load() != 0 {
		t.Fatalf("redirect followed or incorrectly reported: %d %v", code, err)
	}
}

func TestWebhookPersistentRetryAndScopes(t *testing.T) {
	listener, host := privateListener(t)
	type observed struct {
		id, auth, signature string
		body                []byte
	}
	received := make(chan observed, 4)
	var requests atomic.Int32
	local := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- observed{r.Header.Get("X-GoAccess-Event-ID"), r.Header.Get("Authorization"), r.Header.Get("X-GoAccess-Signature"), body}
		if requests.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	}))
	local.Listener.Close()
	local.Listener = listener
	local.Start()
	defer local.Close()
	dir := t.TempDir()
	ctx := context.Background()
	open := func() (*Store, *Notifier) {
		t.Helper()
		db, err := openStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		n, err := openNotifier(db, &Metrics{}, "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.writer.Close(); db.reader.Close() })
		return db, n
	}
	db, n := open()
	s := newServer(db, &Metrics{}, n)
	s.user, s.password, s.authRequired = "operator", "fixture", true
	input := webhookInput{webhookDestination: webhookDestination{Name: "Local n8n", Enabled: true, Events: []string{"firewall.blocked"}, Severity: 2,
		Attempts: 3, BackoffSeconds: 2, ApprovedHost: host, AllowHTTP: true}, webhookSecrets: webhookSecrets{URL: local.URL + "/hidden",
		Headers: map[string]string{"Authorization": "Bearer fixture-secret"}, Signing: "fixture-signing"}}
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	w := operatorRequest(s, "POST", "webhooks/destinations", string(body))
	if w.Code != 200 {
		t.Fatalf("create destination %d %s", w.Code, w.Body)
	}
	var created map[string]string
	if err = json.Unmarshal(w.Body.Bytes(), &created); err != nil || created["id"] == "" {
		t.Fatalf("missing ID: %s", w.Body)
	}
	w = operatorRequest(s, "GET", "webhooks/health", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Local n8n") || strings.Contains(w.Body.String(), "fixture-secret") || strings.Contains(w.Body.String(), "/hidden") {
		t.Fatalf("invalid redacted list: %d %s", w.Code, w.Body)
	}
	var cipher []byte
	if err = db.reader.QueryRow("SELECT encrypted FROM webhook_destinations WHERE id=?", created["id"]).Scan(&cipher); err != nil ||
		bytes.Contains(cipher, []byte("fixture-secret")) || bytes.Contains(cipher, []byte(local.URL)) {
		t.Fatal("credential encryption failed", err)
	}
	if w = operatorRequest(s, "POST", "tokens", `{"Label":"hooks read","Scopes":["webhooks:read"]}`); w.Code != 201 {
		t.Fatalf("scope creation %d %s", w.Code, w.Body)
	}
	var credential map[string]any
	if err = json.Unmarshal(w.Body.Bytes(), &credential); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", apiPath+"webhooks/destinations", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+credential["token"].(string))
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 401 {
		t.Fatalf("read credential allowed write: %d", w.Code)
	}
	n.enqueueFirewall(firewallDelivery{Type: "firewall.unblocked", Target: "192.0.2.7", Timestamp: time.Now().Unix()})
	n.enqueueFirewall(firewallDelivery{Type: "firewall.blocked", Target: "192.0.2.7", Timestamp: time.Now().Unix()})
	var count int
	if err = db.reader.QueryRow("SELECT count(*) FROM webhook_deliveries").Scan(&count); err != nil || count != 1 {
		t.Fatalf("event filter %d %v", count, err)
	}
	limits, _ := n.limits(ctx)
	n.deliverBatch(ctx, limits)
	var state, eventID string
	var attempts int
	if err = db.reader.QueryRow("SELECT state,event_id,attempts FROM webhook_deliveries").Scan(&state, &eventID, &attempts); err != nil || state != "queued" || attempts != 1 {
		t.Fatalf("retry not persisted %s %d %v", state, attempts, err)
	}
	// Move the test clock's due timestamp into the past, then reopen storage and
	// dispatch through a new notifier instance.
	if _, err = db.writer.Exec("UPDATE webhook_deliveries SET due=0"); err != nil {
		t.Fatal(err)
	}
	db.reader.Close()
	db.writer.Close()
	db, n = open()
	n.deliverBatch(ctx, limits)
	if err = db.reader.QueryRow("SELECT state,attempts FROM webhook_deliveries").Scan(&state, &attempts); err != nil || state != "delivered" || attempts != 2 {
		t.Fatalf("restart retry failed %s %d %v", state, attempts, err)
	}
	for range 2 {
		select {
		case received := <-received:
			mac := hmac.New(sha256.New, []byte("fixture-signing"))
			mac.Write(received.body)
			if received.id != eventID || received.auth != "Bearer fixture-secret" ||
				received.signature != "sha256="+hex.EncodeToString(mac.Sum(nil)) ||
				!bytes.Contains(received.body, []byte(fmt.Sprintf(`"event_id":"%s"`, eventID))) {
				t.Fatal("delivery authentication or deduplication changed")
			}
		default:
			t.Fatal("expected real private HTTP delivery")
		}
	}
}
func TestImportExistingWebhookDestinationsOnce(t *testing.T) {
	i, _, _ := setupIngest(t)
	ctx := context.Background()
	cfg := defaults()
	cfg.WebhookEnabled = true
	cfg.WebhookSeverity = 3
	cfg.WebhookEvents = []string{"security", "firewall.expired"}
	if err := i.db.saveSettings(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	n, err := openNotifier(i.db, i.metrics, "https://hooks.example.test/hook?token=fixture", "https://hooks.example.test/hook?token=fixture", "")
	if err != nil {
		t.Fatal(err)
	}
	d, key, err := scanDestination(i.db.reader.QueryRowContext(ctx, "SELECT "+destinationFields+" FROM webhook_destinations"))
	if err != nil || !d.Enabled || d.Severity != 3 || !contains(d.Events, "firewall.expired") {
		t.Fatalf("bad import %+v %v", d, err)
	}
	secret, err := n.secret(d.ID, key)
	if err != nil || !strings.HasSuffix(secret.URL, "?token=fixture") {
		t.Fatal("legacy URL query was not preserved encrypted")
	}
	if _, err = i.db.writer.Exec("DELETE FROM webhook_destinations WHERE id=?", d.ID); err != nil {
		t.Fatal(err)
	}
	if n, err = openNotifier(i.db, i.metrics, "https://hooks.example.test/hook", "", ""); err != nil {
		t.Fatal(err)
	}
	count, _ := n.stats(ctx)
	if count != 0 {
		t.Fatal("environment import restored a deleted UI destination")
	}
}
func TestLegacyWebhookTestAfterDeliveryHistoryDeletion(t *testing.T) {
	i, _, _ := setupIngest(t)
	n, err := openNotifier(i.db, i.metrics, "https://hooks.example.test/test", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = i.db.writer.Exec(`INSERT INTO webhook_deliveries(id,destination,event_id,kind,payload,created,due,updated)
		SELECT 500,id,'old-event','security','{}',1,1,1 FROM webhook_destinations; DELETE FROM webhook_deliveries`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- n.testAll(ctx, Event{}) }()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err = <-done:
			if err != nil {
				t.Fatal(err)
			}
			return
		case <-ticker.C:
			// Simulate successful delivery after insertion. The Docker test
			// exercises the actual outbound HTTP path.
			if _, err = i.db.writer.ExecContext(ctx, "UPDATE webhook_deliveries SET state='delivered' WHERE state='queued' AND kind='test'"); err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("test delivery did not resolve")
		}
	}
}
