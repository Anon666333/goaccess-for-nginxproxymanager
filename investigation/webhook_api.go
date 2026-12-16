package main

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (s *Server) serveWebhooks(w http.ResponseWriter, r *http.Request, route string, operator bool, actor string) {
	n, ctx := s.notify, r.Context()
	if n == nil || n.db == nil {
		fail(w, 503, "Webhook storage is unavailable")
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		switch route {
		case "webhooks/health":
			rows, err := n.db.reader.QueryContext(ctx, "SELECT "+destinationFields+" FROM webhook_destinations ORDER BY id")
			if err != nil {
				dbError(w, err)
				return
			}
			defer rows.Close()
			out := []webhookDestination{}
			for rows.Next() {
				d, _, err := scanDestination(rows)
				if err != nil {
					dbError(w, err)
					return
				}
				if !operator {
					d.Origin, d.ApprovedHost, d.PrivateCIDR = "", "", ""
				}
				out = append(out, d)
			}
			if err = rows.Err(); err != nil {
				dbError(w, err)
				return
			}
			limits, err := n.limits(ctx)
			if err != nil {
				dbError(w, err)
				return
			}
			var queued, failed int
			err = n.db.reader.QueryRowContext(ctx, "SELECT count(*) FILTER(WHERE state='queued'),count(*) FILTER(WHERE state='failed') FROM webhook_deliveries").Scan(&queued, &failed)
			if err != nil {
				dbError(w, err)
				return
			}
			respond(w, 200, map[string]any{"destinations": out, "limits": limits, "queued": queued, "failed": failed, "ready": n.key != nil})
		case "webhooks/deliveries":
			f, err := filters(r.URL.Query())
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			id := r.URL.Query().Get("destination")
			state := r.URL.Query().Get("state")
			if state != "" && !contains([]string{"queued", "failed", "delivered", "cancelled"}, state) {
				fail(w, 400, "Unknown delivery state")
				return
			}
			rows, err := n.db.reader.QueryContext(ctx, `SELECT id,destination,event_id,kind,state,result,created,due,updated,attempts,status
				FROM webhook_deliveries WHERE (?='' OR destination=?) AND (?='' OR state=?) ORDER BY id DESC LIMIT ? OFFSET ?`,
				id, id, state, state, min(f.limit, 100)+1, f.offset)
			if err != nil {
				dbError(w, err)
				return
			}
			defer rows.Close()
			out := []deliveryHistory{}
			for rows.Next() {
				var d deliveryHistory
				if err = rows.Scan(&d.ID, &d.Destination, &d.EventID, &d.Kind, &d.State, &d.Result, &d.Created, &d.Due, &d.Updated, &d.Attempts, &d.Status); err != nil {
					dbError(w, err)
					return
				}
				out = append(out, d)
			}
			if err = rows.Err(); err != nil {
				dbError(w, err)
				return
			}
			respond(w, 200, page(out, min(f.limit, 100)))
		case "webhooks/audit":
			if !operator {
				fail(w, 403, "Administrator access required")
				return
			}
			rows, err := n.db.reader.QueryContext(ctx, "SELECT time,actor,action,destination,name FROM webhook_audit ORDER BY id DESC LIMIT 100")
			if err != nil {
				dbError(w, err)
				return
			}
			defer rows.Close()
			type entry struct {
				Time                             int64
				Actor, Action, Destination, Name string
			}
			out := []entry{}
			for rows.Next() {
				var e entry
				if err = rows.Scan(&e.Time, &e.Actor, &e.Action, &e.Destination, &e.Name); err != nil {
					dbError(w, err)
					return
				}
				out = append(out, e)
			}
			if err = rows.Err(); err != nil {
				dbError(w, err)
				return
			}
			respond(w, 200, out)
		default:
			fail(w, 404, "Webhook view not found")
		}
		return
	}
	if !operator {
		fail(w, 403, "Administrator access required")
		return
	}
	if !n.mu.TryLock() {
		fail(w, 409, "Deliveries are in progress. Retry in a few seconds.")
		return
	}
	defer n.mu.Unlock()
	var in webhookInput
	var limits webhookLimits
	if r.Method == http.MethodPost {
		switch route {
		case "webhooks/destinations":
			if !readJSON(w, r, &in) {
				return
			}
		case "webhooks/limits":
			if !readJSON(w, r, &limits) {
				return
			}
		}
	}
	id := r.URL.Query().Get("id")
	tx, err := n.db.writer.BeginTx(ctx, nil)
	if err != nil {
		dbError(w, err)
		return
	}
	defer tx.Rollback()
	switch {
	case route == "webhooks/destinations" && r.Method == http.MethodPost:
		in.Name = strings.TrimSpace(clean(in.Name, 100))
		in.ApprovedHost = strings.TrimSpace(strings.ToLower(in.ApprovedHost))
		in.PrivateCIDR = strings.TrimSpace(in.PrivateCIDR)
		var previous *webhookSecrets
		legacy := false
		if in.ID != "" {
			stored, encrypted, e := scanDestination(tx.QueryRowContext(ctx, "SELECT "+destinationFields+" FROM webhook_destinations WHERE id=?", in.ID))
			if errors.Is(e, sql.ErrNoRows) {
				fail(w, 404, "Destination not found")
				return
			}
			if e != nil {
				dbError(w, e)
				return
			}
			old, e := n.secret(in.ID, encrypted)
			if e != nil {
				fail(w, 503, e.Error())
				return
			}
			previous = &old
			if in.ApprovedHost == "*legacy*" {
				fail(w, 400, "Use the exact approved hostname or IP")
				return
			}
			if in.URL == "" {
				in.URL = old.URL
			}
			legacy = in.URL == old.URL && (strings.Contains(old.URL, "?") || stored.ApprovedHost == "*legacy*")
			if legacy && in.ApprovedHost == "" && stored.ApprovedHost == "*legacy*" {
				in.ApprovedHost = stored.ApprovedHost
			}
			if in.Headers == nil {
				in.Headers = old.Headers
			}
			if in.Signing == "" {
				in.Signing = old.Signing
			}
		}
		if in.ClearHeaders {
			in.Headers = nil
		}
		if in.ClearSigning {
			in.Signing = ""
		}
		u, e := validWebhook(in, legacy)
		if e != nil {
			fail(w, 400, e.Error())
			return
		}
		id, err = n.putDestination(ctx, tx, in, u, actor, previous)
		if err != nil {
			fail(w, 400, "Destination could not be saved. Check the 16-destination limit and storage health.")
			return
		}
	case route == "webhooks/destinations" && r.Method == http.MethodDelete:
		var name string
		err = tx.QueryRowContext(ctx, "DELETE FROM webhook_destinations WHERE id=? RETURNING name", id).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			fail(w, 404, "Destination not found")
			return
		}
		if err == nil {
			err = webhookAudit(ctx, tx, actor, "delete", id, name)
		}
	case route == "webhooks/test" && r.Method == http.MethodPost:
		if id == "" {
			fail(w, 400, "Select a destination")
			return
		}
		var recent int
		err = tx.QueryRowContext(ctx, "SELECT count(*) FROM webhook_deliveries WHERE destination=? AND kind='test' AND created>=?", id, time.Now().Unix()-15).Scan(&recent)
		if err != nil {
			dbError(w, err)
			return
		}
		if recent > 0 {
			fail(w, 429, "Wait 15 seconds before sending another test")
			return
		}
		now := time.Now().Unix()
		kind, body := securityWebhook(Event{First: now, Last: now, DetectedAt: now}, true)
		var count int64
		count, err = n.enqueue(ctx, tx, kind, 3, body, id)
		if err == nil && count == 0 {
			fail(w, 409, "Destination is missing or the queue is full")
			return
		}
		if err == nil {
			err = webhookAudit(ctx, tx, actor, "test", id, "")
		}
	case route == "webhooks/retry" && r.Method == http.MethodPost:
		delivery, e := strconv.ParseInt(id, 10, 64)
		if e != nil || delivery < 1 {
			fail(w, 400, "Invalid delivery ID")
			return
		}
		now := time.Now().Unix()
		var destination string
		err = tx.QueryRowContext(ctx, `UPDATE webhook_deliveries SET state='queued',attempts=0,due=?,updated=?,result=''
			WHERE id=? AND state='failed' AND (SELECT count(*) FROM webhook_deliveries WHERE state='queued')<(SELECT capacity FROM webhook_config WHERE id=1)
			RETURNING destination`, now, now, delivery).Scan(&destination)
		if errors.Is(err, sql.ErrNoRows) {
			fail(w, 409, "Delivery is unavailable for retry or the queue is full")
			return
		}
		if err == nil {
			err = webhookAudit(ctx, tx, actor, "retry", destination, "")
		}
	case route == "webhooks/limits" && r.Method == http.MethodPost:
		if limits.Concurrency < 1 || limits.Concurrency > 4 || limits.RetentionDays < 1 || limits.RetentionDays > 90 || limits.Capacity < 16 || limits.Capacity > 8192 {
			fail(w, 400, "Choose 1–4 concurrent deliveries, 1–90 retention days, and a capacity of 16–8192")
			return
		}
		_, err = tx.ExecContext(ctx, "UPDATE webhook_config SET concurrency=?,retention=?,capacity=? WHERE id=1", limits.Concurrency, limits.RetentionDays, limits.Capacity)
		if err == nil {
			err = webhookAudit(ctx, tx, actor, "limits", "", "")
		}
	default:
		fail(w, 405, "Webhook action not supported")
		return
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		dbError(w, err)
		return
	}
	n.signal()
	respond(w, 200, map[string]string{"id": id})
}
