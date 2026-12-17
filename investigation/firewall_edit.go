package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

func defaultBlockScope(cfg firewallConfig) string {
	if cfg.DefaultBlockScope != "" {
		return cfg.DefaultBlockScope
	}
	for _, scope := range cfg.Scopes {
		if scope.Kind == "accounts" {
			return scope.Kind + "/" + scope.ID
		}
	}
	if len(cfg.Scopes) == 1 {
		return cfg.Scopes[0].Kind + "/" + cfg.Scopes[0].ID
	}
	return ""
}

func blockScope(cfg firewallConfig, key string) (firewallScope, error) {
	kind, id, _ := strings.Cut(key, "/")
	return findScope(cfg, kind, id)
}

type firewallBlockEdit struct {
	Kind, Scope, ID string
	Reason          *string
	Expires         *int64
}

func (f *firewall) editBlock(ctx context.Context, token string, scope firewallScope, in firewallBlockEdit, actor string) (firewallBlock, error) {
	var result firewallBlock
	if !cloudflareID.MatchString(in.ID) {
		return result, errors.New("Invalid Cloudflare rule ID")
	}
	now := time.Now().Unix()
	if in.Expires != nil && *in.Expires != 0 && (*in.Expires <= now || *in.Expires > now+365*86400) {
		return result, errors.New("Choose a future expiration within 365 days, or use permanent")
	}
	var marker string
	err := f.db.reader.QueryRowContext(ctx, `SELECT target,reason,origin,expires,marker FROM firewall_owned
		WHERE kind=? AND scope=? AND id=?`, scope.Kind, scope.ID, in.ID).
		Scan(&result.Target, &result.Reason, &result.Origin, &result.Expires, &marker)
	if errors.Is(err, sql.ErrNoRows) {
		return result, errors.New("Only GoAccess-managed blocks can be edited here")
	}
	if err != nil {
		return result, err
	}
	result.ID, result.Scope = in.ID, scope
	var remote cfRule
	if _, err = f.cf.call(ctx, token, http.MethodGet, scope.path()+"/"+in.ID, nil, &remote); err != nil {
		return result, err
	}
	remoteTarget, remoteErr := canonicalTarget(remote.Configuration.Value)
	localTarget, localErr := canonicalTarget(result.Target)
	if remote.ID != in.ID || remote.Notes != marker || remote.Mode != "block" || remoteErr != nil || localErr != nil || remoteTarget != localTarget {
		return result, errors.New("Cloudflare rule ownership changed; synchronize before continuing")
	}
	result.Created = remote.Created
	if in.Reason != nil {
		result.Reason = strings.TrimSpace(clean(*in.Reason, 300))
	}
	if in.Expires != nil {
		result.Expires = *in.Expires
	}

	// Cloudflare keeps the same block and ownership marker. Save the app's
	// reason and expiration together with the corresponding snapshot and audit.
	tx, err := f.db.writer.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "UPDATE firewall_owned SET reason=?,expires=? WHERE marker=?", result.Reason, result.Expires, marker); err != nil {
		return result, err
	}
	var body string
	err = tx.QueryRowContext(ctx, "SELECT body FROM firewall_snapshot WHERE kind=? AND scope=?", scope.Kind, scope.ID).Scan(&body)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return result, err
	}
	if err == nil {
		var blocks []firewallBlock
		if err = json.Unmarshal([]byte(body), &blocks); err != nil {
			return result, err
		}
		for i := range blocks {
			b := &blocks[i]
			if b.ID == in.ID && b.Scope.Kind == scope.Kind && b.Scope.ID == scope.ID {
				b.Reason, b.Expires = result.Reason, result.Expires
				result = *b
				body, err := json.Marshal(blocks)
				if err != nil {
					return result, err
				}
				if _, err = tx.ExecContext(ctx, "UPDATE firewall_snapshot SET body=? WHERE kind=? AND scope=?", string(body), scope.Kind, scope.ID); err != nil {
					return result, err
				}
				break
			}
		}
	}
	if err = writeFirewallAudit(ctx, tx, actor, "block-edited", scope, result.Target, result.Reason, "accepted"); err != nil {
		return result, err
	}
	return result, tx.Commit()
}
