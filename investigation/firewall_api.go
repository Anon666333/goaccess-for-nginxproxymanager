package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const firewallRead = "firewall:read"
const firewallWrite = "firewall:write"

type firewallAudit struct {
	ID, Time                                           int64
	Actor, Action, Kind, Scope, Target, Reason, Result string
}

type firewallHealth struct {
	Scope   firewallScope
	Checked int64
	Error   string
}

func firewallOperation(method, route string) bool {
	return (method == http.MethodPost && (route == "firewall/blocks" || route == "firewall/trusted" || route == "firewall/reputation")) ||
		(method == http.MethodDelete && (route == "firewall/blocks" || route == "firewall/trusted")) ||
		(method == http.MethodPatch && route == "firewall/blocks")
}

func (s *Server) serveFirewall(w http.ResponseWriter, r *http.Request, route string, operator bool, actor string) {
	f := s.firewall
	ctx := r.Context()
	write := r.Method != http.MethodGet && r.Method != http.MethodHead
	// Reads use immutable SQLite snapshots. Cloudflare operations are serialized and
	// rejected promptly while a worker holds the slot.
	if route == "firewall/access-preview" {
		if !operator || r.Method != "POST" {
			fail(w, 403, "Operator required")
			return
		}
		var in countryInput
		if !readJSON(w, r, &in) {
			return
		}
		if !take(s.expensive) {
			fail(w, 429, "Too many concurrent investigations")
			return
		}
		defer func() { <-s.expensive }()
		cfg, _, err := f.config(ctx)
		if err != nil {
			fail(w, 503, err.Error())
			return
		}
		result, err := f.accessPreview(ctx, cfg, in)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		respond(w, 200, result)
		return
	}
	if write || route == "firewall/activity" || route == "firewall/countries" {
		if !f.lock.TryLock() {
			fail(w, 429, "Firewall is busy; retry shortly")
			return
		}
		defer f.lock.Unlock()
	}
	cfg, secrets, err := f.config(ctx)
	if err != nil && route == "firewall/settings" && !write {
		respond(w, 200, map[string]any{"Config": cfg, "EncryptionReady": f.key != nil, "Error": err.Error()})
		return
	}
	if err != nil {
		fail(w, 503, err.Error())
		return
	}
	if !write {
		if !take(s.expensive) {
			fail(w, 429, "Too many concurrent investigations; retry shortly")
			return
		}
		defer func() { <-s.expensive }()
		result, err := f.read(ctx, r, route, cfg, secrets, operator)
		if err != nil {
			fail(w, statusError(err), err.Error())
			return
		}
		respond(w, 200, result)
		return
	}
	result, err := f.mutate(w, r, route, cfg, secrets, actor)
	if errors.Is(err, errResponseWritten) {
		return
	}
	if err != nil {
		fail(w, statusError(err), err.Error())
		return
	}
	if result == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	respond(w, http.StatusOK, result)
}

func (f *firewall) read(ctx context.Context, r *http.Request, route string, cfg firewallConfig, secrets firewallSecrets, operator bool) (any, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["exclude"]) > 1 {
		return nil, errors.New("Invalid query encoding or exclusion filter")
	}
	exclusions, err := parseExclusions(q.Get("exclude"))
	if err != nil {
		return nil, err
	}
	switch route {
	case "firewall/countries":
		if !operator {
			return nil, errors.New("Operator required")
		}
		return f.countries(ctx, cfg, secrets.Cloudflare, "", "GET", countryInput{Zone: q.Get("scope"), Inventory: q.Get("inventory") == "1"})
	case "firewall/settings":
		if !operator {
			return nil, errors.New("Operator required")
		}
		return map[string]any{"Config": cfg, "EncryptionReady": f.key != nil, "CloudflareConfigured": secrets.Cloudflare != "", "AbuseIPDBConfigured": secrets.AbuseIPDB != ""}, nil
	case "firewall/health", "firewall/blocks", "firewall/status":
		var prefixValue string
		var targets map[string]netip.Addr
		states := map[string]string{}
		if route == "firewall/status" {
			if ips, batch := q["ips"]; batch {
				if len(ips) != 1 || q.Has("ip") {
					return nil, errors.New("Use either ip or ips")
				}
				addresses := strings.Split(ips[0], ",")
				if len(addresses) > 100 {
					return nil, errors.New("Enter up to 100 IP addresses")
				}
				targets = make(map[string]netip.Addr, len(addresses))
				for _, value := range addresses {
					p, err := canonicalTarget(value)
					switch {
					case err != nil || p.Bits() != p.Addr().BitLen():
						states[value] = "unknown"
					case excludedTarget(exclusions, p.Addr().String()):
						states[value] = "excluded"
					default:
						targets[value] = p.Addr()
					}
				}
			} else {
				p, err := canonicalTarget(q.Get("ip"))
				if err != nil || p.Bits() != p.Addr().BitLen() {
					return nil, errors.New("Enter one IP address")
				}
				prefixValue = p.Addr().String()
			}
		}
		targetExcluded := prefixValue != "" && excludedTarget(exclusions, prefixValue)
		enabled := secrets.Cloudflare != "" && len(cfg.Scopes) > 0
		health := []firewallHealth{}
		all := []firewallBlock{}
		lastKnown := []firewallBlock{}
		unknown := false
		seen := make(map[string]bool)
		for _, scope := range cfg.Scopes {
			blocks, checked, failure, err := f.snapshot(ctx, scope)
			if err != nil {
				return nil, err
			}
			if time.Now().Unix()-checked > int64(cfg.SyncSeconds)+60 && failure == "" {
				failure = "Synchronization overdue"
			}
			health = append(health, firewallHealth{scope, checked, failure})
			unknown = unknown || failure != ""
			if route == "firewall/health" || targetExcluded {
				continue
			}
			for _, block := range blocks {
				if excludedTarget(exclusions, block.Target) {
					continue
				}
				if targets != nil {
					if enabled && failure == "" {
						if p, err := canonicalTarget(block.Target); err == nil {
							for value, addr := range targets {
								if p.Contains(addr) {
									states[value] = "blocked"
									delete(targets, value)
								}
							}
						}
					}
					continue
				}
				if prefixValue != "" {
					p, err := canonicalTarget(block.Target)
					ip, _ := canonicalTarget(prefixValue)
					if err != nil || !p.Contains(ip.Addr()) {
						continue
					}
				}
				if q.Get("scope") != "" && q.Get("scope") != block.Scope.ID {
					continue
				}
				if q.Get("origin") != "" && q.Get("origin") != block.Origin {
					continue
				}
				search := strings.ToLower(q.Get("search"))
				if !strings.Contains(strings.ToLower(block.Target+" "+block.Reason+" "+block.Provider+" "+block.Country+" "+scope.Name), search) {
					continue
				}
				if failure != "" {
					lastKnown = append(lastKnown, block)
				} else if !seen[block.ID] {
					seen[block.ID] = true
					all = append(all, block)
				}
			}
		}
		state := "unconfigured"
		if enabled {
			state = "no_matching_block"
			if unknown {
				state = "unknown"
			}
			if len(all) > 0 {
				state = "blocked"
			}
		}
		if targetExcluded {
			state = "excluded"
		}
		if targets != nil {
			for value := range targets {
				states[value] = state
			}
			return map[string]any{"States": states, "Scopes": cfg.Scopes, "DefaultBlockScope": defaultBlockScope(cfg)}, nil
		}
		sort.SliceStable(all, func(i, j int) bool {
			if q.Get("sort") == "target" {
				return all[i].Target < all[j].Target
			}
			return all[i].Created > all[j].Created
		})
		offset, _ := strconv.Atoi(q.Get("offset"))
		offset = max(0, min(offset, len(all)))
		result := map[string]any{"Health": health, "Configured": enabled, "ReputationConfigured": secrets.AbuseIPDB != "", "Automation": cfg.Automation, "CleanupPending": f.cleanupPending(ctx), "Scopes": cfg.Scopes, "DefaultBlockScope": defaultBlockScope(cfg), "SecurityActivity": cfg.SecurityActivity}
		if route != "firewall/health" {
			result["Items"] = all[offset:min(offset+100, len(all))]
			result["More"] = offset+100 < len(all)
			result["LastKnown"] = lastKnown[:min(len(lastKnown), 100)]
			result["State"] = state
		}
		return result, nil
	case "firewall/trusted":
		rows, err := f.db.reader.QueryContext(ctx, "SELECT target,reason FROM firewall_trusted ORDER BY target")
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		result := []map[string]string{}
		for rows.Next() {
			var target, reason string
			if err = rows.Scan(&target, &reason); err != nil {
				return nil, err
			}
			result = append(result, map[string]string{"Target": target, "Reason": reason})
		}
		return result, rows.Err()
	case "firewall/reputation":
		return f.reputation(ctx, cfg, secrets.AbuseIPDB, q.Get("ip"), false)
	case "firewall/rules":
		return f.rules(ctx)
	case "firewall/automation":
		f.evaluationMu.Lock()
		recent := append([]automationEvaluation{}, f.evaluations...)
		f.evaluationMu.Unlock()
		items := recent[:0]
		for _, item := range recent {
			if !excludedTarget(exclusions, item.IP) {
				items = append(items, item)
			}
		}
		return map[string]any{"Items": items, "Dropped": f.dropped.Load(), "Queued": len(f.detections),
			"Automation": cfg.Automation, "AutoReputation": cfg.AutoReputation, "ReputationConfigured": secrets.AbuseIPDB != "",
			"EncryptionReady": f.key != nil}, nil
	case "firewall/automation-preview":
		return f.evaluateIP(ctx, cfg, secrets, q.Get("ip"), false)
	case "firewall/audit", "firewall/executions":
		offset, _ := strconv.ParseInt(q.Get("offset"), 10, 64)
		where := excludeTargets(Filters{}, "target", exclusions)
		if route == "firewall/executions" {
			where = withCondition(where, "actor LIKE 'automation:%'")
		}
		rows, err := f.db.reader.QueryContext(ctx, "SELECT id,time,actor,action,kind,scope,target,reason,result FROM firewall_audit"+where.where+" ORDER BY id DESC LIMIT 101 OFFSET ?", append(where.args, max(0, min(1000000, offset)))...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		result := []firewallAudit{}
		for rows.Next() {
			var entry firewallAudit
			if err = rows.Scan(&entry.ID, &entry.Time, &entry.Actor, &entry.Action, &entry.Kind, &entry.Scope, &entry.Target, &entry.Reason, &entry.Result); err != nil {
				return nil, err
			}
			result = append(result, entry)
		}
		return map[string]any{"Items": result[:min(100, len(result))], "More": len(result) > 100}, rows.Err()
	case "firewall/activity":
		if !cfg.SecurityActivity {
			return nil, errors.New("Enable Cloudflare security activity in Settings")
		}
		scope, err := findScope(cfg, "zones", q.Get("scope"))
		if err != nil {
			return nil, err
		}
		activity, err := f.activity(ctx, secrets.Cloudflare, scope)
		if err != nil || len(exclusions) == 0 {
			return activity, err
		}
		return activity.exclude(exclusions)
	}
	return nil, errors.New("Unknown firewall endpoint")
}

var errResponseWritten = errors.New("response already written")

type firewallSettingsInput struct {
	Config                          firewallConfig
	Cloudflare, AbuseIPDB           string
	ClearCloudflare, ClearAbuseIPDB bool
}

type firewallMutation struct {
	Kind, Scope, ID, Target, Reason string
	Duration                        int64
	Confirm                         bool
}

func (f *firewall) mutate(w http.ResponseWriter, r *http.Request, route string, cfg firewallConfig, secrets firewallSecrets, actor string) (any, error) {
	ctx := r.Context()
	if route == "firewall/countries" {
		var in countryInput
		if !readJSON(w, r, &in) {
			return nil, errResponseWritten
		}
		return f.countries(ctx, cfg, secrets.Cloudflare, actor, r.Method, in)
	}
	if route == "firewall/automation" && r.Method == http.MethodPost {
		var input struct{ Automation, AutoReputation bool }
		if !readJSON(w, r, &input) {
			return nil, errResponseWritten
		}
		if input.Automation && f.cleanupPending(ctx) {
			return nil, errors.New("Wait for automated block cleanup to complete before enabling automation")
		}
		if input.AutoReputation && secrets.AbuseIPDB == "" {
			return nil, errors.New("Configure an AbuseIPDB API key in Settings first")
		}
		cfg.Automation, cfg.AutoReputation = input.Automation, input.AutoReputation
		if err := f.save(ctx, cfg, secrets); err != nil {
			return nil, err
		}
		state := fmt.Sprintf("Rule evaluation: %t, automatic AbuseIPDB: %t", cfg.Automation, cfg.AutoReputation)
		return nil, f.audit(ctx, actor, "automation-config", firewallScope{}, "", state, "accepted")
	}
	if route == "firewall/automation-disable" && r.Method == http.MethodPost {
		cfg.Automation = false
		if err := f.save(ctx, cfg, secrets); err != nil {
			return nil, err
		}
		return nil, f.audit(ctx, actor, "automation-disabled", firewallScope{}, "", "", "accepted")
	}
	if route == "firewall/settings" || route == "firewall/discover" {
		if r.Method != http.MethodPost {
			return nil, errors.New("Use POST for Cloudflare settings")
		}
		var input firewallSettingsInput
		if !readJSON(w, r, &input) {
			return nil, errResponseWritten
		}
		if validateSecret(input.Cloudflare) != nil || validateSecret(input.AbuseIPDB) != nil {
			return nil, errors.New("Invalid provider credential format")
		}
		changed := input.Cloudflare != "" && input.Cloudflare != secrets.Cloudflare
		if input.Cloudflare != "" {
			secrets.Cloudflare = input.Cloudflare
		}
		if route == "firewall/discover" {
			if secrets.Cloudflare == "" {
				return nil, errors.New("Enter a Cloudflare API token")
			}
			return f.cf.discover(ctx, secrets.Cloudflare)
		}
		if input.AbuseIPDB != "" {
			secrets.AbuseIPDB = input.AbuseIPDB
		}
		if input.ClearAbuseIPDB {
			secrets.AbuseIPDB = ""
		}
		next := input.Config
		if next.Automation && f.cleanupPending(ctx) {
			return nil, errors.New("Wait for automated block cleanup to complete before enabling automation")
		}
		if input.ClearCloudflare {
			if len(next.Scopes) != 0 {
				return nil, errors.New("Deselect all managed scopes before removing the Cloudflare API token")
			}
			secrets.Cloudflare = ""
		}
		if next.SyncSeconds < 60 || next.SyncSeconds > 3600 || next.ReputationHours < 1 || next.ReputationHours > 720 ||
			next.ReputationDaily < 1 || next.ReputationDaily > 10000 || len(next.Scopes) > 12 {
			return nil, errors.New("Invalid sync interval, reputation limits or scope count (maximum 12)")
		}
		for _, scope := range cfg.Scopes {
			if _, err := findScope(next, scope.Kind, scope.ID); err != nil {
				owned, err := f.owned(ctx, scope)
				if err != nil {
					return nil, err
				}
				if len(owned) > 0 {
					return nil, errors.New("Remove GoAccess-managed blocks before removing their scope")
				}
			}
		}
		if next.DefaultBlockScope != "" {
			if _, err := blockScope(next, next.DefaultBlockScope); err != nil {
				return nil, errors.New("Select a managed scope as the default for blocking")
			}
		}
		seen := make(map[string]bool)
		for index, scope := range next.Scopes {
			if !scope.valid() || seen[scope.Kind+scope.ID] || secrets.Cloudflare == "" {
				return nil, errors.New("Select distinct Cloudflare account or zone scopes and configure an API token")
			}
			seen[scope.Kind+scope.ID] = true
			next.Scopes[index].Name = clean(scope.Name, 200)
			if !cloudflareID.MatchString(scope.Account) {
				next.Scopes[index].Account = ""
			}
			if _, err := findScope(cfg, scope.Kind, scope.ID); err != nil || changed {
				if _, err = f.cf.call(ctx, secrets.Cloudflare, http.MethodGet, scope.path()+"?per_page=1", nil, nil); err != nil {
					return nil, err
				}
			}
		}
		if err := f.save(ctx, next, secrets); err != nil {
			return nil, err
		}
		for _, scope := range next.Scopes {
			f.invalidate(ctx, scope, "Synchronization pending")
		}
		f.signal()
		return nil, f.audit(ctx, actor, "settings", firewallScope{}, "", "", "accepted")
	}
	if route == "firewall/rules" {
		rule := firewallAutomation{Duration: -1}
		if !readJSON(w, r, &rule) {
			return nil, errResponseWritten
		}
		if rule.ID < 0 {
			return nil, errors.New("Invalid automation ID")
		}
		var result sql.Result
		var err error
		action := "automation-config"
		switch r.Method {
		case http.MethodPost:
			if err = rule.validate(cfg); err != nil {
				return nil, err
			}
			body, _ := json.Marshal(rule)
			if rule.ID == 0 {
				result, err = f.db.writer.ExecContext(ctx, "INSERT INTO firewall_automation(body) SELECT ? WHERE (SELECT count(*) FROM firewall_automation)<16", body)
				if err == nil {
					rule.ID, err = result.LastInsertId()
				}
			} else {
				result, err = f.db.writer.ExecContext(ctx, "UPDATE firewall_automation SET body=? WHERE id=?", body, rule.ID)
			}
		case http.MethodDelete:
			result, err = f.db.writer.ExecContext(ctx, "DELETE FROM firewall_automation WHERE id=?", rule.ID)
			action = "automation-deleted"
		default:
			return nil, errors.New("Use POST or DELETE for automation rules")
		}
		if err != nil {
			return nil, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n != 1 {
			return nil, errors.New("Automation rule is missing or the rule limit has been reached")
		}
		return rule, f.audit(ctx, actor, action, firewallScope{Kind: rule.Kind, ID: rule.Scope}, "", fmtRuleActor(rule.ID)+" "+rule.Name, "accepted")
	}
	if route == "firewall/blocks" && r.Method == http.MethodPatch {
		var input firewallBlockEdit
		if !readJSON(w, r, &input) {
			return nil, errResponseWritten
		}
		scope, err := findScope(cfg, input.Kind, input.Scope)
		if err != nil {
			return nil, err
		}
		if secrets.Cloudflare == "" {
			return nil, errors.New("Cloudflare is not configured")
		}
		return f.editBlock(ctx, secrets.Cloudflare, scope, input, actor)
	}
	var input firewallMutation
	if !readJSON(w, r, &input) {
		return nil, errResponseWritten
	}
	if route == "firewall/trusted" {
		prefix, err := canonicalTarget(input.Target)
		if err != nil {
			return nil, err
		}
		reason := clean(input.Reason, 300)
		action := "trusted-added"
		switch r.Method {
		case http.MethodPost:
			result, err := f.db.writer.ExecContext(ctx, "INSERT OR IGNORE INTO firewall_trusted SELECT ?,? WHERE (SELECT count(*) FROM firewall_trusted)<512", prefix.String(), reason)
			if err != nil {
				return nil, err
			}
			if n, _ := result.RowsAffected(); n != 1 {
				return nil, errors.New("Trusted address already exists or the allowlist is full")
			}
		case http.MethodDelete:
			action = "trusted-removed"
			if _, err = f.db.writer.ExecContext(ctx, "DELETE FROM firewall_trusted WHERE target=?", prefix.String()); err != nil {
				return nil, err
			}
		default:
			return nil, errors.New("Use POST or DELETE for trusted addresses")
		}
		return nil, f.audit(ctx, actor, action, firewallScope{}, prefix.String(), reason, "accepted")
	}
	if route == "firewall/reputation" && r.Method == http.MethodPost {
		return f.reputation(ctx, cfg, secrets.AbuseIPDB, input.Target, true)
	}
	if secrets.Cloudflare == "" {
		return nil, errors.New("Cloudflare is not configured")
	}
	if route == "firewall/sync" && r.Method == http.MethodPost {
		for _, scope := range cfg.Scopes {
			f.invalidate(ctx, scope, "Synchronization requested")
		}
		f.signal()
		return map[string]string{"Status": "queued"}, nil
	}
	if route == "firewall/cleanup" && r.Method == http.MethodPost {
		if !input.Confirm || cfg.Automation {
			return nil, errors.New("Disable automation and explicitly confirm cleanup")
		}
		var remaining int
		if err := f.db.reader.QueryRowContext(ctx, "SELECT count(*) FROM firewall_owned WHERE origin='automated'").Scan(&remaining); err != nil {
			return nil, err
		}
		if remaining > 0 {
			if _, err := f.db.writer.ExecContext(ctx, "INSERT OR REPLACE INTO firewall_state VALUES('cleanup_pending',1)"); err != nil {
				return nil, err
			}
			f.signal()
		}
		if err := f.audit(ctx, actor, "cleanup-requested", firewallScope{}, "", "", "queued"); err != nil {
			return nil, err
		}
		return map[string]any{"Remaining": remaining}, nil
	}
	if route == "firewall/blocks" {
		scopeKey := input.Kind + "/" + input.Scope
		if r.Method == http.MethodPost && input.Kind == "" && input.Scope == "" {
			scopeKey = defaultBlockScope(cfg)
		}
		scope, err := blockScope(cfg, scopeKey)
		if err != nil {
			return nil, err
		}
		if r.Method == http.MethodPost {
			err = f.block(ctx, secrets.Cloudflare, scope, input.Target, input.Reason, actor, "manual", input.Duration)
		} else if r.Method == http.MethodDelete {
			err = f.remove(ctx, secrets.Cloudflare, scope, input.ID, actor, "unblock")
		} else {
			return nil, errors.New("Use POST, PATCH or DELETE for blocks")
		}
		if err != nil {
			_ = f.audit(ctx, actor, "block-operation", scope, clean(input.Target, 80), "", err.Error())
		}
		return nil, err
	}
	return nil, fmt.Errorf("Unknown firewall action")
}
