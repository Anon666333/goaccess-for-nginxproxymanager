package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type reputation struct {
	IPAddress, LastReportedAt, CountryCode, ISP string
	AbuseConfidenceScore, TotalReports          int
	Checked                                     int64
}

func (f *firewall) reputation(ctx context.Context, cfg firewallConfig, key, value string, lookup bool) (reputation, error) {
	var rep reputation
	ip, err := canonicalTarget(value)
	if err != nil || ip.Bits() != ip.Addr().BitLen() {
		return rep, errors.New("Enter one public IP address")
	}
	value = ip.Addr().String()
	var body []byte
	err = f.db.reader.QueryRowContext(ctx, "SELECT body FROM firewall_reputation WHERE ip=?", value).Scan(&body)
	if err == nil {
		err = json.Unmarshal(body, &rep)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return rep, err
	}
	now := time.Now()
	if !lookup || (rep.Checked > 0 && now.Unix()-rep.Checked < int64(cfg.ReputationHours)*3600) {
		return rep, nil
	}
	if key == "" {
		return rep, errors.New("AbuseIPDB is not configured")
	}
	if err = f.safe(ctx, ip); err != nil {
		return rep, err
	}
	var retry int64
	err = f.db.reader.QueryRowContext(ctx, "SELECT value FROM firewall_state WHERE key='abuse_retry'").Scan(&retry)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return rep, err
	}
	if retry > now.Unix() {
		return rep, providerError{429, "AbuseIPDB"}
	}
	day := "abuse:" + now.UTC().Format("2006-01-02")
	result, err := f.db.writer.ExecContext(ctx, `INSERT INTO firewall_state VALUES(?,1)
 ON CONFLICT(key) DO UPDATE SET value=value+1 WHERE value<?`, day, cfg.ReputationDaily)
	if err != nil {
		return rep, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return rep, err
	}
	if count != 1 {
		return rep, providerError{429, "AbuseIPDB daily budget"}
	}
	query := url.Values{"ipAddress": {value}, "maxAgeInDays": {"90"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.reputationURL+"?"+query.Encode(), nil)
	if err != nil {
		return rep, errors.New("Invalid AbuseIPDB request")
	}
	req.Header.Set("Key", key)
	req.Header.Set("Accept", "application/json")
	res, err := f.reputationHTTP.Do(req)
	if err != nil {
		return rep, errors.New("AbuseIPDB request did not complete")
	}
	defer res.Body.Close()
	if res.StatusCode == 429 || res.Header.Get("X-RateLimit-Remaining") == "0" {
		retry := providerRetry(res.Header, now).Unix()
		if reset, err := strconv.ParseInt(res.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil && reset > now.Unix() {
			retry = max(retry, reset)
		}
		_, _ = f.db.writer.ExecContext(ctx, "INSERT OR REPLACE INTO firewall_state VALUES('abuse_retry',?)", retry)
	}
	if res.StatusCode != 200 {
		return rep, providerError{res.StatusCode, "AbuseIPDB"}
	}
	var response struct{ Data reputation }
	if json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&response) != nil || response.Data.IPAddress != value ||
		response.Data.AbuseConfidenceScore < 0 || response.Data.AbuseConfidenceScore > 100 {
		return rep, errors.New("Invalid AbuseIPDB result")
	}
	response.Data.Checked = now.Unix()
	body, _ = json.Marshal(response.Data)
	tx, err := f.db.writer.BeginTx(ctx, nil)
	if err != nil {
		return rep, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO firewall_reputation VALUES(?,?,?)", value, now.Unix(), body); err != nil {
		return rep, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM firewall_reputation WHERE ip IN (SELECT ip FROM firewall_reputation ORDER BY checked DESC LIMIT -1 OFFSET 10000)"); err != nil {
		return rep, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM firewall_state WHERE key LIKE 'abuse:%' AND key<>?", day); err != nil {
		return rep, err
	}
	if err = tx.Commit(); err != nil {
		return rep, err
	}
	if rep.AbuseConfidenceScore < 80 && response.Data.AbuseConfidenceScore >= 80 {
		f.emit("firewall.reputation_threshold", "abuseipdb", firewallScope{}, value, "Abuse confidence score reached 80")
	}
	return response.Data, nil
}

type firewallCondition struct {
	Field, Value string
	Minimum      int
}

type firewallAutomation struct {
	ID                              int64
	Name, Kind, Scope, Logic        string
	Enabled, DryRun, Notify         bool
	Duration                        int64
	Window, Cooldown, Hourly, Daily int
	Conditions                      []firewallCondition
}

func (a firewallAutomation) validate(cfg firewallConfig) error {
	if clean(a.Name, 80) != a.Name || a.Name == "" || (a.Logic != "AND" && a.Logic != "OR") ||
		a.Window < 60 || a.Window > 3600 || a.Cooldown < 60 || a.Cooldown > 86400 ||
		a.Hourly < 1 || a.Hourly > 60 || a.Daily < a.Hourly || a.Daily > 250 ||
		(a.Duration != 0 && a.Duration < 60) || a.Duration > 365*86400 || len(a.Conditions) == 0 || len(a.Conditions) > 12 {
		return errors.New("Invalid automation name, logic, conditions, window, cooldown, duration or limits")
	}
	if _, err := findScope(cfg, a.Kind, a.Scope); err != nil {
		return err
	}
	for _, c := range a.Conditions {
		if len(c.Value) > 250 {
			return errors.New("Condition value exceeds 250 characters")
		}
		switch c.Field {
		case "severity", "occurrences", "request_rate", "failed_auth", "suspicious_endpoints", "targeted_services", "reputation":
			if c.Minimum < 1 || c.Minimum > 2000 || (c.Field == "severity" && c.Minimum > 3) || (c.Field == "reputation" && c.Minimum > 100) {
				return errors.New("Invalid condition minimum")
			}
		case "detection", "country", "asn", "provider":
			if c.Value == "" {
				return errors.New("Supply a condition value")
			}
		case "watchlist":
		case "ip":
			if _, err := canonicalTarget(c.Value); err != nil {
				return err
			}
		case "user_agent":
			if _, err := regexp.Compile(c.Value); err != nil || c.Value == "" {
				return errors.New("Enter a valid user-agent regular expression")
			}
		default:
			return errors.New("Unknown automation condition")
		}
	}
	return nil
}

func (f *firewall) rules(ctx context.Context) ([]firewallAutomation, error) {
	rows, err := f.db.reader.QueryContext(ctx, "SELECT id,body FROM firewall_automation ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rules := []firewallAutomation{}
	for rows.Next() {
		var id int64
		var body string
		var a firewallAutomation
		if err := rows.Scan(&id, &body); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(body), &a); err != nil {
			return nil, err
		}
		a.ID = id
		rules = append(rules, a)
	}
	return rules, rows.Err()
}

func (f *firewall) queueDetection(ip string) {
	select {
	case f.detections <- ip:
	default:
		f.dropped.Add(1)
	}
}

type automationEvidence struct {
	requests, occurrences, severity, failedAuth, suspicious, services int
	window                                                            int
	detection                                                         map[string]bool
	watch                                                             bool
	latest                                                            Request
	agents                                                            []string
	reputation                                                        reputation
}

func (f *firewall) evidence(ctx context.Context, ip string, window int) (automationEvidence, error) {
	now := time.Now().Unix()
	e := automationEvidence{window: window, detection: make(map[string]bool)}
	rows, err := f.db.reader.QueryContext(ctx, `SELECT `+requestColumns+` FROM requests
 WHERE ip=? AND time BETWEEN ? AND ? ORDER BY time DESC,id DESC LIMIT 2000`, ip, now-int64(window), now)
	if err != nil {
		return e, err
	}
	defer rows.Close()
	services := make(map[string]bool)
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return e, err
		}
		if e.requests == 0 {
			e.latest = r
		}
		e.requests++
		services[r.Service] = true
		if (r.Status == 401 || r.Status == 403) && r.Method == "POST" && authPath.MatchString(r.Path) {
			e.failedAuth++
		}
		if suspicious := sensitive.MatchString(r.Path); suspicious {
			e.suspicious++
		}
		if len(r.Indicators) > 0 {
			e.occurrences++
		}
		for _, name := range r.Indicators {
			e.detection[name] = true
			e.watch = e.watch || strings.HasPrefix(name, "watch:")
		}
		e.agents = append(e.agents, r.Agent)
	}
	if err = rows.Err(); err != nil {
		return e, err
	}
	e.services = len(services)
	err = f.db.reader.QueryRowContext(ctx, "SELECT coalesce(max(severity),0) FROM events WHERE ip=? AND last BETWEEN ? AND ?", ip, now-int64(window), now).Scan(&e.severity)
	return e, err
}

func (e automationEvidence) matches(c firewallCondition) bool {
	switch c.Field {
	case "severity":
		return e.severity >= c.Minimum
	case "occurrences":
		return e.occurrences >= c.Minimum
	case "request_rate":
		return e.requests*60 >= c.Minimum*e.window
	case "failed_auth":
		return e.failedAuth >= c.Minimum
	case "suspicious_endpoints":
		return e.suspicious >= c.Minimum
	case "targeted_services":
		return e.services >= c.Minimum
	case "country":
		return strings.EqualFold(e.latest.Country, c.Value)
	case "asn":
		return strconv.FormatUint(uint64(e.latest.ASN), 10) == c.Value
	case "provider":
		return strings.EqualFold(e.latest.Provider, c.Value)
	case "detection":
		return e.detection[c.Value]
	case "watchlist":
		return e.watch
	case "reputation":
		return e.reputation.AbuseConfidenceScore >= c.Minimum
	case "ip":
		rule, err := canonicalTarget(c.Value)
		ip, ipErr := canonicalTarget(e.latest.IP)
		return err == nil && ipErr == nil && rule.Contains(ip.Addr())
	case "user_agent":
		re, err := regexp.Compile(c.Value)
		if err != nil {
			return false
		}
		for _, agent := range e.agents {
			if re.MatchString(agent) {
				return true
			}
		}
	}
	return false
}

type automationEvaluation struct {
	IP, Status, Reputation string
	Time                   int64
	Rules                  []automationDecision
}

type conditionResult struct {
	firewallCondition
	Observed string
	Met      bool
}

func (e automationEvidence) check(c firewallCondition) conditionResult {
	r := conditionResult{firewallCondition: c, Met: e.matches(c)}
	switch c.Field {
	case "severity":
		r.Observed = strconv.Itoa(e.severity)
	case "occurrences":
		r.Observed = strconv.Itoa(e.occurrences)
	case "request_rate":
		r.Observed = strconv.FormatFloat(float64(e.requests*60)/float64(e.window), 'f', 3, 64) + " (" + strconv.Itoa(e.requests) + " requests)"
	case "failed_auth":
		r.Observed = strconv.Itoa(e.failedAuth)
	case "suspicious_endpoints":
		r.Observed = strconv.Itoa(e.suspicious)
	case "targeted_services":
		r.Observed = strconv.Itoa(e.services)
	case "country":
		r.Observed = e.latest.Country
	case "asn":
		if e.latest.ASN != 0 {
			r.Observed = strconv.FormatUint(uint64(e.latest.ASN), 10)
		}
	case "provider":
		r.Observed = e.latest.Provider
	case "ip":
		r.Observed = e.latest.IP
	case "reputation":
		r.Observed = "No current score"
		if e.reputation.Checked > 0 {
			r.Observed = strconv.Itoa(e.reputation.AbuseConfidenceScore)
		}
	case "detection":
		var names []string
		for name := range e.detection {
			names = append(names, name)
		}
		sort.Strings(names)
		r.Observed = strings.Join(names, ", ")
		if r.Observed == "" {
			r.Observed = "No detections"
		}
	case "watchlist", "user_agent":
		r.Observed = "No match"
		if r.Met {
			r.Observed = "Match found"
		}
	}
	if r.Observed == "" {
		r.Observed = "Unavailable"
	}
	return r
}

type automationDecision struct {
	Logic                         string
	Checks                        []conditionResult
	Name, Outcome, Detail         string
	Window, Occurrences, Severity int
}

func (f *firewall) evaluate(ctx context.Context, ip string) {
	if !f.lock.TryLock() {
		f.dropped.Add(1)
		return
	}
	defer f.lock.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	cfg, secrets, err := f.config(ctx)
	if err != nil || (!cfg.Automation && !cfg.AutoReputation) {
		return
	}
	evaluation, err := f.evaluateIP(ctx, cfg, secrets, ip, true)
	if err != nil {
		return
	}
	f.evaluationMu.Lock()
	defer f.evaluationMu.Unlock()
	const recentLimit = 25
	if len(f.evaluations) < recentLimit {
		f.evaluations = append(f.evaluations, automationEvaluation{})
	}
	copy(f.evaluations[1:], f.evaluations)
	f.evaluations[0] = evaluation
}

func (f *firewall) evaluateIP(ctx context.Context, cfg firewallConfig, secrets firewallSecrets, ip string, execute bool) (automationEvaluation, error) {
	target, err := canonicalTarget(ip)
	if err != nil || target.Bits() != target.Addr().BitLen() {
		return automationEvaluation{}, errors.New("Enter one IP address")
	}
	ip = target.Addr().String()
	result := automationEvaluation{IP: ip, Time: time.Now().Unix()}
	if err := f.safe(ctx, target); err != nil {
		result.Status = err.Error()
		return result, nil
	}
	lookup := execute && cfg.AutoReputation && secrets.AbuseIPDB != ""
	lookupContext, cancel := context.WithTimeout(ctx, 4*time.Second)
	rep, lookupErr := f.reputation(lookupContext, cfg, secrets.AbuseIPDB, ip, lookup)
	cancel()
	result.Reputation = "No fresh cache entry"
	if lookupErr != nil {
		result.Reputation = lookupErr.Error()
	} else if rep.Checked > 0 && time.Now().Unix()-rep.Checked < int64(cfg.ReputationHours)*3600 {
		result.Reputation = "Confidence " + strconv.Itoa(rep.AbuseConfidenceScore) + "/100"
	} else if execute && !lookup {
		result.Reputation = "No fresh cache entry; automatic lookup unavailable"
	}
	if execute && !cfg.Automation {
		result.Status = "Rule evaluation paused"
		return result, nil
	}
	rules, err := f.rules(ctx)
	if err != nil {
		result.Status = "Could not load rules"
		return result, nil
	}
	windows := make(map[int]automationEvidence)
	for _, rule := range rules {
		if ctx.Err() != nil {
			result.Status = "Evaluation did not finish"
			break
		}
		if execute && !rule.Enabled {
			continue
		}
		decision := f.evaluateRule(ctx, cfg, secrets, ip, rule, windows, rep, execute)
		result.Rules = append(result.Rules, decision)
	}
	if result.Status == "" && len(result.Rules) == 0 {
		result.Status = "No enabled rules"
	}
	return result, nil
}

func (f *firewall) evaluateRule(ctx context.Context, cfg firewallConfig, secrets firewallSecrets, ip string, rule firewallAutomation, windows map[int]automationEvidence, rep reputation, execute bool) (decision automationDecision) {
	decision = automationDecision{Name: rule.Name, Window: rule.Window, Logic: rule.Logic}
	if !rule.Enabled {
		decision.Outcome = "Disabled"
		return
	}
	if err := rule.validate(cfg); err != nil {
		decision.Outcome, decision.Detail = "Rule unavailable", err.Error()
		return
	}
	e, ok := windows[rule.Window]
	if !ok {
		var err error
		e, err = f.evidence(ctx, ip, rule.Window)
		if err != nil {
			decision.Outcome = "Could not read local evidence"
			return
		}
		windows[rule.Window] = e
	}
	decision.Occurrences, decision.Severity = e.occurrences, e.severity
	if e.occurrences < 2 || e.severity < 2 {
		decision.Outcome = "Insufficient local evidence"
		decision.Detail = "Requires two signaled requests and at least medium severity"
		return
	}
	if time.Now().Unix()-rep.Checked < int64(cfg.ReputationHours)*3600 {
		e.reputation = rep
	}
	matched := []string{}
	unmatched := []string{}
	for _, c := range rule.Conditions {
		check := e.check(c)
		decision.Checks = append(decision.Checks, check)
		if check.Met {
			matched = append(matched, c.Field)
		} else {
			unmatched = append(unmatched, c.Field)
		}
	}
	if len(matched) == 0 || (rule.Logic == "AND" && len(matched) != len(rule.Conditions)) {
		decision.Outcome, decision.Detail = "Conditions not met", strings.Join(unmatched, ", ")
		return
	}
	now := time.Now().Unix()
	actor := fmtRuleActor(rule.ID)
	var hourly, daily, last, globalHour, globalDay int64
	err := f.db.reader.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE actor=? AND time>=?),
   count(*) FILTER(WHERE actor=?), coalesce(max(time) FILTER(WHERE actor=? AND target=?),0),
   count(*) FILTER(WHERE time>=? AND action='automation'),count(*) FILTER(WHERE action='automation')
   FROM firewall_audit WHERE time>=? AND action IN ('automation','dry-run')`, actor, now-3600, actor, actor, ip, now-3600, now-86400).Scan(&hourly, &daily, &last, &globalHour, &globalDay)
	decision.Detail = strings.Join(matched, ", ")
	switch {
	case err != nil:
		decision.Outcome = "Could not read execution limits"
	case now-last < int64(rule.Cooldown):
		decision.Outcome = "IP cooldown active"
	case hourly >= int64(rule.Hourly) || daily >= int64(rule.Daily):
		decision.Outcome = "Rule limit reached"
	case !rule.DryRun && (globalHour >= 60 || globalDay >= 250):
		decision.Outcome = "Global block limit reached"
	}
	if decision.Outcome != "" {
		return
	}
	scope, _ := findScope(cfg, rule.Kind, rule.Scope)
	reason := rule.Name + " matched " + strings.Join(matched, ", ")
	if rule.DryRun {
		decision.Outcome = "Dry-run match"
		if execute {
			if err := f.audit(ctx, actor, "dry-run", scope, ip, reason, "matched"); err != nil {
				decision.Outcome = "Could not record dry run"
			} else if rule.Notify {
				f.emit("firewall.dry_run", actor, scope, ip, reason)
			}
		}
		return
	}
	if secrets.Cloudflare == "" {
		decision.Outcome = "Cloudflare token missing"
		return
	}
	if !execute {
		decision.Outcome = "Eligible for block attempt"
		return
	}
	if f.audit(ctx, actor, "automation", scope, ip, reason, "matched") != nil {
		decision.Outcome = "Could not record block attempt"
		return
	}
	if rule.Notify {
		f.emit("firewall.automation_triggered", actor, scope, ip, reason)
	}
	if err = f.block(ctx, secrets.Cloudflare, scope, ip, reason, actor, "automated", rule.Duration); err != nil {
		_ = f.audit(ctx, actor, "automation-result", scope, ip, reason, err.Error())
		decision.Outcome, decision.Detail = "Block not confirmed", err.Error()
		return
	}
	decision.Outcome = "Block accepted by Cloudflare"
	return
}

func fmtRuleActor(id int64) string { return "automation:" + strconv.FormatInt(id, 10) }

type securityActivity struct {
	CountsFromRecentEvents bool
	Events, Counts         json.RawMessage
	From, To               time.Time
	Sampled                bool
	CountError             string
}

func (f *firewall) activity(ctx context.Context, token string, scope firewallScope) (securityActivity, error) {
	if scope.Kind != "zones" || token == "" {
		return securityActivity{}, errors.New("Upstream security activity requires a managed zone and Cloudflare token")
	}
	now := time.Now().UTC()
	if cached, ok := f.activityCache[scope.ID]; ok && now.Sub(cached.To) < time.Minute {
		return cached, nil
	}
	variables := map[string]any{"zone": scope.ID, "filter": map[string]any{
		"datetime_geq": now.Add(-time.Hour).Format(time.RFC3339), "datetime_leq": now.Format(time.RFC3339),
		"action_in": []string{"block", "challenge", "jschallenge", "js_challenge", "managedchallenge", "managed_challenge", "drop", "connectionclose"},
	}}
	events, err := f.queryActivity(ctx, token, variables, "FirewallEventsAdaptiveFilter_InputObject",
		"firewallEventsAdaptive(limit:100,filter:$filter,orderBy:[datetime_DESC]) { datetime action source clientIP rayName }")
	if err != nil {
		return securityActivity{}, err
	}
	result := securityActivity{Events: events, From: now.Add(-time.Hour), To: now, Sampled: true}
	result.Counts, err = f.queryActivity(ctx, token, variables, "FirewallEventsAdaptiveGroupsFilter_InputObject",
		"firewallEventsAdaptiveGroups(limit:20,filter:$filter,orderBy:[count_DESC]) { count dimensions { action } }")
	if err != nil {
		result.CountError = "Grouped action counts are unavailable for this zone. Recent Cloudflare security events are shown below."
	}
	if len(f.activityCache) >= 12 {
		clear(f.activityCache)
	}
	f.activityCache[scope.ID] = result
	return result, nil
}

func (f *firewall) queryActivity(ctx context.Context, token string, variables map[string]any, filterType, selection string) (json.RawMessage, error) {
	if time.Now().Before(f.cf.retryAt) {
		return nil, providerError{429, "Cloudflare"}
	}
	query := "query Activity($zone: string,$filter: " + filterType + ") { viewer { zones(filter:{zoneTag:$zone}) { items:" + selection + " } } }"
	body, _ := json.Marshal(map[string]any{"query": query, "variables": variables})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.cf.base+"/graphql", bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("Invalid Cloudflare analytics request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := f.cf.http.Do(req)
	if err != nil {
		return nil, errors.New("Cloudflare analytics request did not complete")
	}
	defer res.Body.Close()
	if res.StatusCode == 429 {
		f.cf.retryAt = providerRetry(res.Header, time.Now())
	}
	if res.StatusCode != 200 {
		return nil, providerError{res.StatusCode, "Cloudflare analytics"}
	}
	var response struct {
		Errors []json.RawMessage
		Data   struct {
			Viewer struct {
				Zones []struct{ Items json.RawMessage }
			}
		}
	}
	if json.NewDecoder(io.LimitReader(res.Body, 512<<10)).Decode(&response) != nil || len(response.Errors) > 0 || len(response.Data.Viewer.Zones) != 1 {
		return nil, errors.New("Upstream security activity unavailable. Check Cloudflare analytics permissions and plan support.")
	}
	items := response.Data.Viewer.Zones[0].Items
	if len(items) == 0 || items[0] != '[' {
		return nil, errors.New("Invalid Cloudflare security event result")
	}
	return items, nil
}
func (activity securityActivity) exclude(prefixes []netip.Prefix) (securityActivity, error) {
	var events []json.RawMessage
	if err := json.Unmarshal(activity.Events, &events); err != nil {
		return activity, err
	}
	matching := make([]json.RawMessage, 0, len(events))
	byAction := make(map[string]int)
	for _, raw := range events {
		var event struct {
			IP     string `json:"clientIP"`
			Action string `json:"action"`
		}
		if err := json.Unmarshal(raw, &event); err != nil {
			return activity, err
		}
		if !excludedTarget(prefixes, event.IP) {
			matching = append(matching, raw)
			byAction[event.Action]++
		}
	}
	type group struct {
		Count      int               `json:"count"`
		Dimensions map[string]string `json:"dimensions"`
	}
	counts := make([]group, 0, len(byAction))
	for action, count := range byAction {
		counts = append(counts, group{count, map[string]string{"action": action}})
	}
	sort.Slice(counts, func(i, j int) bool {
		if counts[i].Count == counts[j].Count {
			return counts[i].Dimensions["action"] < counts[j].Dimensions["action"]
		}
		return counts[i].Count > counts[j].Count
	})
	activity.Events, _ = json.Marshal(matching)
	activity.Counts, _ = json.Marshal(counts)
	activity.CountError = ""
	activity.CountsFromRecentEvents = true
	return activity, nil
}
