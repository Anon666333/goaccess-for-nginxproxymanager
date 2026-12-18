package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const countryPhase = "http_request_firewall_custom"
const countryDescription = "GoAccess country restriction"
const countryCodes = " AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW "

var dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

type countryInput struct {
	Zone, Mode, ID, Ref string
	Countries, Hosts    []string
	WholeZone           bool
}
type countryRule struct {
	ID          string `json:"id,omitempty"`
	Ref         string `json:"ref"`
	Description string `json:"description"`
	Expression  string `json:"expression"`
	Action      string `json:"action"`
	Enabled     bool   `json:"enabled"`
}
type countrySet struct {
	ID    string
	Rules []countryRule
}

func countryRef(expr string) string {
	return fmt.Sprintf("goaccess_geo_%x", sha256.Sum256([]byte(expr)))[:32]
}
func (r countryRule) managed() bool {
	return cloudflareID.MatchString(r.ID) && r.Action == "block" && r.Description == countryDescription && r.Ref == countryRef(r.Expression)
}

func wafSet(values []string) string {
	sort.Strings(values)
	return `{"` + strings.Join(values, `" "`) + `"}`
}

func (in countryInput) build(zone firewallScope) (countryRule, error) {
	var rule countryRule
	if len(in.Countries) == 0 || (in.Mode != "block" && in.Mode != "only") {
		return rule, errors.New("Choose a restriction and at least one country")
	}
	seen := map[string]bool{}
	for _, code := range in.Countries {
		if len(code) != 2 || !strings.Contains(countryCodes, " "+code+" ") || seen[code] {
			return rule, errors.New("Choose unique country codes")
		}
		seen[code] = true
	}
	expr := "(ip.src.country in " + wafSet(in.Countries) + ")"
	if in.Mode == "only" {
		expr = "not " + expr
	}
	if in.WholeZone != (len(in.Hosts) == 0) {
		return rule, errors.New("Specify exact hostnames or explicitly select the entire zone")
	}
	if !in.WholeZone {
		for _, host := range in.Hosts {
			name := strings.ToLower(zone.Name)
			if len(host) > 253 || seen[host] || (host != name && !strings.HasSuffix(host, "."+name)) {
				return rule, errors.New("Enter unique hostnames in " + zone.Name)
			}
			seen[host] = true
			for _, label := range strings.Split(host, ".") {
				if !dnsLabel.MatchString(label) {
					return rule, errors.New("Use DNS hostnames without wildcards, ports or paths")
				}
			}
		}
		expr = "(http.host in " + wafSet(in.Hosts) + ") and " + expr
	}
	if len(expr) > 4096 {
		return rule, errors.New("Too many hostnames for one Cloudflare expression")
	}
	return countryRule{Action: "block", Description: countryDescription, Enabled: true, Expression: expr, Ref: countryRef(expr)}, nil
}

func (f *firewall) countries(ctx context.Context, cfg firewallConfig, token, actor, method string, in countryInput) (any, error) {
	zone, err := findScope(cfg, "zones", in.Zone)
	if err != nil || !zone.valid() || token == "" {
		return nil, errors.New("Configure a Cloudflare token and managed zone first")
	}
	base := "/zones/" + zone.ID + "/rulesets"
	var set countrySet
	_, err = f.cf.call(ctx, token, "GET", base+"/phases/"+countryPhase+"/entrypoint", nil, &set)
	if err != nil && err != (providerError{404, "Cloudflare"}) {
		return nil, err
	}
	if err == nil && !cloudflareID.MatchString(set.ID) {
		return nil, errors.New("Invalid Cloudflare ruleset")
	}
	managed := func() []countryRule {
		rules := []countryRule{}
		for _, r := range set.Rules {
			if r.managed() {
				rules = append(rules, r)
			}
		}
		return rules
	}
	if method == "GET" {
		return managed(), nil
	}
	path := base + "/" + set.ID + "/rules"
	var payload any
	var rule countryRule
	switch method {
	case "POST":
		rule, err = in.build(zone)
		if err != nil {
			return nil, err
		}
		for _, r := range set.Rules {
			if r.Ref == rule.Ref || r.Expression == rule.Expression {
				return nil, errors.New("This expression already exists in Cloudflare. Refresh the rules before continuing")
			}
		}
		payload = rule
		if set.ID == "" {
			path = base
			payload = map[string]any{"name": "Zone custom rules", "kind": "zone", "phase": countryPhase, "rules": []countryRule{rule}}
		}
	case "DELETE":
		for _, r := range managed() {
			if r.ID == in.ID && r.Ref == in.Ref {
				rule = r
			}
		}
		if rule.ID == "" {
			return nil, errors.New("Managed rule changed or missing. Refresh before removing")
		}
		path += "/" + rule.ID
	default:
		return nil, errors.New("Unsupported country operation")
	}
	action := "country-" + strings.ToLower(method)
	if err = f.audit(ctx, actor, action, zone, zone.Name, rule.Expression, "requested"); err != nil {
		return nil, err
	}
	set = countrySet{}
	_, err = f.cf.call(ctx, token, method, path, payload, &set)
	if err == nil {
		confirmed := method == "DELETE"
		for _, r := range set.Rules {
			if method == "DELETE" && r.ID == rule.ID {
				confirmed = false
			}
			if method == "POST" && r.managed() && r.Enabled && r.Ref == rule.Ref {
				confirmed = true
			}
		}
		if !confirmed || !cloudflareID.MatchString(set.ID) || set.Rules == nil {
			err = errors.New("Cloudflare change unconfirmed. Reload before retrying")
		}
	}
	if err != nil {
		_ = f.audit(ctx, actor, action, zone, zone.Name, rule.Expression, err.Error())
		return nil, err
	}
	return managed(), f.audit(ctx, actor, action, zone, zone.Name, rule.Expression, "confirmed")
}
