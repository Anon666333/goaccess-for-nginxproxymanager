package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"time"
)

// Use the same fresh snapshots as visitor profiles. Bind the ranges together so
// a large Cloudflare inventory cannot exceed the SQL parameter limit.
func (s *Server) firewallRequestFilter(ctx context.Context, f Filters, v url.Values) (Filters, error) {
	status := v.Get("firewall")
	if status == "" {
		return f, nil
	}
	if !contains([]string{"blocked", "no_matching_block", "unknown", "unconfigured"}, status) {
		return f, errors.New("invalid firewall status")
	}
	cfg, secrets, err := s.firewall.config(ctx)
	if err != nil {
		return f, err
	}
	configured := secrets.Cloudflare != "" && len(cfg.Scopes) > 0
	if !configured || status == "unconfigured" {
		if !configured && status == "unconfigured" {
			return f, nil
		}
		return withCondition(f, "0"), nil
	}
	type bounds struct {
		Lo, Hi string
		V6     bool
	}
	ranges := []bounds{}
	seen := map[string]bool{}
	incomplete := false
	for _, scope := range cfg.Scopes {
		blocks, checked, failure, err := s.firewall.snapshot(ctx, scope)
		if err != nil {
			return f, err
		}
		if failure != "" || time.Now().Unix()-checked > int64(cfg.SyncSeconds)+60 {
			incomplete = true
			continue
		}
		for _, block := range blocks {
			if seen[block.Target] {
				continue
			}
			prefix, err := canonicalTarget(block.Target)
			if err != nil {
				continue
			}
			lo, hi := prefixRange(prefix)
			seen[block.Target] = true
			ranges = append(ranges, bounds{hex.EncodeToString(lo[:]), hex.EncodeToString(hi[:]), prefix.Addr().Is6()})
		}
	}
	if (status == "unknown" && !incomplete) || (status == "no_matching_block" && incomplete) {
		return withCondition(f, "0"), nil
	}
	if len(ranges) == 0 {
		if status == "blocked" {
			return withCondition(f, "0"), nil
		}
		return f, nil
	}
	raw, err := json.Marshal(ranges)
	if err != nil {
		return f, err
	}
	operator := " IN "
	if status != "blocked" {
		operator = " NOT IN "
	}
	return withCondition(f, "id"+operator+`(SELECT r.id FROM json_each(?) b CROSS JOIN requests r
		WHERE r.address BETWEEN unhex(b.value->>'Lo') AND unhex(b.value->>'Hi')
		AND (NOT (b.value->>'V6') OR instr(r.ip,':')>0))`, string(raw)), nil
}
