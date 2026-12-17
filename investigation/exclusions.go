package main

import (
	"database/sql/driver"
	"errors"
	"net/netip"
	"strings"

	"modernc.org/sqlite"
)

const maxExclusions = 32

func parseExclusions(value string) ([]netip.Prefix, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	entries := strings.Split(value, ",")
	if len(entries) > maxExclusions {
		return nil, errors.New("exclude accepts up to 32 IP addresses or CIDRs")
	}
	prefixes := make([]netip.Prefix, 0, len(entries))
	seen := make(map[netip.Prefix]bool)
	for _, entry := range entries {
		p, err := canonicalTarget(entry)
		if err != nil {
			return nil, errors.New("exclude must be a comma-separated list of IPv4 addresses, IPv6 addresses or CIDRs")
		}
		if !seen[p] {
			prefixes = append(prefixes, p)
			seen[p] = true
		}
	}
	return prefixes, nil
}

// An excluded range hides narrower firewall targets it completely covers.
func excludedTarget(prefixes []netip.Prefix, target string) bool {
	if len(prefixes) == 0 {
		return false
	}
	value, err := canonicalTarget(target)
	if err != nil {
		return false
	}
	for _, p := range prefixes {
		if p.Bits() <= value.Bits() && p.Contains(value.Addr()) {
			return true
		}
	}
	return false
}

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("ip_within_range", 2, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		target, ok := args[0].(string)
		rangeText, rangeOK := args[1].(string)
		if !ok || !rangeOK {
			return false, nil
		}
		prefix, err := netip.ParsePrefix(rangeText)
		return err == nil && excludedTarget([]netip.Prefix{prefix}, target), nil
	})
}

func (f Filters) forRequests() Filters {
	for _, p := range f.exclusions {
		if p.Bits() == p.Addr().BitLen() {
			f = withCondition(f, "ip<>?", p.Addr().String())
			continue
		}
		lo, hi := prefixRange(p)
		rangeSQL := "address BETWEEN ? AND ?"
		if p.Addr().Is6() {
			rangeSQL += " AND instr(ip,':')>0"
		}
		f = withCondition(f, "NOT ("+rangeSQL+")", lo[:], hi[:])
	}
	return f
}

func excludeTargets(f Filters, column string, prefixes []netip.Prefix) Filters {
	for _, p := range prefixes {
		f = withCondition(f, "NOT ip_within_range("+column+",?)", p.String())
	}
	return f
}
