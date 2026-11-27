package netscan

import (
	"context"
	"slices"

	"github.com/lamcao/aipentest/internal/policy"
)

// ResolveInScopeIPs resolves each host and returns the deduplicated, sorted set
// of IP addresses that pass pol.CheckIP. Callers pass already-in-scope
// hostnames/subdomains; CheckIP then drops any resolved IP that is excluded or,
// for a CIDR-scoped engagement, outside the in-scope ranges.
//
// It is best-effort: a host whose lookup errors is skipped. If ctx is
// cancelled, the IPs collected so far are returned (no error, since callers in
// Task 4 consume the slice directly). Sorting is lexical over the IP strings
// (slices.Sort), so e.g. "10.0.0.10" sorts before "10.0.0.5".
func ResolveInScopeIPs(ctx context.Context, r Resolver, pol *policy.Engine, hosts []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, host := range hosts {
		if ctx.Err() != nil {
			break
		}
		ips, err := r.LookupHost(ctx, host)
		if err != nil {
			continue // best-effort: skip hosts that fail to resolve.
		}
		for _, ip := range ips {
			if _, dup := seen[ip]; dup {
				continue
			}
			if pol.CheckIP(ip) {
				seen[ip] = struct{}{}
				out = append(out, ip)
			}
		}
	}
	slices.Sort(out)
	return out
}
