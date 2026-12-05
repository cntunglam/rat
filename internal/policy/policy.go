// Package policy enforces engagement scope and action limits in code.
package policy

import (
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"sync"

	"github.com/cntunglam/rat/internal/config"
)

// Decision is the outcome of a policy check.
type Decision struct {
	Allowed bool
	Reason  string
}

// Engine gates every target-touching request against scope and action policy.
type Engine struct {
	mu    sync.RWMutex // guards scope (SetScope may run while checks are in flight)
	scope config.Scope
	pc    config.PolicyConfig
}

// New builds an Engine from the engagement scope and policy config.
func New(scope config.Scope, pc config.PolicyConfig) *Engine {
	return &Engine{scope: scope, pc: pc}
}

// SetScope replaces the engagement scope in place, so every holder of this
// Engine (the HTTP engine, the browser interceptor) sees the new scope.
func (e *Engine) SetScope(scope config.Scope) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.scope = scope
}

func deny(format string, a ...any) Decision {
	return Decision{Allowed: false, Reason: fmt.Sprintf(format, a...)}
}

// CheckScope decides whether rawURL is within engagement scope. It applies the
// out-of-scope list, the in-scope list and blocked_paths, but NOT the
// read-only/method rule. Out-of-scope always wins.
//
// This is the gate the headless-browser interceptor uses: page-initiated
// requests (including the app's own POSTs) are observed, not attacked, so they
// must not be denied merely for being a mutating method. Check layers the
// method rule on top of this for the HTTP engine.
func (e *Engine) CheckScope(rawURL string) Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return deny("invalid or hostless URL %q: out of scope", rawURL)
	}
	host := canonLoopback(strings.TrimSuffix(strings.ToLower(u.Hostname()), "."))
	p := path.Clean("/" + u.Path)

	for _, pat := range e.scope.OutOfScope {
		if matchPattern(pat, host, p, true) {
			return deny("%s%s is out of scope (matches out-of-scope pattern %q)", host, p, pat)
		}
	}
	inScope := false
	for _, pat := range e.scope.InScope {
		if matchPattern(pat, host, p, false) {
			inScope = true
			break
		}
	}
	if !inScope {
		return deny("%s%s is out of scope (matches no in-scope pattern)", host, p)
	}

	for _, bp := range e.pc.BlockedPaths {
		if matchPath(bp, p, true) {
			return deny("%s is a blocked path (matches %q)", p, bp)
		}
	}
	return Decision{Allowed: true, Reason: "in scope and permitted by policy"}
}

// Check decides whether the request may proceed. Out-of-scope always wins, then
// blocked_paths, then (for the HTTP engine) the read-only/method rule.
func (e *Engine) Check(method, rawURL string) Decision {
	if d := e.CheckScope(rawURL); !d.Allowed {
		return d
	}
	if !isIdempotent(method) && e.pc.ReadOnly && !e.pc.AllowMutations {
		return deny("%s is a mutating method and policy is read-only", strings.ToUpper(method))
	}
	return Decision{Allowed: true, Reason: "in scope and permitted by policy"}
}

// CheckIP reports whether a bare IP address may be scanned. For the InScope
// side it considers only IP/CIDR entries (a netip prefix, or a single address
// treated as a /32 or /128); host-pattern entries like "*.example.com" never
// admit an IP here. For the OutOfScope side, exclusion is fail-closed: an
// IP/CIDR entry excludes by range, and ANY other entry (e.g. the glob
// "10.0.0.*", or "localhost") is matched against the IP string with the same
// deny semantics as Check, so a glob exclusion honored by Check cannot be
// bypassed by handing the resolved IP to CheckIP. The rules, in order:
//
//   - The IP must parse, or CheckIP returns false.
//   - If any OutOfScope entry matches the address, return false (exclusion
//     always wins): an IP/CIDR entry by range, any other entry by glob.
//   - If any InScope IP/CIDR entry exists, return true only if one of them
//     contains the address; otherwise false.
//   - If no InScope IP/CIDR entry exists (a host-only scope), return true: the
//     caller only hands CheckIP the IPs of already-in-scope hosts, so
//     authorization is deferred to that resolution and exclusion was already
//     checked above.
//
// The address is unmapped and de-zoned first, so an IPv4-mapped IPv6 form
// cannot slip past an IPv4 exclusion entry.
func (e *Engine) CheckIP(ip string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap().WithZone("")

	// Exclusion is fail-closed: an OutOfScope entry excludes the address whether
	// it is an IP/CIDR entry (matched by range) OR a non-IP entry such as a glob
	// ("10.0.0.*"), matched against the canonical IP string with deny semantics.
	// A glob exclusion honored by Check must also be honored here, or a resolved
	// in-scope-host IP in that range would reach nmap.
	ipStr := addr.String()
	for _, entry := range e.scope.OutOfScope {
		if isIPEntry(entry) {
			if ipEntryContains(entry, addr) {
				return false
			}
			continue
		}
		if matchPattern(entry, canonLoopback(ipStr), "/", true) {
			return false
		}
	}

	hasInScopeIPEntry := false
	for _, entry := range e.scope.InScope {
		if !isIPEntry(entry) {
			continue
		}
		hasInScopeIPEntry = true
		if ipEntryContains(entry, addr) {
			return true
		}
	}
	// At least one in-scope IP/CIDR entry existed but none covered addr.
	if hasInScopeIPEntry {
		return false
	}
	// Host-only scope: defer authorization to the caller's in-scope host.
	return true
}

// isIPEntry reports whether a scope entry is an IP or CIDR (as opposed to a
// host pattern that CheckIP ignores).
func isIPEntry(entry string) bool {
	if _, err := netip.ParsePrefix(entry); err == nil {
		return true
	}
	_, err := netip.ParseAddr(entry)
	return err == nil
}

// ipEntryContains reports whether a scope entry covers addr. A CIDR entry
// matches by range (host bits in the entry are ignored, as Prefix.Contains
// masks them); a single-IP entry matches that exact address. Host-pattern
// entries match nothing. addr is expected already unmapped and de-zoned.
func ipEntryContains(entry string, addr netip.Addr) bool {
	if prefix, err := netip.ParsePrefix(entry); err == nil {
		// An IPv4-mapped IPv6 prefix (e.g. ::ffff:10.0.0.0/120) cannot Contain an
		// unmapped v4 addr: the families differ. Unmap it to the equivalent v4
		// prefix so such an entry still excludes v4 addresses.
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		return prefix.Contains(addr)
	}
	if ea, err := netip.ParseAddr(entry); err == nil {
		return ea.Unmap().WithZone("") == addr
	}
	return false
}

// canonLoopback maps every loopback host form to a single token so that a
// scope entry written as "localhost" matches a request to "127.0.0.1" (and
// vice versa, incl. IPv6 ::1 and the 127.0.0.0/8 range). Non-loopback hosts —
// and host globs like "*.example.com" — are returned unchanged.
func canonLoopback(h string) string {
	switch h {
	case "localhost", "127.0.0.1", "::1", "0.0.0.0":
		return "127.0.0.1"
	}
	if strings.HasPrefix(h, "127.") {
		return "127.0.0.1"
	}
	return h
}

func isIdempotent(method string) bool {
	switch strings.ToUpper(method) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// matchPattern matches a "host" or "host/path*" glob against host and path.
// Deny rules (deny=true) are case-insensitive on the path, treat malformed
// patterns as a match (fail closed), and also match the bare directory of a
// trailing "/*". Allow rules are case-sensitive on the path and a malformed
// pattern is simply no match.
func matchPattern(pattern, host, p string, deny bool) bool {
	hostPat, pathPat, hasPath := strings.Cut(pattern, "/")
	if !globMatch(canonLoopback(strings.ToLower(hostPat)), host, deny) {
		return false
	}
	if !hasPath {
		return true
	}
	return matchPath("/"+pathPat, p, deny)
}

func globMatch(pattern, s string, deny bool) bool {
	ok, err := path.Match(pattern, s)
	if err != nil {
		return deny
	}
	return ok
}

// matchPath uses path.Match semantics; a trailing "*" additionally matches
// across "/" (prefix match) so deeper paths cannot slip past a scope rule.
func matchPath(pattern, p string, deny bool) bool {
	if deny {
		pattern, p = strings.ToLower(pattern), strings.ToLower(p)
		if dir, ok := strings.CutSuffix(pattern, "/*"); ok && (p == dir || p == dir+"/") {
			return true
		}
	}
	if globMatch(pattern, p, deny) {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(p, prefix)
	}
	return false
}
