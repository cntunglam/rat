// Package policy enforces engagement scope and action limits in code.
package policy

import (
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/lamcao/aipentest/internal/config"
)

// Decision is the outcome of a policy check.
type Decision struct {
	Allowed bool
	Reason  string
}

// Engine gates every target-touching request against scope and action policy.
type Engine struct {
	scope config.Scope
	pc    config.PolicyConfig
}

// New builds an Engine from the engagement scope and policy config.
func New(scope config.Scope, pc config.PolicyConfig) *Engine {
	return &Engine{scope: scope, pc: pc}
}

func deny(format string, a ...any) Decision {
	return Decision{Allowed: false, Reason: fmt.Sprintf(format, a...)}
}

// Check decides whether the request may proceed. Out-of-scope always wins.
func (e *Engine) Check(method, rawURL string) Decision {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return deny("invalid or hostless URL %q: out of scope", rawURL)
	}
	host := strings.ToLower(u.Hostname())
	p := path.Clean("/" + u.Path)

	for _, pat := range e.scope.OutOfScope {
		if matchPattern(pat, host, p) {
			return deny("%s%s is out of scope (matches out-of-scope pattern %q)", host, p, pat)
		}
	}
	inScope := false
	for _, pat := range e.scope.InScope {
		if matchPattern(pat, host, p) {
			inScope = true
			break
		}
	}
	if !inScope {
		return deny("%s%s is out of scope (matches no in-scope pattern)", host, p)
	}

	for _, bp := range e.pc.BlockedPaths {
		if matchPath(bp, p) {
			return deny("%s is a blocked path (matches %q)", p, bp)
		}
	}

	if !isIdempotent(method) && e.pc.ReadOnly && !e.pc.AllowMutations {
		return deny("%s is a mutating method and policy is read-only", strings.ToUpper(method))
	}
	return Decision{Allowed: true, Reason: "in scope and permitted by policy"}
}

func isIdempotent(method string) bool {
	switch strings.ToUpper(method) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// matchPattern matches a "host" or "host/path*" glob against host and path.
func matchPattern(pattern, host, p string) bool {
	hostPat, pathPat, hasPath := strings.Cut(strings.ToLower(pattern), "/")
	if ok, _ := path.Match(hostPat, host); !ok {
		return false
	}
	if !hasPath {
		return true
	}
	return matchPath("/"+pathPat, p)
}

// matchPath uses path.Match semantics; a trailing "*" additionally matches
// across "/" (prefix match) so deeper paths cannot slip past a scope rule.
func matchPath(pattern, p string) bool {
	if ok, _ := path.Match(pattern, p); ok {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(p, prefix)
	}
	return false
}
