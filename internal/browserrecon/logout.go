package browserrecon

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ErrNoLogout is a distinguishable sentinel returned by Logout when neither a
// configured logout path NOR a matching logout anchor could be found. The
// caller treats it as "cannot test session invalidation" (a skipped check),
// never as a crash.
var ErrNoLogout = errors.New("browserrecon: no logout anchor or configured path found")

// LogoutOptions carries the optional configured logout path/URL. When Path is
// empty, Logout discovers the logout link from the authenticated page's anchors.
type LogoutOptions struct {
	// Path overrides the discovery heuristic: an absolute URL, or a path
	// resolved relative to the authenticated URL.
	Path string
}

// logoutKeywords are matched case-insensitively against a candidate anchor's
// href. Links() exposes hrefs only (no visible text), so only href substrings
// can be matched; the "log out" / "sign out" spaced variants are kept for the
// rare href that contains them.
var logoutKeywords = []string{"logout", "log out", "sign out", "signout"}

// Logout logs the engagement's current authenticated browser session out and
// returns the post-logout session (cookies) so a later check can confirm the
// old cookies no longer authenticate.
//
// It renders authedURL (carrying the already-authenticated jar), determines the
// logout URL — opts.Path when set, otherwise the first in-scope anchor whose
// href matches a logout keyword — scope-checks it, renders it, and returns the
// resulting Session.
//
// Logout uses Render ONLY and never RenderLive: RenderLive resets the identity
// (wipes the cookie jar), which would discard the very session being logged out.
func Logout(ctx context.Context, b Browser, authedURL string, opts LogoutOptions) (Session, error) {
	base, err := url.Parse(authedURL)
	if err != nil {
		return Session{}, fmt.Errorf("browserrecon: logout: parse authed url: %w", err)
	}

	page, err := b.Render(ctx, authedURL)
	if err != nil {
		return Session{}, fmt.Errorf("browserrecon: logout: render authed page: %w", err)
	}

	var target *url.URL
	if opts.Path != "" {
		ref, err := url.Parse(opts.Path)
		if err != nil {
			return Session{}, fmt.Errorf("browserrecon: logout: parse configured path: %w", err)
		}
		target = base.ResolveReference(ref)
	} else {
		target = discoverLogout(b, base, page.Links())
		if target == nil {
			return Session{}, ErrNoLogout
		}
	}

	// Scope-check the chosen URL before any navigation (reuse the ScopeGuard
	// path, exactly as Login does). Chrome preconnects to a navigation target
	// before the interceptor can pause it, so an off-scope URL must never be
	// navigated to.
	if sg, ok := b.(ScopeGuard); ok && !sg.InScope(target.String()) {
		return Session{}, fmt.Errorf("browserrecon: logout url out of scope: %s", target.String())
	}

	out, err := b.Render(ctx, target.String())
	if err != nil {
		return Session{}, fmt.Errorf("browserrecon: logout: render logout page: %w", err)
	}
	return out.Session(), nil
}

// discoverLogout returns the first anchor (resolved against base) whose href
// matches a logout keyword AND is in scope. When the browser exposes no
// ScopeGuard, scope is not enforced here (the final check in Logout still
// applies). It returns nil when no anchor matches.
func discoverLogout(b Browser, base *url.URL, links []string) *url.URL {
	sg, hasGuard := b.(ScopeGuard)
	for _, href := range links {
		if !matchesLogout(href) {
			continue
		}
		ref, err := url.Parse(href)
		if err != nil {
			continue
		}
		abs := base.ResolveReference(ref)
		if hasGuard && !sg.InScope(abs.String()) {
			continue
		}
		return abs
	}
	return nil
}

// matchesLogout reports whether s contains any logout keyword, case-insensitively.
func matchesLogout(s string) bool {
	low := strings.ToLower(s)
	for _, kw := range logoutKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}
