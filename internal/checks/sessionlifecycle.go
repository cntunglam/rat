package checks

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/lamcao/aipentest/internal/browserrecon"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/llm"
)

// wordpressLoggedInPrefix is the stable prefix of the WordPress logged-in
// cookie, whose suffix is a per-site hash, so only a prefix match identifies it
// (an exact lookup in sessionCookieNames never would).
const wordpressLoggedInPrefix = "wordpress_logged_in_"

// sessionCookieValue returns the value of the named cookie in s, if present.
func sessionCookieValue(s browserrecon.Session, name string) (string, bool) {
	for _, c := range s.Cookies {
		if c != nil && c.Name == name {
			return c.Value, true
		}
	}
	return "", false
}

// identifySessionCookie picks the session cookie carried by the authenticated
// session. It scans post's cookies, preferring an exact sessionCookieNames
// match over the WordPress logged-in prefix, and is deliberately conservative:
// if no cookie is clearly a session credential it returns ok=false so no check
// acts on a guess. The pre baseline is accepted for symmetry with the auth
// boundary but identification keys off the post-login (authenticated) cookies.
func identifySessionCookie(pre, post browserrecon.Session) (name string, ok bool) {
	var prefixMatch string
	for _, c := range post.Cookies {
		if c == nil {
			continue
		}
		if sessionCookieNames[strings.ToLower(c.Name)] {
			return c.Name, true
		}
		if prefixMatch == "" && strings.HasPrefix(strings.ToLower(c.Name), wordpressLoggedInPrefix) {
			prefixMatch = c.Name
		}
	}
	if prefixMatch != "" {
		return prefixMatch, true
	}
	return "", false
}

// CheckSessionFixation reports session fixation of the server-rotation variant:
// the session cookie keeps the SAME value across a login that otherwise
// succeeded, so the identifier is not rotated on authentication and a
// pre-authentication (attacker-planted) session id survives into the
// authenticated session. It compares the pre-submit baseline against the
// post-login session for the identified cookie.
//
// Name+value equality alone is not proof: a session-NAMED cookie need not be the
// auth-bearing one (a plugin PHPSESSID on a WordPress site whose real auth is
// wordpress_logged_in_*, or a token/auth cookie used for something else). So
// after finding the unchanged cookie the check CONFIRMS it gates authentication —
// it replays JUST that cookie (its pre-submit value) against target and requires
// a success-shaped response that is body-shape-distinct from a no-cookie probe.
// Only then is the finding emitted; a cookie that does not authenticate yields no
// finding.
//
// The finding never contains the cookie value: a session identifier is a secret,
// and the proof is the fact that it was identical (carried by name only) plus the
// redacted replay evidence.
func CheckSessionFixation(ctx context.Context, eng *httpengine.Engine, target string, pre, post browserrecon.Session) (finding.Finding, error) {
	name, ok := identifySessionCookie(pre, post)
	if !ok {
		return finding.Finding{}, nil
	}
	preVal, preOK := sessionCookieValue(pre, name)
	postVal, postOK := sessionCookieValue(post, name)
	// A session cookie absent before login, or newly minted at login, is the
	// healthy rotation case — nothing to compare, no finding.
	if !preOK || !postOK {
		return finding.Finding{}, nil
	}
	if preVal != postVal {
		return finding.Finding{}, nil // rotated on authentication: correct behaviour
	}

	// Confirm the unchanged cookie actually bears authentication: replay JUST that
	// cookie (its pre-submit value) and require a success-shaped response that is
	// body-shape-distinct from a no-cookie probe. A session-named but non-auth
	// cookie proves no fixation.
	only := []*http.Cookie{{Name: name, Value: preVal}}
	authEv, err := sessionProbe(ctx, eng, target, only)
	if err != nil {
		return finding.Finding{}, err
	}
	if !isSuccess(authEv) {
		return finding.Finding{}, nil
	}
	noCookieEv, err := sessionProbe(ctx, eng, target, nil)
	if err != nil {
		return finding.Finding{}, err
	}
	if bodyShapeEquivalent(authEv.Response, noCookieEv.Response) {
		return finding.Finding{}, nil // the cookie does not gate auth: no proof
	}

	red := llm.RedactURL(target)
	return finding.Finding{
		Title:       "Session identifier not rotated on authentication (session fixation)",
		Class:       "session-fixation",
		Severity:    "high",
		Endpoint:    red,
		Consequence: "The session cookie kept the same value across login, so a session identifier fixed before authentication (for example one planted on a victim) remains valid afterwards, letting an attacker who set the pre-login id ride the victim's authenticated session.",
		Remediation: "Issue a fresh session identifier on every successful authentication (and on privilege changes), invalidating the pre-authentication session id, so no value chosen before login survives into the authenticated session.",
		Evidence: []finding.Evidence{
			{Note: "the session cookie " + name + " had the same value before and after a successful login; the session identifier was not rotated on authentication (value redacted)"},
			redactedEvidence("replaying only the unchanged session cookie "+name+" (its pre-submit value) returned success-shaped data: the cookie bears authentication", red, authEv),
			redactedEvidence("the no-cookie probe returned a body-shape-distinct response (valid oracle)", red, noCookieEv),
		},
	}, nil
}

// CheckSessionInvalidation reports broken server-side session invalidation: a
// session captured before logout still authenticates after the engagement's own
// logout runs. It issues only safe GET probes and the engagement's logout.
//
// It first establishes an oracle: the captured cookies must return
// success-shaped data that is body-shape-distinct from the no-cookie response,
// else the endpoint cannot distinguish a live session from an anonymous one and
// nothing can be proven. It then calls logout (which returns the POST-LOGOUT
// cookies); if logout is unavailable (ErrNoLogout) or errors, invalidation cannot
// be tested and no finding is made.
//
// Crucially it then CONFIRMS logout actually deauthenticated before concluding
// anything: it probes with the post-logout cookies, and if THOSE still
// authenticate (a silently-failed logout — a nonce-less 200, a POST-only logout
// hit with GET, a wrong anchor — leaves the session alive), the captured cookie
// legitimately still working proves nothing, so the result is inconclusive and no
// finding is made. Only when the post-logout cookies do NOT authenticate AND the
// ORIGINAL captured cookies STILL authenticate is the finding emitted: that is
// broken server-side invalidation.
//
// Cookie values never enter the finding; evidence carries only method, redacted
// URL, status and body.
func CheckSessionInvalidation(ctx context.Context, eng *httpengine.Engine, target string, authed []*http.Cookie, logout func(context.Context) ([]*http.Cookie, error)) (finding.Finding, error) {
	authedEv, err := sessionProbe(ctx, eng, target, authed)
	if err != nil {
		return finding.Finding{}, err
	}
	if !isSuccess(authedEv) {
		return finding.Finding{}, nil
	}

	noCookieEv, err := sessionProbe(ctx, eng, target, nil)
	if err != nil {
		return finding.Finding{}, err
	}
	// Oracle: the authenticated response must be distinguishable from the
	// anonymous one, or the endpoint reveals nothing about session state.
	if bodyShapeEquivalent(authedEv.Response, noCookieEv.Response) {
		return finding.Finding{}, nil
	}

	// Run the engagement's logout and capture the post-logout cookies. If it
	// cannot be performed (ErrNoLogout) or errors, we cannot test invalidation —
	// no finding, no crash.
	postLogoutCookies, err := logout(ctx)
	if err != nil {
		return finding.Finding{}, nil
	}

	// CONFIRM logout deauthenticated: probe with the post-logout cookies. If those
	// still authenticate (success-shaped and equivalent to the authed baseline),
	// logout did NOT deauthenticate the live session, so the captured cookie still
	// working proves nothing about server-side invalidation — inconclusive.
	confirmEv, err := sessionProbe(ctx, eng, target, postLogoutCookies)
	if err != nil {
		return finding.Finding{}, err
	}
	if isSuccess(confirmEv) && bodyShapeEquivalent(authedEv.Response, confirmEv.Response) {
		return finding.Finding{}, nil // logout did not take effect: inconclusive
	}

	// Logout deauthenticated the live session. Replay the ORIGINAL captured
	// cookies: if they STILL authenticate, the server did not invalidate them
	// server-side on logout.
	postEv, err := sessionProbe(ctx, eng, target, authed)
	if err != nil {
		return finding.Finding{}, err
	}
	if isSuccess(postEv) && bodyShapeEquivalent(authedEv.Response, postEv.Response) {
		return invalidationFinding(target, authedEv, noCookieEv, postEv), nil
	}
	return finding.Finding{}, nil // session properly invalidated on logout
}

// sessionProbe issues one GET to target carrying the given cookies as a single
// multi-cookie request header ("Cookie: n1=v1; n2=v2"), or no Cookie header when
// cookies is empty. It mirrors probe's rejection handling — an ErrAuthFailed is
// returned as usable evidence, not a hard error — but builds its own multi-cookie
// request so v1a's single-cookie probe is left untouched.
func sessionProbe(ctx context.Context, eng *httpengine.Engine, target string, cookies []*http.Cookie) (finding.Evidence, error) {
	headers := cookieHeader(cookies)
	ev, err := eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: target, Headers: headers})
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return ev, nil
		}
		return finding.Evidence{}, err
	}
	return ev, nil
}

// cookieHeader renders cookies as one "Cookie: n1=v1; n2=v2" request header, or
// nil when there are no cookies (an anonymous probe).
func cookieHeader(cookies []*http.Cookie) map[string]string {
	var parts []string
	for _, c := range cookies {
		if c == nil {
			continue
		}
		parts = append(parts, c.Name+"="+c.Value)
	}
	if len(parts) == 0 {
		return nil
	}
	return map[string]string{"Cookie": strings.Join(parts, "; ")}
}

// invalidationFinding builds the High finding for a session that survived
// logout, recording the proof (authed succeeded, no-cookie was distinct, the
// same cookies still succeeded after logout) with no cookie value: evidence is
// reduced to method, redacted URL, status and body.
func invalidationFinding(target string, authed, noCookie, post finding.Evidence) finding.Finding {
	red := llm.RedactURL(target)
	return finding.Finding{
		Title:       "Session not invalidated on logout",
		Class:       "session-invalidation",
		Severity:    "high",
		Endpoint:    red,
		Consequence: "A session captured before logout still returned authenticated data after the user logged out, so the server does not invalidate sessions on logout. A stolen or intercepted session token remains usable after the victim logs out.",
		Remediation: "Invalidate the session server-side on logout (destroy the session record and revoke any associated tokens), so that a previously captured session identifier no longer authenticates.",
		Evidence: []finding.Evidence{
			redactedEvidence("authenticated probe with the captured session cookies returned success-shaped data", red, authed),
			redactedEvidence("no-cookie probe returned a body-shape-distinct response (valid oracle)", red, noCookie),
			redactedEvidence("after logout, a probe with the same captured cookies still succeeded and matched the pre-logout authenticated response: the session survived logout", red, post),
		},
	}
}
