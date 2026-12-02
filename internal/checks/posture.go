package checks

import (
	"context"
	"errors"
	"net/url"
	"sort"
	"strings"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/plan"
)

// PostureCheck is one native, passive security-posture check. Unlike a
// StackCheck (one hit/no-hit), Run returns one finding per distinct
// misconfiguration it observed: an empty slice means clean or not applicable,
// and a non-nil error is an engine/transport failure only. Every request goes
// through the engine (scope, budget and evidence capture apply) and is a
// non-destructive GET. Exception: transport-security probes are budget-charged
// via TakeRequest but dial the target's OWN host directly (host-scoped at
// proposal time), so they bypass the engine's scope gate and evidence capture. Findings are returned with Unverified=false and Active
// unset; the execute phase marks them active.
type PostureCheck struct {
	ID  string
	Run func(ctx context.Context, eng *httpengine.Engine, target, accountID string, isProduction bool) ([]finding.Finding, error)
}

// PostureRegistry holds the built-in posture checks, keyed by CheckID.
var PostureRegistry = map[string]PostureCheck{
	"security-headers":   {ID: "security-headers", Run: runSecurityHeaders},
	"cookie-security":    {ID: "cookie-security", Run: runCookieSecurity},
	"cors":               {ID: "cors", Run: runCORS},
	"transport-security": {ID: "transport-security", Run: runTransportSecurity},
}

// PostureCheckIDs returns the registered posture CheckIDs sorted, so proposal
// order is deterministic.
func PostureCheckIDs() []string {
	ids := make([]string, 0, len(PostureRegistry))
	for id := range PostureRegistry {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// PostureProposedItem builds the proposed, non-mutating plan.Item that
// authorises posture check checkID against target. The item's Class is the
// check-family label (the CheckID); the emitted findings carry the fine
// classes. Returns false for an unknown checkID.
func PostureProposedItem(checkID, target string) (plan.Item, bool) {
	c, ok := PostureRegistry[checkID]
	if !ok {
		return plan.Item{}, false
	}
	return plan.Item{
		ID:       plan.NewID(),
		Class:    c.ID,
		Target:   target,
		CheckID:  c.ID,
		Mutating: false,
		Status:   plan.StatusProposed,
	}, true
}

// isHTTPS reports whether target's scheme is https (for HTTPS-only controls
// such as HSTS).
func isHTTPS(target string) bool {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "https")
}

// gradedScheme returns the scheme to grade HTTPS-only controls (HSTS,
// cookie-Secure) against: the final post-redirect scheme when the redirect stayed
// on the SAME host (a common http->https upgrade of the same root), else the
// target's own scheme. The same-host guard matters because the finding is reported
// against the target root: if an http target redirects to an https page on a
// DIFFERENT host (an SSO or www host), that other host's response must not be
// graded and attributed to the target — which would be a false missing-hsts /
// missing-Secure finding (Unverified=false) against a host that was never https.
func gradedScheme(target string, ev finding.Evidence) string {
	tu, terr := url.Parse(strings.TrimSpace(target))
	if final := httpengine.FinalURL(ev); final != "" {
		if fu, err := url.Parse(final); err == nil && fu.Scheme != "" &&
			terr == nil && strings.EqualFold(fu.Hostname(), tu.Hostname()) {
			return strings.ToLower(fu.Scheme)
		}
	}
	if terr == nil {
		return strings.ToLower(tu.Scheme)
	}
	return ""
}

// isDocumentResponse reports whether the graded response is a rendered document,
// i.e. one to which the document-only security headers (CSP, X-Frame-Options,
// Permissions-Policy) apply. A non-document 2xx (a JSON/XML/binary API response)
// is not framed or script-executed, so those headers are not gaps there. An
// absent Content-Type is treated as a document (browsers may sniff it as HTML),
// so the check never under-reports on a genuine HTML root lacking the header.
func isDocumentResponse(h map[string]string) bool {
	ct, ok := headerValue(h, "Content-Type")
	if !ok || strings.TrimSpace(ct) == "" {
		return true
	}
	ct = strings.ToLower(ct)
	return strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml+xml")
}

// cspHasFrameAncestors reports whether a Content-Security-Policy value carries a
// frame-ancestors directive, which is an equivalent (stronger) clickjacking
// defense that makes a missing X-Frame-Options not a gap. Directives are
// ";"-separated within a policy; a "," separates multiple policies (several CSP
// headers are flattened with ", "), and frame-ancestors in ANY policy restricts
// framing, so both are treated as directive boundaries.
func cspHasFrameAncestors(csp string) bool {
	for _, directive := range strings.FieldsFunc(csp, func(r rune) bool { return r == ';' || r == ',' }) {
		if strings.EqualFold(strings.TrimSpace(strings.SplitN(strings.TrimSpace(directive), " ", 2)[0]), "frame-ancestors") {
			return true
		}
	}
	return false
}

// headerValue looks up a response header case-insensitively.
func headerValue(h map[string]string, name string) (string, bool) {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

// postureProbe issues one GET to the web root (anonymous when accountID is
// "", else as that account via eng.Do) with optional extra request headers and
// reports whether the response should be graded. A 2xx response is graded,
// including one the engine flags ErrAuthFailed because a followed redirect
// landed on a 200 login page (the engine returns usable evidence then). A real
// auth failure (401/403) or any other non-2xx is N/A (ok=false, err=nil). Only
// a genuine transport/engine error (scope, budget, network) is returned.
func postureProbe(ctx context.Context, eng *httpengine.Engine, target, accountID string, extra map[string]string) (ev finding.Evidence, ok bool, err error) {
	req := httpengine.Request{Method: "GET", URL: rootURL(target), Headers: extra}
	if accountID == "" {
		ev, err = eng.DoAnonymous(ctx, req)
	} else {
		ev, err = eng.Do(ctx, accountID, req)
	}
	if err != nil && !errors.Is(err, httpengine.ErrAuthFailed) {
		return ev, false, err
	}
	return ev, ev.Response.Status >= 200 && ev.Response.Status <= 299, nil
}

type headerGap struct {
	class, severity, title, consequence, remediation string
}

// securityHeaderGaps is the per-class metadata for the security-headers check.
var securityHeaderGaps = map[string]headerGap{
	"missing-csp": {"missing-csp", "medium",
		"Missing Content-Security-Policy header",
		"Without a Content-Security-Policy the browser applies no restriction on script and resource origins, so any injected script (XSS) runs with full page privileges.",
		"Send a Content-Security-Policy header with a restrictive policy (e.g. default-src 'self'), avoiding 'unsafe-inline' and 'unsafe-eval', and tighten it iteratively."},
	"missing-hsts": {"missing-hsts", "medium",
		"Missing Strict-Transport-Security (HSTS) header",
		"Without HSTS a browser may use plain HTTP for the site, letting a network attacker downgrade the connection (SSL stripping) and intercept or alter traffic and cookies.",
		"Send Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS responses, and consider preload once every subdomain is HTTPS."},
	"missing-x-frame-options": {"missing-x-frame-options", "medium",
		"Missing X-Frame-Options header",
		"The page can be embedded in a frame on an attacker's site, enabling clickjacking, where users are tricked into clicking hidden UI.",
		"Send X-Frame-Options: DENY (or SAMEORIGIN), or set the CSP frame-ancestors directive."},
	"missing-x-content-type-options": {"missing-x-content-type-options", "medium",
		"Missing or weak X-Content-Type-Options header",
		"Without X-Content-Type-Options: nosniff, browsers may MIME-sniff responses and execute content as a different type, which can turn uploaded or reflected content into script.",
		"Send X-Content-Type-Options: nosniff on all responses and serve correct Content-Type headers."},
	"missing-referrer-policy": {"missing-referrer-policy", "low",
		"Missing Referrer-Policy header",
		"Full URLs, which may carry tokens or identifiers in paths and query strings, can leak to third-party sites through the Referer header.",
		"Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."},
	"missing-permissions-policy": {"missing-permissions-policy", "low",
		"Missing Permissions-Policy header",
		"Powerful browser features (camera, microphone, geolocation) are not explicitly restricted, so embedded or injected content may request them.",
		"Send a Permissions-Policy header that disables features the application does not use, e.g. camera=(), microphone=(), geolocation=()."},
}

// runSecurityHeaders GETs the web root and grades the response's security
// headers. A non-2xx response is not applicable and yields no findings.
func runSecurityHeaders(ctx context.Context, eng *httpengine.Engine, target, _ string, _ bool) ([]finding.Finding, error) {
	ev, ok, err := postureProbe(ctx, eng, target, "", nil)
	if err != nil || !ok {
		return nil, err
	}
	return gradeSecurityHeaders(target, ev), nil
}

// gradeSecurityHeaders emits one finding per missing/weak header in ev.
func gradeSecurityHeaders(target string, ev finding.Evidence) []finding.Finding {
	h := ev.Response.Headers
	has := func(name string) bool {
		_, ok := headerValue(h, name)
		return ok
	}
	csp, hasCSP := headerValue(h, "Content-Security-Policy")
	doc := isDocumentResponse(h) // CSP/X-Frame-Options/Permissions-Policy apply only to documents (posture-D)

	var classes []string
	if doc && !hasCSP {
		classes = append(classes, "missing-csp")
	}
	// HSTS is a transport control: key on the scheme the response ended on, so an
	// http root that upgrades to https is still graded (posture-F).
	if gradedScheme(target, ev) == "https" && !has("Strict-Transport-Security") {
		classes = append(classes, "missing-hsts")
	}
	// X-Frame-Options is a document control (posture-D) and is satisfied by a CSP
	// frame-ancestors directive (posture-E), an equivalent clickjacking defense.
	if doc && !has("X-Frame-Options") && !(hasCSP && cspHasFrameAncestors(csp)) {
		classes = append(classes, "missing-x-frame-options")
	}
	if v, _ := headerValue(h, "X-Content-Type-Options"); !strings.EqualFold(strings.TrimSpace(v), "nosniff") {
		classes = append(classes, "missing-x-content-type-options")
	}
	if !has("Referrer-Policy") {
		classes = append(classes, "missing-referrer-policy")
	}
	if doc && !has("Permissions-Policy") {
		classes = append(classes, "missing-permissions-policy")
	}

	endpoint := rootURL(target)
	var out []finding.Finding
	for _, c := range classes {
		m := securityHeaderGaps[c]
		out = append(out, finding.Finding{
			Title:       m.title,
			Class:       m.class,
			Severity:    m.severity,
			Endpoint:    endpoint,
			Consequence: m.consequence,
			Remediation: m.remediation,
			Evidence:    []finding.Evidence{ev},
			Unverified:  false,
		})
	}
	return out
}

// sessionCookieNames are the (lower-case) cookie names treated as session
// credentials; other cookies (analytics, preferences) are not graded.
var sessionCookieNames = map[string]bool{
	"session": true, "sess": true, "sid": true, "sessionid": true, "jwt": true,
	"token": true, "auth": true, "connect.sid": true, "phpsessid": true,
	"jsessionid": true, "asp.net_sessionid": true,
}

// setCookie is one parsed Set-Cookie value reduced to what the check grades.
// sameSiteNone records an explicit SameSite=None (present but CSRF-unsafe), which
// is graded like a missing SameSite but with present-but-unsafe wording.
type setCookie struct {
	name                                     string
	httpOnly, secure, sameSite, sameSiteNone bool
}

// parseSetCookie isolates each cookie in a Set-Cookie header value and reads its
// flags. The engine joins repeated Set-Cookie headers with a newline (see
// httpengine.flatten), so each line is exactly one cookie: splitting on "\n" is
// unambiguous, and a comma in a cookie value or an Expires date stays inside its
// line instead of being mistaken for a cookie boundary. A line whose first
// attribute is not name=value (no "=") is not a cookie and is skipped.
func parseSetCookie(v string) []setCookie {
	var out []setCookie
	for _, line := range strings.Split(v, "\n") {
		attrs := strings.Split(line, ";")
		first := strings.TrimSpace(attrs[0])
		eq := strings.Index(first, "=")
		if eq <= 0 {
			continue
		}
		c := setCookie{name: strings.TrimSpace(first[:eq])}
		for _, a := range attrs[1:] {
			k := strings.ToLower(strings.TrimSpace(a))
			if i := strings.Index(k, "="); i >= 0 {
				name, val := strings.TrimSpace(k[:i]), strings.TrimSpace(k[i+1:])
				// Only Lax/Strict protect against CSRF; None (or junk) does not.
				if name == "samesite" {
					switch val {
					case "lax", "strict":
						c.sameSite = true
					case "none":
						c.sameSiteNone = true
					}
				}
				continue
			}
			switch k {
			case "httponly":
				c.httpOnly = true
			case "secure":
				c.secure = true
			}
		}
		out = append(out, c)
	}
	return out
}

type cookieGap struct {
	severity, title, consequence, remediation string
}

var cookieGaps = map[string]cookieGap{
	"cookie-no-httponly": {"high",
		"Session cookie missing HttpOnly flag",
		"JavaScript running on the page can read this session cookie, so any XSS flaw lets an attacker steal the session and hijack the account.",
		"Set the HttpOnly attribute on the session cookie."},
	"cookie-no-secure": {"high",
		"Session cookie missing Secure flag",
		"The session cookie may be sent over plain HTTP, where a network attacker can capture it and hijack the session.",
		"Set the Secure attribute on the session cookie so it is only sent over HTTPS."},
	"cookie-no-samesite": {"medium",
		"Session cookie missing SameSite attribute",
		"Without SameSite the browser attaches the session cookie to cross-site requests, which enables cross-site request forgery.",
		"Set SameSite=Lax (or Strict) on the session cookie."},
}

// runCookieSecurity grades session-cookie flags on the anonymous root
// response and, when accountID is set, on an authenticated one (cookies set
// after login are the ones that matter). Non-2xx / auth-failed probes are N/A.
func runCookieSecurity(ctx context.Context, eng *httpengine.Engine, target, accountID string, _ bool) ([]finding.Finding, error) {
	accounts := []string{""}
	if accountID != "" {
		accounts = append(accounts, accountID)
	}
	var out []finding.Finding
	seen := map[string]bool{}
	for _, acct := range accounts {
		ev, ok, err := postureProbe(ctx, eng, target, acct, nil)
		if err != nil {
			return out, err
		}
		if !ok {
			continue
		}
		for _, f := range gradeCookies(target, ev) {
			// Mirror the store's Class|Endpoint dedupe: the same cookie seen by
			// both probes is one finding (first-wins).
			if k := f.Class + "|" + f.Endpoint; !seen[k] {
				seen[k] = true
				out = append(out, f)
			}
		}
	}
	return out, nil
}

// gradeCookies emits a finding per missing flag on each session cookie in ev.
// Endpoint embeds the cookie name so per-cookie findings of one class do not
// collapse on the store's Class|Endpoint dedupe key.
func gradeCookies(target string, ev finding.Evidence) []finding.Finding {
	v, ok := headerValue(ev.Response.Headers, "Set-Cookie")
	if !ok {
		return nil
	}
	https := gradedScheme(target, ev) == "https" // key Secure on the final scheme (posture-F)
	var out []finding.Finding
	for _, c := range parseSetCookie(v) {
		if !sessionCookieNames[strings.ToLower(c.name)] {
			continue
		}
		var classes []string
		if !c.httpOnly {
			classes = append(classes, "cookie-no-httponly")
		}
		if https && !c.secure {
			classes = append(classes, "cookie-no-secure")
		}
		if !c.sameSite {
			classes = append(classes, "cookie-no-samesite")
		}
		for _, class := range classes {
			m := cookieGaps[class]
			title, consequence, remediation := m.title, m.consequence, m.remediation
			// SameSite=None is present but CSRF-unsafe: the generic "missing
			// SameSite" wording is inaccurate, so name the None value instead.
			if class == "cookie-no-samesite" && c.sameSiteNone {
				title = "Session cookie uses SameSite=None"
				consequence = "The session cookie is set with SameSite=None, so the browser attaches it to cross-site requests, which enables cross-site request forgery."
				remediation = "Set SameSite=Lax (or Strict) on the session cookie unless cross-site delivery is genuinely required."
			}
			out = append(out, finding.Finding{
				Title:       title + " (" + c.name + ")",
				Class:       class,
				Severity:    m.severity,
				Endpoint:    rootURL(target) + " (cookie: " + c.name + ")",
				Consequence: consequence,
				Remediation: remediation,
				Evidence:    []finding.Evidence{ev},
				Unverified:  false,
			})
		}
	}
	return out
}

// corsTestOrigin is the attacker-style Origin sent by the cors check; a server
// that echoes it back trusts arbitrary origins.
const corsTestOrigin = "https://aipentest-cors-probe.example"

// runCORS sends one GET to the web root with a foreign Origin header and
// grades the Access-Control-Allow-* response. Non-2xx / auth-failed is N/A.
func runCORS(ctx context.Context, eng *httpengine.Engine, target, _ string, _ bool) ([]finding.Finding, error) {
	ev, ok, err := postureProbe(ctx, eng, target, "", map[string]string{"Origin": corsTestOrigin})
	if err != nil || !ok {
		return nil, err
	}
	acao, _ := headerValue(ev.Response.Headers, "Access-Control-Allow-Origin")
	acao = strings.TrimSpace(acao)
	acac, _ := headerValue(ev.Response.Headers, "Access-Control-Allow-Credentials")
	creds := strings.EqualFold(strings.TrimSpace(acac), "true")

	f := finding.Finding{
		Endpoint:   rootURL(target),
		Evidence:   []finding.Evidence{ev},
		Unverified: false,
	}
	switch {
	case acao == "*":
		// Browsers reject "*" together with credentials, so no escalation.
		f.Class, f.Severity = "cors-wildcard", "medium"
		f.Title = "CORS allows any origin (Access-Control-Allow-Origin: *)"
		f.Consequence = "Any website can read this site's responses from a visitor's browser; this is limited to unauthenticated content because browsers do not send credentials with a wildcard origin."
		f.Remediation = "Replace the wildcard with an explicit allowlist of trusted origins, or remove CORS headers if cross-origin access is not needed."
	case acao == corsTestOrigin:
		f.Class, f.Severity = "cors-origin-reflected", "medium"
		f.Title = "CORS reflects arbitrary Origin header"
		f.Consequence = "The server echoes any requesting Origin into Access-Control-Allow-Origin, so any website can read its responses from a visitor's browser."
		f.Remediation = "Validate the Origin against a fixed allowlist of trusted origins instead of reflecting it."
		if creds {
			f.Severity = "high"
			f.Title = "CORS reflects arbitrary Origin with credentials allowed"
			f.Consequence = "The server echoes any Origin and sets Access-Control-Allow-Credentials: true, so a malicious website can make authenticated cross-origin requests as the visitor and read the responses (account data, tokens)."
		}
	default:
		return nil, nil
	}
	return []finding.Finding{f}, nil
}
