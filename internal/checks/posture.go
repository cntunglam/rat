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
// non-destructive GET. Findings are returned with Unverified=false and Active
// unset; the execute phase marks them active.
type PostureCheck struct {
	ID  string
	Run func(ctx context.Context, eng *httpengine.Engine, target, accountID string) ([]finding.Finding, error)
}

// PostureRegistry holds the built-in posture checks, keyed by CheckID.
var PostureRegistry = map[string]PostureCheck{
	"security-headers": {ID: "security-headers", Run: runSecurityHeaders},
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

// headerValue looks up a response header case-insensitively.
func headerValue(h map[string]string, name string) (string, bool) {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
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
func runSecurityHeaders(_ context.Context, eng *httpengine.Engine, target, _ string) ([]finding.Finding, error) {
	ev, err := eng.DoAnonymous(httpengine.Request{Method: "GET", URL: rootURL(target)})
	if err != nil {
		// 401/403 is an auth/policy signal, not a transport failure: N/A.
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return nil, nil
		}
		return nil, err
	}
	if ev.Response.Status < 200 || ev.Response.Status > 299 {
		return nil, nil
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
	var classes []string
	if !has("Content-Security-Policy") {
		classes = append(classes, "missing-csp")
	}
	if isHTTPS(target) && !has("Strict-Transport-Security") {
		classes = append(classes, "missing-hsts")
	}
	if !has("X-Frame-Options") {
		classes = append(classes, "missing-x-frame-options")
	}
	if v, _ := headerValue(h, "X-Content-Type-Options"); !strings.EqualFold(strings.TrimSpace(v), "nosniff") {
		classes = append(classes, "missing-x-content-type-options")
	}
	if !has("Referrer-Policy") {
		classes = append(classes, "missing-referrer-policy")
	}
	if !has("Permissions-Policy") {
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
