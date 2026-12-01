package checks

import (
	"net/http"
	"strings"

	"github.com/lamcao/aipentest/internal/browserrecon"
	"github.com/lamcao/aipentest/internal/finding"
)

// CSRFCheckID is the finding class for CSRF review concerns.
const CSRFCheckID = "csrf"

var csrfTokenExact = map[string]bool{
	"csrf_token": true, "authenticity_token": true, "__requestverificationtoken": true,
	"csrfmiddlewaretoken": true, "_csrf": true, "xsrf_token": true, "_token": true,
}

var csrfTokenSubstrings = []string{"csrf", "xsrf", "authenticity", "requestverification"}

// hasCSRFToken reports whether any field NAME looks like an anti-CSRF token
// (case-insensitive). Deny-by-presence: values are never inspected.
func hasCSRFToken(fields []string) bool {
	for _, f := range fields {
		n := strings.ToLower(strings.TrimSpace(f))
		if csrfTokenExact[n] {
			return true
		}
		for _, s := range csrfTokenSubstrings {
			if strings.Contains(n, s) {
				return true
			}
		}
	}
	return false
}

// sessionCookieSameSiteNone returns the first session-named cookie with an
// explicit SameSite=None. Default/Lax/Strict/unset do not qualify.
func sessionCookieSameSiteNone(cookies []*http.Cookie) (string, bool) {
	for _, c := range cookies {
		if c == nil || !sessionCookieNames[strings.ToLower(c.Name)] {
			continue
		}
		if c.SameSite == http.SameSiteNoneMode {
			return c.Name, true
		}
	}
	return "", false
}

// CSRFConcern returns a review-tier concern for a non-GET form that carries no
// anti-CSRF token field while the session cookie is SameSite=None. form.Action
// must already be resolved. The note never contains cookie or token values.
func CSRFConcern(form browserrecon.Form, cookies []*http.Cookie) (finding.Finding, bool) {
	if strings.EqualFold(strings.TrimSpace(form.Method), "GET") || hasCSRFToken(form.Fields) {
		return finding.Finding{}, false
	}
	name, ok := sessionCookieSameSiteNone(cookies)
	if !ok {
		return finding.Finding{}, false
	}
	return finding.Finding{
		Title:        "Possible CSRF: state-changing form without anti-CSRF token",
		Class:        CSRFCheckID,
		Severity:     "medium",
		Endpoint:     form.Action,
		Unverified:   true,
		Verification: "concern",
		Evidence: []finding.Evidence{{
			Note: "form action " + form.Action + "; session cookie " + name + " has SameSite=None; no anti-CSRF token field present — manually verify origin/referer validation",
		}},
	}, true
}
