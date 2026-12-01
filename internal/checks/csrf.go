package checks

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/lamcao/aipentest/internal/browserrecon"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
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
		if isCSRFTokenName(f) {
			return true
		}
	}
	return false
}

// isCSRFTokenName reports whether a single field name looks like an anti-CSRF token.
func isCSRFTokenName(f string) bool {
	n := strings.ToLower(strings.TrimSpace(f))
	if csrfTokenExact[n] {
		return true
	}
	for _, s := range csrfTokenSubstrings {
		if strings.Contains(n, s) {
			return true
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

// CheckCSRF proves CSRF by replaying a form twice: a control as captured
// (same-origin Origin/Referer, full body) and a forged request (spoofed
// Origin/Referer, anti-CSRF token field removed). A finding is returned only
// when the control succeeds and the forged request succeeds with an equivalent
// response. Any ambiguity yields a zero finding. Works with or without a token
// field: a token-less form is provable via origin validation alone.
func CheckCSRF(ctx context.Context, eng *httpengine.Engine, fv browserrecon.FormValues, cookies []*http.Cookie, forgedOrigin string) (finding.Finding, error) {
	u, err := url.Parse(fv.Action)
	if err != nil || u.Scheme == "" || u.Host == "" || forgedOrigin == "" {
		return finding.Finding{}, nil
	}
	sameOrigin := u.Scheme + "://" + u.Host
	method := strings.ToUpper(strings.TrimSpace(fv.Method))
	if method == "" {
		method = "POST"
	}

	full := url.Values{}
	stripped := url.Values{}
	var tokenField string
	for k, v := range fv.Fields {
		full.Set(k, v)
		if isCSRFTokenName(k) {
			if tokenField == "" || k < tokenField {
				tokenField = k
			}
			continue
		}
		stripped.Set(k, v)
	}

	var parts []string
	for _, c := range cookies {
		if c != nil && c.Name != "" {
			parts = append(parts, c.Name+"="+c.Value)
		}
	}
	if len(parts) == 0 {
		// CSRF needs an ambient credential; without one nothing can be attributed.
		return finding.Finding{}, nil
	}
	cookieHdr := strings.Join(parts, "; ")
	accepted := func(ev finding.Evidence) bool {
		return isSuccess(ev) && !notData(ev.Response.Body)
	}

	send := func(origin string, body string) (finding.Evidence, error) {
		ev, err := eng.DoAnonymous(ctx, httpengine.Request{
			Method: method,
			URL:    fv.Action,
			Headers: map[string]string{
				"Cookie":       cookieHdr,
				"Origin":       origin,
				"Referer":      origin,
				"Content-Type": "application/x-www-form-urlencoded",
			},
			Body: body,
		})
		// A 401 / login redirect is a "not accepted" signal, not a failure.
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return ev, nil
		}
		return ev, err
	}

	control, err := send(sameOrigin, full.Encode())
	if err != nil {
		return finding.Finding{}, err
	}
	if !accepted(control) {
		return finding.Finding{}, nil
	}
	forged, err := send(forgedOrigin, stripped.Encode())
	if err != nil {
		return finding.Finding{}, err
	}
	if !accepted(forged) || !equivalent(control, forged) {
		return finding.Finding{}, nil
	}

	// Captured requests carry the session cookie and form values; never keep them.
	scrub := func(ev finding.Evidence) finding.Evidence {
		h := map[string]string{}
		for k, v := range ev.Request.Headers {
			if !strings.EqualFold(k, "Cookie") {
				h[k] = v
			}
		}
		ev.Request.Headers = h
		ev.Request.Body = ""
		body := ev.Response.Body
		for _, c := range cookies {
			if c != nil && len(c.Value) >= 4 {
				body = strings.ReplaceAll(body, c.Value, "[REDACTED]")
			}
		}
		for k, v := range fv.Fields {
			if isCSRFTokenName(k) && len(v) >= 4 {
				body = strings.ReplaceAll(body, v, "[REDACTED]")
			}
		}
		if len(body) > 500 {
			body = body[:500] + "...[truncated]"
		}
		ev.Response.Body = body
		return ev
	}
	control = scrub(control)
	forged = scrub(forged)
	control.Note = "control: same-origin request as captured, full form body: accepted"
	stripNote := "no anti-CSRF token field present to strip"
	if tokenField != "" {
		stripNote = "anti-CSRF token field " + tokenField + " removed"
	}
	forged.Note = "forged: Origin/Referer set to " + forgedOrigin + "; " + stripNote + ": accepted with an equivalent response"

	return finding.Finding{
		Title:       "CSRF: state-changing request accepted cross-origin on " + fv.Action,
		Class:       CSRFCheckID,
		Severity:    "high",
		Endpoint:    fv.Action,
		Consequence: "A malicious site can make a victim's browser submit this form with the victim's session, performing the action on their behalf without their consent.",
		Remediation: "Require an unpredictable per-session anti-CSRF token validated server-side, validate Origin/Referer, and set session cookies SameSite=Lax or Strict.",
		Evidence:    []finding.Evidence{control, forged},
	}, nil
}
