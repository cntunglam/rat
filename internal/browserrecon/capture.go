package browserrecon

import (
	neturl "net/url"
	"strings"
)

// csrfFieldNames are the common anti-CSRF form/JSON field names scanned for in a
// captured login body. Matching is case-insensitive and substring-based (a
// heuristic signal, not a parse), so a body carrying any of these is flagged.
var csrfFieldNames = []string{
	"csrf",
	"_csrf",
	"csrf_token",
	"authenticity_token",
	"__requestverificationtoken",
	"_token",
	"xsrf",
}

// selectLoginRequest reduces the requests captured around a login submit to the
// one credential-bearing LoginRequest, or nil when none was observed. It is
// pure (no browser, no policy): the candidates are already in-scope by
// construction (only interceptor-allowed requests are captured). It picks the
// FIRST non-GET candidate whose Body contains username (the submitted username
// appearing in the request body is the credential marker; on an SPA the POST
// goes to an API route, not the form action, so URL is NOT used to match). The
// chosen request's ContentType is taken from its captured Content-Type header,
// HasCSRF from a CSRF-field-name scan of the body, and UserField best-effort
// from the field whose value equals username.
//
// The returned Body carries the real credentials; callers must keep it local
// and never log it.
func selectLoginRequest(cands []capturedReq, username string) *LoginRequest {
	for _, c := range cands {
		if strings.EqualFold(c.Method, "GET") {
			continue
		}
		if username == "" || !bodyContainsMarker(c.Body, username) {
			continue
		}
		ct := c.ContentType
		if ct == "" {
			ct = headerValue(c.Headers, "Content-Type")
		}
		return &LoginRequest{
			URL:           c.URL,
			Method:        c.Method,
			ContentType:   ct,
			Body:          c.Body,
			Headers:       c.Headers,
			UserField:     userFieldCarrying(c.Body, username),
			SubmittedUser: username,
			HasCSRF:       bodyHasCSRF(c.Body),
		}
	}
	return nil
}

// bodyContainsMarker reports whether body carries the marker value (the
// submitted username or reset email). It matches the raw marker and, as a
// fallback, its form-urlencoded form: a form-urlencoded body percent-encodes
// special characters (a reset email's '@' becomes %40), which a raw substring
// scan would miss. For a marker with no special characters QueryEscape returns
// the marker unchanged, so this never changes which request a plain login
// matches; it only additionally recognises percent-encoded markers.
func bodyContainsMarker(body, marker string) bool {
	if strings.Contains(body, marker) {
		return true
	}
	if esc := neturl.QueryEscape(marker); esc != marker && strings.Contains(body, esc) {
		return true
	}
	return false
}

// headerValue looks a header up case-insensitively (captured header maps are not
// canonicalised). It returns "" when absent.
func headerValue(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

// bodyHasCSRF reports whether the body appears to carry an anti-CSRF token
// field. It is a case-insensitive substring scan so it covers both
// form-urlencoded (authenticity_token=...) and JSON ("csrf_token":"...") bodies.
func bodyHasCSRF(body string) bool {
	low := strings.ToLower(body)
	for _, name := range csrfFieldNames {
		if strings.Contains(low, name) {
			return true
		}
	}
	return false
}

// userFieldCarrying returns, best-effort, the name of the field whose value is
// the submitted username. It parses a form-urlencoded body first (the common
// case); failing that it scans a JSON body for a "key":"username" pair. It
// returns "" when the field cannot be identified.
func userFieldCarrying(body, username string) string {
	if username == "" {
		return ""
	}
	if vals, err := neturl.ParseQuery(body); err == nil {
		for k, vs := range vals {
			for _, v := range vs {
				if v == username {
					return k
				}
			}
		}
	}
	// JSON best-effort: find "<field>" : "<username>" (username is escaped as it
	// would appear in a JSON string value).
	needle := `:"` + jsonEscape(username) + `"`
	if idx := strings.Index(body, needle); idx > 0 {
		head := body[:idx]
		if q := strings.LastIndexByte(head, '"'); q > 0 {
			if start := strings.LastIndexByte(head[:q], '"'); start >= 0 {
				return head[start+1 : q]
			}
		}
	}
	return ""
}

// jsonEscape escapes the characters that would differ between a raw string and
// its JSON string-literal form, so a username can be matched inside a JSON body.
func jsonEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return r.Replace(s)
}
