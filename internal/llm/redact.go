package llm

import (
	"net/url"
	"regexp"
	"strings"
)

const redacted = "[REDACTED]"

var (
	bearerRe = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	authRe   = regexp.MustCompile(`(?i)(\bAuthorization\s*:\s*(?:Basic|Token)\s+)\S+`)
	// Key names may be embedded in longer identifiers (AWS_SECRET_ACCESS_KEY).
	// Values: double-quoted, single-quoted, unterminated quote to end of line,
	// or an unquoted run up to whitespace/quote (so ';' and ',' are consumed).
	assignRe = regexp.MustCompile(`(?i)([a-z0-9_-]*(?:api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key|private[_-]?key)[a-z0-9_-]*["']?\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|["'][^\n]*|[^\s"']+)`)
	emailRe  = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
)

// Redact masks, for sending evidence to a cloud model: "Bearer <token>",
// "Authorization: Basic|Token <cred>", values assigned (with = or :) to keys
// whose names contain api_key, secret, token, password, passwd, pwd,
// access_key or private_key (quoted values are consumed whole), and email
// addresses. Other text is unchanged. It is regexp-based and deliberately errs
// toward over-redaction; it is not a guarantee against every secret format.
func Redact(s string) string {
	s = bearerRe.ReplaceAllString(s, "Bearer "+redacted)
	s = authRe.ReplaceAllString(s, "${1}"+redacted)
	s = assignRe.ReplaceAllString(s, "${1}"+redacted)
	s = emailRe.ReplaceAllString(s, redacted)
	return s
}

// RedactURL returns a URL safe to send to a cloud model: scheme, host and path
// only, with the query, fragment and userinfo dropped (a leaked token may ride
// in any of them under an unkeyed name Redact cannot recognise), then run
// through Redact as a secondary net over the surviving path. A value that does
// not parse as a URL still has any ?/# tail stripped before redaction.
func RedactURL(raw string) string {
	s := strings.TrimSpace(raw)
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		clean := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
		return Redact(clean.String())
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	return Redact(s)
}

// RedactHeaders returns a NEW map with sensitive header values masked by NAME.
// The value-assignment regexes in Redact alone miss Cookie/Set-Cookie session
// credentials (e.g. sessionid=...) and raw tokens, so sensitive headers are
// masked by name here. It is shared by the agent (evidence sent to the cloud
// provider) and the history store (durable rows) so both apply identical
// name-aware masking. The input map is never mutated.
func RedactHeaders(h map[string]string) map[string]string {
	if h == nil {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[k] = RedactHeaderValue(k, v)
	}
	return out
}

// RedactHeaderValue masks a single header value by its NAME: Cookie/Set-Cookie
// and token/secret/apikey/password-named headers are replaced wholesale (their
// values are session credentials or secrets that the value regexes do not
// recognise), an Authorization value keeps its Bearer/Basic/Token masking via
// Redact, and any other value is passed through Redact unchanged otherwise.
func RedactHeaderValue(name, value string) string {
	n := strings.ToLower(name)
	switch {
	case n == "cookie" || n == "set-cookie":
		return redacted
	case n == "authorization" || n == "proxy-authorization":
		return Redact(value) // preserves Bearer/Basic/Token masking
	case strings.Contains(n, "token") || strings.Contains(n, "secret") ||
		strings.Contains(n, "api-key") || strings.Contains(n, "apikey") ||
		strings.Contains(n, "api_key") || strings.Contains(n, "password"):
		return redacted
	default:
		return Redact(value)
	}
}
