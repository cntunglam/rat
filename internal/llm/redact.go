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
	// Bare "Basic <cred>" / "Token <cred>" with no Authorization: prefix (a body
	// reflection, or a non-Authorization header passed through Redact). Only a
	// credential-SHAPED value is masked (see looksLikeCredential) so prose
	// ("Basic authentication") and challenges ("Basic realm=\"x\"") survive.
	basicTokenRe = regexp.MustCompile(`(?i)\b(Basic|Token)[ \t]+([A-Za-z0-9._~+/=-]{8,})`)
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
	s = basicTokenRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := basicTokenRe.FindStringSubmatch(m)
		if !looksLikeCredential(sub[2]) {
			return m
		}
		return sub[1] + " " + redacted
	})
	s = assignRe.ReplaceAllString(s, "${1}"+redacted)
	s = emailRe.ReplaceAllString(s, redacted)
	return s
}

// looksLikeCredential reports whether a value after a bare Basic/Token scheme is
// shaped like an opaque credential rather than an ordinary word: it carries at
// least one high-entropy signal character — an uppercase letter, a digit, or a
// base64 symbol (+ / =). A single LEADING uppercase is ignored, so Title-case
// prose ("Basic Authentication", "Token Endpoint", "Basic Settings") is left
// intact; base64/hex/opaque tokens virtually always carry a signal beyond the
// first character. An all-lowercase word has none and is left intact too.
func looksLikeCredential(v string) bool {
	for i, r := range v {
		if i == 0 && r >= 'A' && r <= 'Z' {
			continue // a single leading capital is Title-case prose, not a signal
		}
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '+' || r == '/' || r == '=' {
			return true
		}
	}
	return false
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
// recognise), an Authorization/Proxy-Authorization value keeps only its scheme
// word, and any other value is passed through Redact unchanged otherwise.
func RedactHeaderValue(name, value string) string {
	n := strings.ToLower(name)
	switch {
	case n == "cookie" || n == "set-cookie":
		return redacted
	case n == "authorization" || n == "proxy-authorization":
		// Masked whole, keeping only the scheme word: a value regex leaks
		// whatever a real token carries outside its character class (e.g. a
		// Laravel Sanctum "1|plaintext" pipe token).
		scheme, _, hasSpace := strings.Cut(strings.TrimSpace(value), " ")
		if hasSpace && scheme != "" {
			return scheme + " " + redacted
		}
		return redacted
	case strings.Contains(n, "token") || strings.Contains(n, "secret") ||
		strings.Contains(n, "api-key") || strings.Contains(n, "apikey") ||
		strings.Contains(n, "api_key") || strings.Contains(n, "password"):
		return redacted
	default:
		return Redact(value)
	}
}
