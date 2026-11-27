package llm

import "regexp"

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
