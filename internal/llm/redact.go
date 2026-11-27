package llm

import "regexp"

const redacted = "[REDACTED]"

var (
	bearerRe = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	assignRe = regexp.MustCompile(`(?i)((?:api[_-]?key|secret|token)["']?\s*[:=]\s*)["']?[^\s"',;]+["']?`)
	emailRe  = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
)

// Redact masks bearer tokens, secret/key assignments and email addresses so
// evidence can be sent to a cloud model. It errs toward over-redaction.
func Redact(s string) string {
	s = bearerRe.ReplaceAllString(s, "Bearer "+redacted)
	s = assignRe.ReplaceAllString(s, "${1}"+redacted)
	s = emailRe.ReplaceAllString(s, redacted)
	return s
}
