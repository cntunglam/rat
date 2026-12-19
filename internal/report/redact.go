package report

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/history"
	"github.com/cntunglam/rat/internal/llm"
)

// maskedBodyPrefix marks an evidence body that was already replaced with a
// secret fingerprint, so re-redaction (results.json re-exported into
// findings.json) is idempotent and never re-fingerprints the mask itself.
const maskedBodyPrefix = "[REDACTED secret body"

// redactedMarker is the mask llm.Redact substitutes for a credential value.
const redactedMarker = "[REDACTED]"

// redactStable applies llm.Redact without disturbing text that already
// carries redaction markers: findings reach an export redacted once already
// (results.json is redacted at save, then re-redacted at render), and
// llm.Redact's unquoted-value branch would otherwise swallow the characters
// trailing a marker (a JSON "}", a URL "&next=param") on the second pass.
// The text is redacted per segment between markers, so re-redaction is
// byte-stable while marker-free (raw) text goes through llm.Redact whole.
func redactStable(s string) string {
	if !strings.Contains(s, redactedMarker) {
		return llm.Redact(s)
	}
	parts := strings.Split(s, redactedMarker)
	for i, p := range parts {
		parts[i] = llm.Redact(p)
	}
	return strings.Join(parts, redactedMarker)
}

// maskEdgeRunes is the minimum rune length of a secret value for which
// MaskSecretBody shows its first and last 4 runes. Below it, the edge
// characters plus the 32-bit hash prefix shrink a short secret's brute-force
// space enough to recover it, so the value is masked whole.
const maskEdgeRunes = 24

// MaskSecretBody replaces a raw secret value with a fingerprint: an 8-hex
// sha256 prefix, so a rotation is trackable across reports. Values of at least
// maskEdgeRunes runes additionally keep their first and last 4 runes so an
// operator can recognise WHICH credential is meant; shorter values are masked
// whole. Slicing is rune-based, so a multi-byte value still yields valid
// UTF-8. Already-masked input is returned unchanged.
func MaskSecretBody(v string) string {
	if v == "" || strings.HasPrefix(v, maskedBodyPrefix) {
		return v
	}
	sum := sha256.Sum256([]byte(v))
	fp := hex.EncodeToString(sum[:])[:8]
	r := []rune(v)
	if len(r) < maskEdgeRunes {
		return maskedBodyPrefix + " sha256:" + fp + "]"
	}
	return maskedBodyPrefix + " " + string(r[:4]) + "…" + string(r[len(r)-4:]) + " sha256:" + fp + "]"
}

// RedactFinding is the single canonical redaction every findings export
// applies (the report artifacts, findings.json, the workspace results.json;
// the MCP resources delegate to it and harden further). It masks the fields
// that can carry live credentials while keeping the reproduction data:
//
//   - evidence request/response headers are masked by NAME (llm.RedactHeaders)
//     so the accounts' Authorization/Cookie values never reach an artifact;
//   - Endpoint, evidence Request.URL and Note pass through llm.Redact
//     (marker-stably, see redactStable), which masks credential-named keys
//     (query tokens, assigned secrets, emails) and keeps paths reproducible;
//   - evidence bodies pass through the same redaction: a login capture
//     carries the real password in its request body and the issued session
//     token in its response body;
//   - for secret-exposure classes (history.IsSecretExposureClass) the body IS
//     the secret (.env dump, harvested frontend token) that key regexes miss,
//     so MaskSecretBody fingerprints it on top.
//
// The input finding and its maps are never mutated, and the redaction is
// idempotent (safe to apply again on reload/re-export).
func RedactFinding(f finding.Finding) finding.Finding {
	out := f
	out.Endpoint = redactStable(f.Endpoint)
	if len(f.Evidence) == 0 {
		return out
	}
	body := redactStable
	if history.IsSecretExposureClass(f.Class) {
		body = func(b string) string { return MaskSecretBody(redactStable(b)) }
	}
	ev := make([]finding.Evidence, len(f.Evidence))
	for i, e := range f.Evidence {
		e.Request.URL = redactStable(e.Request.URL)
		e.Request.Headers = llm.RedactHeaders(e.Request.Headers)
		e.Request.Body = body(e.Request.Body)
		e.Response.Headers = llm.RedactHeaders(e.Response.Headers)
		e.Response.Body = body(e.Response.Body)
		e.Note = redactStable(e.Note)
		ev[i] = e
	}
	out.Evidence = ev
	return out
}

// RedactFindings redacts every finding; see RedactFinding.
func RedactFindings(in []finding.Finding) []finding.Finding {
	out := make([]finding.Finding, len(in))
	for i, f := range in {
		out[i] = RedactFinding(f)
	}
	return out
}
