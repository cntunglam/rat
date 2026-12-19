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

// MaskSecretBody replaces a raw secret value with a fingerprint: the first and
// last 4 characters (so an operator can recognise WHICH credential is meant)
// plus an 8-hex sha256 prefix (so a rotation is trackable across reports),
// while the usable middle of the secret is never persisted. Values of 8
// characters or fewer are masked without the edge characters, because
// first/last 4 would reproduce them whole. Already-masked input is returned
// unchanged.
func MaskSecretBody(v string) string {
	if v == "" || strings.HasPrefix(v, maskedBodyPrefix) {
		return v
	}
	sum := sha256.Sum256([]byte(v))
	fp := hex.EncodeToString(sum[:])[:8]
	if len(v) <= 8 {
		return maskedBodyPrefix + " sha256:" + fp + "]"
	}
	return maskedBodyPrefix + " " + v[:4] + "…" + v[len(v)-4:] + " sha256:" + fp + "]"
}

// RedactFinding returns a copy of f safe to persist into shareable exports
// (findings.json, the rendered report artifacts, the workspace results.json),
// applying the same policy the MCP resources use for their redacted view:
//
//   - evidence request/response headers are masked by NAME (llm.RedactHeaders)
//     so live account Authorization/Cookie credentials never reach an artifact;
//   - for secret-exposure classes (history.IsSecretExposureClass) the evidence
//     body IS the secret (.env dump, harvested frontend token), so it is
//     replaced with a MaskSecretBody fingerprint.
//
// Everything else — method, URL, status, non-secret bodies, notes, the
// verification tier — is preserved verbatim so the artifact stays useful for
// reproduction. The input finding and its maps are never mutated, and the
// redaction is idempotent (safe to apply again on reload/re-export).
func RedactFinding(f finding.Finding) finding.Finding {
	if len(f.Evidence) == 0 {
		return f
	}
	secretBody := history.IsSecretExposureClass(f.Class)
	ev := make([]finding.Evidence, len(f.Evidence))
	for i, e := range f.Evidence {
		e.Request.Headers = llm.RedactHeaders(e.Request.Headers)
		e.Response.Headers = llm.RedactHeaders(e.Response.Headers)
		if secretBody {
			e.Request.Body = MaskSecretBody(e.Request.Body)
			e.Response.Body = MaskSecretBody(e.Response.Body)
		}
		ev[i] = e
	}
	out := f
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
