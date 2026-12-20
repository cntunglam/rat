package report

import (
	"regexp"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
)

// assertiveRe matches the words a model writes when it believes it has PROVEN
// something. On an unverified finding they are untrue — the pipeline has no
// native proof for it — and a deliverable that says "verified readable" while
// carrying an "unverified" tier is self-contradicting.
var assertiveRe = regexp.MustCompile(`(?i)\b(verified|confirmed|proven|proves|proof of)\b`)

// unverifiedPrefix marks softened prose, so a reader can never mistake the claim
// for a proven one.
const unverifiedPrefix = "Reported (not proven by a check): "

// SoftenUnverified returns a copy where every Unverified finding's narrative
// fields state the report's own conclusion instead of an unproven assertion:
//   - "verified"/"confirmed"/"proven" become "reported"
//   - a leading "Reported (not proven by a check): " prefix is added to the
//     consequence when it is non-empty
//
// Proven findings and every other field are untouched, and the transformation is
// idempotent (re-softening already-softened text changes nothing).
func SoftenUnverified(in []finding.Finding) []finding.Finding {
	out := make([]finding.Finding, len(in))
	for i, f := range in {
		out[i] = f
		if !f.Unverified {
			continue
		}
		out[i].Title = soften(f.Title)
		// Strip our own prefix before softening (it literally contains "proven",
		// which the rewrite would otherwise mangle) and re-add it afterwards, so
		// applying this twice is a no-op.
		body := strings.TrimSpace(f.Consequence)
		body = strings.TrimSpace(strings.TrimPrefix(body, strings.TrimSpace(unverifiedPrefix)))
		if body != "" {
			out[i].Consequence = unverifiedPrefix + soften(body)
		}
	}
	return out
}

// soften rewrites assertive wording and collapses whitespace, preserving any
// existing prefix (idempotent).
func soften(s string) string {
	if s == "" {
		return s
	}
	s = assertiveRe.ReplaceAllStringFunc(s, func(m string) string {
		if strings.EqualFold(m, "proof of") {
			return "report of"
		}
		return "reported"
	})
	return s
}
