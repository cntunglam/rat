package checks

import (
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/recon"
)

// SecretClass is the triage verdict for a harvested frontend secret candidate.
type SecretClass int

const (
	// Publishable keys are public by design (e.g. Stripe pk_, Google browser keys); no finding.
	Publishable SecretClass = iota
	// Sensitive keys must never be served to browsers; they become findings.
	Sensitive
	// Unknown candidates are ambiguous and never become verified findings.
	Unknown
)

type secretRule struct {
	value    *regexp.Regexp // matched against the trimmed value (nil = skip)
	kind     *regexp.Regexp // matched against Kind (nil = skip)
	class    SecretClass
	severity string
}

var (
	kindSecretish = regexp.MustCompile(`(?i)secret|password|passwd|token`)
	kindFirebase  = regexp.MustCompile(`(?i)firebase`)
)

// secretRules is checked in order; the first match wins. Publishable rules come
// first so a publishable key can never be reported as sensitive.
var secretRules = []secretRule{
	{value: regexp.MustCompile(`^pk_(live|test)_`), class: Publishable},
	{value: regexp.MustCompile(`^AIza[0-9A-Za-z_-]{20,}`), class: Publishable},
	{value: regexp.MustCompile(`^6L[0-9A-Za-z_-]{30,}$`), class: Publishable},
	{kind: kindFirebase, class: Publishable}, // Firebase config apiKey

	{value: regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), class: Sensitive, severity: "critical"},
	{value: regexp.MustCompile(`^AKIA[0-9A-Z]{16}$`), class: Sensitive, severity: "critical"},
	{value: regexp.MustCompile(`^(sk|rk)_(live|test)_[0-9A-Za-z]+`), class: Sensitive, severity: "critical"},

	{value: regexp.MustCompile(`^(ghp|gho|ghs)_[0-9A-Za-z]{20,}`), class: Sensitive, severity: "high"},
	{value: regexp.MustCompile(`^github_pat_[0-9A-Za-z_]{20,}`), class: Sensitive, severity: "high"},
	{value: regexp.MustCompile(`^xox[bpas]-[0-9A-Za-z-]{10,}`), class: Sensitive, severity: "high"},
}

// ClassifySecret deterministically classifies a candidate. The severity is
// non-empty only for Sensitive.
func ClassifySecret(c recon.SecretCandidate) (SecretClass, string) {
	v := strings.TrimSpace(c.Value)
	for _, r := range secretRules {
		if r.value != nil && !r.value.MatchString(v) {
			continue
		}
		if r.kind != nil && !r.kind.MatchString(c.Kind) {
			continue
		}
		return r.class, r.severity
	}
	// Generic: high-entropy value under a secret/password/token-like key.
	if kindSecretish.MatchString(c.Kind) && len(v) >= 16 && shannonEntropy(v) >= 3.5 {
		return Sensitive, "high"
	}
	return Unknown, ""
}

func shannonEntropy(s string) float64 {
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	h := 0.0
	for _, c := range counts {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}

// FrontendSecretFindings turns recon's secret candidates into findings for
// Sensitive ones and returns Unknown ones for further triage. Publishable
// candidates are dropped. The raw value is kept in the finding evidence; it
// must be redacted before reaching any model provider.
func FrontendSecretFindings(s recon.Surface) (sensitive []finding.Finding, unknown []recon.SecretCandidate) {
	for _, c := range s.FrontendSecrets {
		class, sev := ClassifySecret(c)
		switch class {
		case Sensitive:
			sensitive = append(sensitive, finding.Finding{
				Title:       fmt.Sprintf("Exposed %s in frontend asset", c.Kind),
				Class:       "exposed-secret",
				Severity:    sev,
				Endpoint:    c.SourceURL,
				Consequence: "A server-side credential is served to every visitor of the frontend, so anyone can extract and use it to access the backing service or data as the application.",
				Remediation: "Revoke and rotate the credential immediately, remove it from the frontend bundle, and keep it server-side behind an authenticated backend.",
				Evidence: []finding.Evidence{{
					Note:     fmt.Sprintf("%s secret candidate found in served frontend asset", c.Kind),
					Response: finding.CapturedResponse{Body: c.Value},
				}},
			})
		case Unknown:
			unknown = append(unknown, c)
		}
	}
	return sensitive, unknown
}
