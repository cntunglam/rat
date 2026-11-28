package checks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/kb"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/lamcao/aipentest/internal/techfp"
	"github.com/lamcao/aipentest/internal/toolexec"
)

var nucleiCVERe = regexp.MustCompile(`(?i)^cve-`)

type nucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string `json:"name"`
		Severity       string `json:"severity"`
		Description    string `json:"description"`
		Remediation    string `json:"remediation"`
		Classification struct {
			CVEID any `json:"cve-id"`
		} `json:"classification"`
	} `json:"info"`
	Host      string `json:"host"`
	MatchedAt string `json:"matched-at"`
}

// RunNuclei runs nuclei (non-destructive templates only) against the
// policy-approved subset of targets and converts its JSONL output to findings.
// nuclei runs outside our HTTP engine, so only in-scope targets are ever passed.
// skipped is true when nuclei is absent or no target is in scope.
//
// Tech targeting is strictly additive. The baseline invocation (all in-scope
// targets, full non-destructive template set) is built and run exactly as
// before. nuclei's -tags is an INCLUDE filter, so it must never be added to the
// baseline run; instead, for each target whose profile has adequate-confidence
// techs, a separate supplemental invocation with -tags runs afterwards and its
// findings are merged (de-duplicated). Supplemental failures are ignored. A
// nil/empty/low-confidence profile or nil KB means no supplemental run at all.
// profiles is keyed by host; k (optional, nil-safe) resolves techs to tags.
func RunNuclei(ctx context.Context, r toolexec.Runner, pol *policy.Engine, targets []string, profiles map[string]techfp.TechProfile, k ...*kb.KB) (findings []finding.Finding, skipped bool, err error) {
	if pol == nil || !r.Available("nuclei") {
		return nil, true, nil
	}
	// -no-interactsh: never send OAST callbacks (embedding the target host) to
	// public third-party servers. -disable-redirects: no off-scope redirect following.
	base := []string{"-jsonl", "-silent", "-disable-update-check", "-exclude-tags", "dos,intrusive,fuzzing",
		"-no-interactsh", "-disable-redirects", "-rate-limit", "50"}
	args := append([]string{}, base...)
	var inScope []string
	for _, t := range targets {
		if pol.Check("GET", t).Allowed {
			args = append(args, "-target", t)
			inScope = append(inScope, t)
		}
	}
	if len(inScope) == 0 {
		return nil, true, nil
	}
	// nuclei issues mutating probes it cannot be constrained to avoid, so it
	// must not run under a read-only engagement.
	if !pol.Check("POST", inScope[0]).Allowed {
		return nil, true, nil
	}

	stdout, _, runErr := r.Run(ctx, "nuclei", args...)
	findings = appendNucleiFindings(findings, nil, stdout, pol)
	if runErr != nil && len(findings) == 0 {
		return nil, false, runErr
	}

	// Supplemental tag-targeted runs (additive; errors never affect the result).
	var kbase *kb.KB
	if len(k) > 0 {
		kbase = k[0]
	}
	seen := map[string]bool{}
	for _, f := range findings {
		seen[f.Endpoint] = true
	}
	for _, t := range inScope {
		targeted := targetedNucleiArgs(base, t, profiles, kbase)
		if indexOfStr(targeted, "-tags") < 0 {
			continue
		}
		out, _, _ := r.Run(ctx, "nuclei", targeted...)
		findings = appendNucleiFindings(findings, seen, out, pol)
	}
	return findings, false, nil
}

// appendNucleiFindings parses nuclei JSONL, dropping off-scope and (when seen
// is non-nil) already-reported results.
func appendNucleiFindings(findings []finding.Finding, seen map[string]bool, stdout []byte, pol *policy.Engine) []finding.Finding {
	sc := bufio.NewScanner(bytes.NewReader(stdout))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var res nucleiResult
		if json.Unmarshal([]byte(line), &res) != nil || res.TemplateID == "" {
			continue
		}
		ep := res.MatchedAt
		if ep == "" {
			ep = res.Host
		}
		// nuclei may follow redirects or probe other hosts; never report off-scope results.
		if !pol.Check("GET", ep).Allowed {
			continue
		}
		f := nucleiFinding(res, line)
		if seen != nil {
			if seen[f.Endpoint] {
				continue
			}
			seen[f.Endpoint] = true
		}
		findings = append(findings, f)
	}
	return findings
}

// minTagConfidence is the minimum techfp confidence (0-100) for a detected
// tech to contribute nuclei tags.
const minTagConfidence = 50

// targetedNucleiArgs returns base plus "-target <target>", and, when the
// target's profile has adequate-confidence techs that map to nuclei tags, a
// "-tags" list. Callers must treat a result with "-tags" as a SUPPLEMENTAL
// invocation (nuclei -tags restricts the template set); the baseline run
// never uses it. No/low-confidence profile or nil kb returns base+target only.
func targetedNucleiArgs(base []string, target string, profiles map[string]techfp.TechProfile, k *kb.KB) []string {
	out := append(append([]string{}, base...), "-target", target)
	if k == nil || len(profiles) == 0 {
		return out
	}
	p, ok := profileForTarget(target, profiles)
	if !ok {
		return out
	}
	var techs []string
	for _, t := range p.Techs() {
		if p.Confidence[t] >= minTagConfidence {
			techs = append(techs, t)
		}
	}
	if len(techs) == 0 {
		return out
	}
	tags, err := k.NucleiTags(techs)
	if err != nil || len(tags) == 0 {
		return out
	}
	return append(out, "-tags", strings.Join(tags, ","))
}

func profileForTarget(target string, profiles map[string]techfp.TechProfile) (techfp.TechProfile, bool) {
	if p, ok := profiles[target]; ok {
		return p, true
	}
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		if p, ok := profiles[u.Host]; ok {
			return p, true
		}
		if p, ok := profiles[u.Hostname()]; ok {
			return p, true
		}
	}
	return techfp.TechProfile{}, false
}

func indexOfStr(ss []string, s string) int {
	for i, x := range ss {
		if x == s {
			return i
		}
	}
	return -1
}

func nucleiFinding(res nucleiResult, raw string) finding.Finding {
	class := "misconfig"
	if nucleiCVERe.MatchString(res.TemplateID) || nonEmptyCVEID(res.Info.Classification.CVEID) {
		class = "cve"
	}
	endpoint := res.MatchedAt
	if endpoint == "" {
		endpoint = res.Host
	}
	// Unique per template so distinct templates at one URL are not collapsed
	// by the store's Class|Endpoint dedup.
	endpoint += "#" + res.TemplateID
	title := res.Info.Name
	if title == "" {
		title = res.TemplateID
	}
	consequence := res.Info.Description
	if consequence == "" {
		consequence = "nuclei template " + res.TemplateID + " matched, indicating a known vulnerability or misconfiguration that may be exploitable."
	}
	remediation := res.Info.Remediation
	if remediation == "" {
		remediation = "Review the nuclei template " + res.TemplateID + " references, then patch or reconfigure the affected component."
	}
	return finding.Finding{
		Title:       title,
		Class:       class,
		Severity:    normSeverity(res.Info.Severity),
		Endpoint:    endpoint,
		Consequence: consequence,
		Remediation: remediation,
		Evidence: []finding.Evidence{{
			Response: finding.CapturedResponse{Body: raw},
			Note:     "detected by nuclei template " + res.TemplateID,
		}},
	}
}

func nonEmptyCVEID(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x) != ""
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
				return true
			}
		}
	}
	return false
}

func normSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "critical", "high", "medium", "low", "info":
		return s
	}
	return "info"
}
