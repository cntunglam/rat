package checks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/kb"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/techfp"
	"github.com/cntunglam/rat/internal/toolexec"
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
// interactshURL is the configured OAST collaborator server URL (empty = none
// configured): with it, nuclei's interactsh-backed templates are pointed at
// the OPERATOR-TRUSTED collaborator (-interactsh-url) instead of being
// disabled; without it, OAST callbacks stay disabled (-no-interactsh) exactly
// as before, so no callback embedding the target host ever reaches a public
// third-party server.
//
// Tech targeting only NARROWS by exclusion and fails open. For each target,
// techs detected with adequate confidence rule out their mutually-exclusive
// peers (e.g. wordpress => drupal/joomla/magento); those peer tags are appended
// to -exclude-tags. The detected stack's own tags and all agnostic templates
// are never excluded. Targets are grouped by identical exclude set so each
// target is scanned exactly once. A nil/empty/low-confidence profile or nil KB
// adds no excludes, giving exactly the untargeted run. profiles is keyed by
// host; k (optional, nil-safe) supplies the peer lookup.
func RunNuclei(ctx context.Context, r toolexec.Runner, pol *policy.Engine, targets []string, profiles map[string]techfp.TechProfile, k *kb.KB, interactshURL string) (findings []finding.Finding, skipped bool, err error) {
	if pol == nil || !r.Available("nuclei") {
		return nil, true, nil
	}
	// -no-interactsh: never send OAST callbacks (embedding the target host) to
	// public third-party servers — unless the operator configured their OWN
	// collaborator, which is then wired via -interactsh-url. -disable-redirects:
	// no off-scope redirect following.
	interactsh := []string{"-no-interactsh"}
	if strings.TrimSpace(interactshURL) != "" {
		interactsh = []string{"-interactsh-url", strings.TrimSpace(interactshURL)}
	}
	base := []string{"-jsonl", "-silent", "-disable-update-check", "-exclude-tags", "dos,intrusive,fuzzing"}
	base = append(base, interactsh...)
	base = append(base, "-disable-redirects", "-rate-limit", "50")
	var inScope []string
	for _, t := range targets {
		if pol.Check("GET", t).Allowed {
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

	// Group targets by identical (possibly narrowed) argument prefix.
	type group struct {
		prefix  []string
		targets []string
	}
	var groups []*group
	byKey := map[string]*group{}
	for _, t := range inScope {
		full := targetedNucleiArgs(base, t, profiles, k)
		prefix := full[:len(full)-2] // drop trailing "-target", t
		key := strings.Join(prefix, "\x00")
		g := byKey[key]
		if g == nil {
			g = &group{prefix: prefix}
			byKey[key] = g
			groups = append(groups, g)
		}
		g.targets = append(g.targets, t)
	}

	var firstErr error
	for _, g := range groups {
		args := append([]string{}, g.prefix...)
		for _, t := range g.targets {
			args = append(args, "-target", t)
		}
		stdout, _, runErr := r.Run(ctx, "nuclei", args...)
		if runErr != nil && firstErr == nil {
			firstErr = runErr
		}
		findings = appendNucleiFindings(findings, stdout, pol)
	}
	if firstErr != nil && len(findings) == 0 {
		return nil, false, firstErr
	}
	return findings, false, nil
}

// appendNucleiFindings parses nuclei JSONL, dropping off-scope results.
func appendNucleiFindings(findings []finding.Finding, stdout []byte, pol *policy.Engine) []finding.Finding {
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
		findings = append(findings, nucleiFinding(res, line))
	}
	return findings
}

// minTagConfidence is the minimum techfp confidence (0-100) for a detected
// tech to contribute nuclei tags.
const minTagConfidence = 50

// targetedNucleiArgs returns base plus "-target <target>". When the target's
// profile has adequate-confidence techs (>= minTagConfidence) whose exclusive
// peers map to nuclei tags, those tags are appended to base's -exclude-tags
// value. It only ever adds excludes for peers of detected techs; detected and
// ungrouped techs are never excluded. No/low-confidence profile or nil kb
// returns base+target unchanged.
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
	// Trigger set is techs (confident); protected set is every tech with ANY
	// evidence, so a weakly-detected peer is never excluded.
	protected := p.Techs()
	for t, c := range p.Confidence {
		if c > 0 {
			protected = append(protected, t)
		}
	}
	peers, err := k.ExcludePeerTags(techs, protected)
	if err != nil || len(peers) == 0 {
		return out
	}
	i := indexOfStr(out, "-exclude-tags")
	if i < 0 || i+1 >= len(out) {
		return out
	}
	out[i+1] = out[i+1] + "," + strings.Join(peers, ",")
	return out
}

func profileForTarget(target string, profiles map[string]techfp.TechProfile) (techfp.TechProfile, bool) {
	if p, ok := profiles[target]; ok {
		return p, true
	}
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		for key, p := range profiles {
			if strings.EqualFold(key, u.Host) || strings.EqualFold(key, u.Hostname()) || strings.EqualFold(key, target) {
				return p, true
			}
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
