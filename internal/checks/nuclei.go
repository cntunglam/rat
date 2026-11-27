package checks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/policy"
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
func RunNuclei(ctx context.Context, r toolexec.Runner, pol *policy.Engine, targets []string) (findings []finding.Finding, skipped bool, err error) {
	if pol == nil || !r.Available("nuclei") {
		return nil, true, nil
	}
	// -no-interactsh: never send OAST callbacks (embedding the target host) to
	// public third-party servers. -disable-redirects: no off-scope redirect following.
	args := []string{"-jsonl", "-silent", "-disable-update-check", "-exclude-tags", "dos,intrusive,fuzzing",
		"-no-interactsh", "-disable-redirects", "-rate-limit", "50"}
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
	if runErr != nil && len(findings) == 0 {
		return nil, false, runErr
	}
	return findings, false, nil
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
