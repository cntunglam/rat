package checks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"github.com/lamcao/aipentest/internal/policy"
	"github.com/lamcao/aipentest/internal/toolexec"
)

type techDetectResult struct {
	TemplateID  string `json:"template-id"`
	MatcherName string `json:"matcher-name"`
	Host        string `json:"host"`
	MatchedAt   string `json:"matched-at"`
}

// RunTechDetect runs nuclei's technology-detection templates (tag "tech")
// against in-scope targets and returns host[:port] -> detected technology names.
//
// Unlike RunNuclei it is deliberately NOT gated on POST: tech-detection
// templates only issue GET requests, so this is the one nuclei path that is
// allowed on read-only engagements. Every target and every reported match is
// still checked against scope with a GET policy check.
// skipped is true when nuclei is absent or no target is in scope.
// A nuclei run error with partial output is treated as best-effort success
// (the parsed technologies are returned, the error dropped); the error is
// returned only when nothing was parsed.
func RunTechDetect(ctx context.Context, r toolexec.Runner, pol *policy.Engine, targets []string) (map[string][]string, bool, error) {
	if pol == nil || !r.Available("nuclei") {
		return nil, true, nil
	}
	args := []string{"-jsonl", "-silent", "-disable-update-check", "-tags", "tech",
		"-no-interactsh", "-disable-redirects", "-rate-limit", "50"}
	n := 0
	for _, t := range targets {
		if pol.Check("GET", t).Allowed {
			args = append(args, "-target", t)
			n++
		}
	}
	if n == 0 {
		return nil, true, nil
	}

	stdout, _, runErr := r.Run(ctx, "nuclei", args...)
	seen := map[string]map[string]bool{}
	out := map[string][]string{}
	sc := bufio.NewScanner(bytes.NewReader(stdout))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var res techDetectResult
		if json.Unmarshal([]byte(line), &res) != nil {
			continue
		}
		tech := strings.TrimSpace(res.MatcherName)
		if tech == "" {
			tech = techFromTemplateID(res.TemplateID)
		}
		ep := res.MatchedAt
		if ep == "" {
			ep = res.Host
		}
		if tech == "" || !pol.Check("GET", ep).Allowed {
			continue
		}
		host := techHostKey(ep)
		if host == "" {
			continue
		}
		key := strings.ToLower(tech)
		if seen[host] == nil {
			seen[host] = map[string]bool{}
		}
		if seen[host][key] {
			continue
		}
		seen[host][key] = true
		out[host] = append(out[host], tech)
	}
	for _, v := range out {
		sort.Strings(v)
	}
	if runErr != nil && len(out) == 0 {
		return nil, false, runErr
	}
	return out, false, nil
}

// techFromTemplateID derives a tech name for matches without a matcher-name,
// e.g. "nginx-detect" or "nginx-detection" -> "nginx". The generic
// "tech-detect" template always carries a matcher-name, so it yields "".
func techFromTemplateID(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, suf := range []string{"-detection", "-detect"} {
		if strings.HasSuffix(id, suf) {
			id = strings.TrimSuffix(id, suf)
			break
		}
	}
	if id == "tech" {
		return ""
	}
	return id
}

// techHostKey returns host[:port], matching the recon Signals key.
func techHostKey(ep string) string {
	if !strings.Contains(ep, "://") {
		ep = "http://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}
