// Package report renders the findings store into a two-tier report: an
// executive summary for non-technical stakeholders and a full technical
// report with reproduction evidence.
package report

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	htmltemplate "html/template"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	texttemplate "text/template"

	"github.com/cntunglam/rat/internal/finding"
)

//go:embed templates/*.tmpl
var templates embed.FS

var backtickRun = regexp.MustCompile("`+")

// fence wraps s in a Markdown code fence longer than any backtick run in s,
// so evidence cannot break out of the block.
func fence(s string) string {
	n := 3
	for _, m := range backtickRun.FindAllString(s, -1) {
		if len(m)+1 > n {
			n = len(m) + 1
		}
	}
	f := strings.Repeat("`", n)
	return f + "\n" + s + "\n" + f
}

func inc(i int) int { return i + 1 }

// RunStats carries run-level context the report surfaces alongside findings.
type RunStats struct {
	// OutOfScopeBlocked is how many requests were refused for being out of
	// scope. A high count — especially with zero findings — warns the reader
	// that the scope may not cover the hosts under test, so "no findings" is
	// not a clean bill of health.
	OutOfScopeBlocked int
	// Loopbacks is how many results-gate loop-backs the engagement took.
	Loopbacks int
	// Outcome describes how the engagement ended (e.g. completed, or stopped
	// at the loop-back cap with partial results). Empty when unknown.
	Outcome string
	// InjectionSweep is the deterministic injection sweep's coverage. Its zero
	// value (no candidates) renders no line at all.
	InjectionSweep SweepCoverage
}

// SweepCoverage is the deterministic injection sweep's coverage record: how
// many candidate parameters the discovered surface offered, and how many of
// them the sweep actually exercised. Candidates the sweep could not reach —
// because the per-class cap or the 40% budget reservation cut them off — are
// the difference, so "N of M" is never asserted as full coverage.
type SweepCoverage struct {
	Candidates int
	Exercised  int
}

// Line renders the sweep's one-line coverage note, or "" when no sweep
// candidates were mined (the report then omits the line entirely rather than
// claiming coverage of an unexamined surface).
func (c SweepCoverage) Line() string {
	if c.Candidates <= 0 {
		return ""
	}
	skipped := c.Candidates - c.Exercised
	if skipped < 0 {
		skipped = 0
	}
	return fmt.Sprintf("injection sweep: %d of %d candidate params exercised (budget-capped: %d skipped)",
		c.Exercised, c.Candidates, skipped)
}

// reportData is the template root: findings plus run-level context.
type reportData struct {
	Findings          []finding.Finding // reported: passive + active-verified
	Unresolved        []finding.Finding // needs-rerun/unverified actives + passive review-candidate concerns
	OutOfScopeBlocked int
	Loopbacks         int
	Outcome           string
	InjectionSweep    string
}

// partition splits the store by lifecycle: passive findings and active findings
// verified by the results gate are reported; rejected ones are dropped; those
// marked needs_rerun are listed separately as unresolved. An active finding
// with no verification yet (e.g. a loop-capped partial report) is unresolved,
// never reported as proven. Passive injection-risk concerns
// (Verification=="concern") are manual-review candidates and are also routed to
// the unresolved tier, never to the reported/verified list.
func partition(all []finding.Finding) (reported, unresolved []finding.Finding) {
	for _, f := range all {
		switch {
		case f.Verification == "concern":
			// A passive injection-risk concern is a manual-review candidate,
			// never a proven finding. It is terminal (not re-verified), so it
			// routes here regardless of Active — a concern recorded after the
			// discover snapshot can be flipped Active by MarkActiveExcept.
			unresolved = append(unresolved, f)
		case f.Active && f.Unverified:
			// No native evidence: a gate verdict does not make it proven.
			unresolved = append(unresolved, f)
		case !f.Active:
			reported = append(reported, f)
		case f.Verification == "verified":
			reported = append(reported, f)
		case f.Verification == "rejected":
			// excluded
		default: // needs_rerun or not yet verified
			unresolved = append(unresolved, f)
		}
	}
	return reported, unresolved
}

// Render writes report.md, report.html and findings.json into outDir,
// creating it if needed. The dir ends up 0700 and every artifact 0600 even
// when they pre-existed with looser modes: all three are shareable exports
// that can carry masked-but-sensitive evidence. Findings pass through
// RedactFinding first, so live credentials and raw secret values are never
// persisted.
func Render(store *finding.Store, stats RunStats, outDir string) error {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	// MkdirAll leaves an already-existing dir at its old mode.
	if err := os.Chmod(outDir, 0o700); err != nil {
		return err
	}
	findings := SoftenUnverified(RedactFindings(store.List()))
	reported, unresolved := partition(findings)
	data := reportData{Findings: reported, Unresolved: unresolved,
		OutOfScopeBlocked: stats.OutOfScopeBlocked, Loopbacks: stats.Loopbacks, Outcome: stats.Outcome,
		InjectionSweep: stats.InjectionSweep.Line()}

	mdSrc, err := templates.ReadFile("templates/report.md.tmpl")
	if err != nil {
		return err
	}
	mdT, err := texttemplate.New("md").Funcs(texttemplate.FuncMap{"fence": fence, "inc": inc}).Parse(string(mdSrc))
	if err != nil {
		return err
	}
	var md bytes.Buffer
	if err := mdT.Execute(&md, data); err != nil {
		return err
	}

	htmlSrc, err := templates.ReadFile("templates/report.html.tmpl")
	if err != nil {
		return err
	}
	htmlT, err := htmltemplate.New("html").Funcs(htmltemplate.FuncMap{"inc": inc}).Parse(string(htmlSrc))
	if err != nil {
		return err
	}
	var html bytes.Buffer
	if err := htmlT.Execute(&html, data); err != nil {
		return err
	}

	// findings.json excludes rejected findings so a consumer cannot mistake them
	// for real issues; needs_rerun ones stay (the report flags them unresolved).
	exported := []finding.Finding{}
	for _, f := range findings {
		if f.Verification != "rejected" {
			exported = append(exported, f)
		}
	}
	var js bytes.Buffer
	enc := json.NewEncoder(&js)
	enc.SetIndent("", "  ")
	if err := enc.Encode(exported); err != nil {
		return err
	}

	for name, data := range map[string][]byte{
		"report.md":     md.Bytes(),
		"report.html":   html.Bytes(),
		"findings.json": js.Bytes(),
	} {
		if err := write0600(filepath.Join(outDir, name), data); err != nil {
			return err
		}
	}
	return nil
}

// write0600 writes data to path through a temp file chmod'ed 0600 and renamed
// into place: os.WriteFile keeps the mode of an already-existing file, and the
// atomic rename never leaves a half-written artifact.
func write0600(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func(err error) error {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return cleanup(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return cleanup(err)
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

// Partition is the exported two-tier split used by the report surfaces. The
// MCP resources apply a stricter variant on top of it (their redactedPartition
// demotes unverified findings out of the reported tier), so MCP tiering can be
// more conservative than what Partition alone returns.
func Partition(all []finding.Finding) (reported, unresolved []finding.Finding) {
	return partition(all)
}
