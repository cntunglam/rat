// Package report renders the findings store into a two-tier report: an
// executive summary for non-technical stakeholders and a full technical
// report with reproduction evidence.
package report

import (
	"bytes"
	"embed"
	htmltemplate "html/template"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	texttemplate "text/template"

	"github.com/lamcao/aipentest/internal/finding"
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
}

// reportData is the template root: findings plus run-level context.
type reportData struct {
	Findings          []finding.Finding
	OutOfScopeBlocked int
}

// Render writes report.md, report.html and findings.json into outDir,
// creating it if needed.
func Render(store *finding.Store, stats RunStats, outDir string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	findings := store.List()
	data := reportData{Findings: findings, OutOfScopeBlocked: stats.OutOfScopeBlocked}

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

	var js bytes.Buffer
	if err := store.ExportJSON(&js); err != nil {
		return err
	}

	for name, data := range map[string][]byte{
		"report.md":     md.Bytes(),
		"report.html":   html.Bytes(),
		"findings.json": js.Bytes(),
	} {
		if err := os.WriteFile(filepath.Join(outDir, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
