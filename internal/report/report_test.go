package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/stretchr/testify/require"
)

func sampleStore() *finding.Store {
	s := finding.NewStore()
	s.Add(finding.Finding{
		Title:       "Broken access control on orders",
		Class:       "idor",
		Severity:    "high",
		Endpoint:    "/api/orders/2",
		Consequence: "Any customer can read other customers' orders.",
		Remediation: "Enforce ownership checks on every order lookup.",
		Evidence: []finding.Evidence{{
			Request:  finding.CapturedRequest{Method: "GET", URL: "http://t/api/orders/2"},
			Response: finding.CapturedResponse{Status: 200, Body: "SECRETBODY <script>alert(1)</script>"},
		}},
	})
	return s
}

func render(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, Render(sampleStore(), dir))
	return dir
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(t, err)
	return string(b)
}

func TestRender_WritesThreeFiles(t *testing.T) {
	dir := render(t)
	for _, n := range []string{"report.md", "report.html", "findings.json"} {
		st, err := os.Stat(filepath.Join(dir, n))
		require.NoError(t, err, n)
		require.NotZero(t, st.Size(), n)
	}
}

func TestRender_ExecSummaryHasConsequenceNotRawPayload(t *testing.T) {
	md := read(t, render(t), "report.md")
	exec, _, ok := strings.Cut(md, "## Technical Report")
	require.True(t, ok)
	require.Contains(t, exec, "Executive Summary")
	require.Contains(t, exec, "Any customer can read other customers' orders.")
	require.Contains(t, exec, "high")
	require.NotContains(t, exec, "SECRETBODY")
	require.NotContains(t, exec, "/api/orders/2")
}

func TestRender_TechnicalSectionHasEvidenceRequestResponse(t *testing.T) {
	md := read(t, render(t), "report.md")
	_, tech, ok := strings.Cut(md, "## Technical Report")
	require.True(t, ok)
	for _, want := range []string{"/api/orders/2", "Enforce ownership checks", "GET", "http://t/api/orders/2", "200", "SECRETBODY"} {
		require.Contains(t, tech, want)
	}
}

func TestRender_HTMLEscapesEvidence(t *testing.T) {
	html := read(t, render(t), "report.html")
	require.NotContains(t, html, "<script>alert(1)</script>")
	require.Contains(t, html, "&lt;script&gt;alert(1)&lt;/script&gt;")
}
