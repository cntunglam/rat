package report

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/stretchr/testify/require"
)

func sampleStore() *finding.Store {
	s := finding.NewStore()
	s.Add(context.Background(), finding.Finding{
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
	require.NoError(t, Render(sampleStore(), RunStats{}, dir))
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

func TestRender_MarksUnverifiedFindingsInBothTiers(t *testing.T) {
	s := finding.NewStore()
	s.Add(context.Background(), finding.Finding{
		ID: "x", Title: "Proven IDOR", Class: "idor", Severity: "high",
		Endpoint: "/api/orders/2", Consequence: "Proven consequence.", Remediation: "Fix it.",
		Evidence: []finding.Evidence{{Response: finding.CapturedResponse{Status: 200, Body: "data"}}},
	})
	s.Add(context.Background(), finding.Finding{
		ID: "y", Title: "Suspected secret leak", Class: "secret", Severity: "medium",
		Endpoint: "/app.js", Consequence: "Possible consequence.", Remediation: "Rotate.",
		Unverified: true,
	})
	dir := t.TempDir()
	require.NoError(t, Render(s, RunStats{}, dir))

	for _, name := range []string{"report.md", "report.html"} {
		body := read(t, dir, name)
		exec, tech, ok := strings.Cut(body, "Technical")
		require.True(t, ok, name)
		// Unverified finding marked in BOTH tiers.
		require.Contains(t, exec, "UNVERIFIED", name)
		require.Contains(t, tech, "UNVERIFIED", name)
		require.Contains(t, tech, "WITHOUT supporting native-check evidence", name)
		// The verified finding's title is not tagged UNVERIFIED.
		require.NotContains(t, body, "Proven IDOR [UNVERIFIED]", name)
	}
}

func TestRender_HTMLEscapesEvidence(t *testing.T) {
	html := read(t, render(t), "report.html")
	require.NotContains(t, html, "<script>alert(1)</script>")
	require.Contains(t, html, "&lt;script&gt;alert(1)&lt;/script&gt;")
}

func TestRender_WarnsOnOutOfScopeBlocks(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, Render(finding.NewStore(), RunStats{OutOfScopeBlocked: 42}, dir))
	md, err := os.ReadFile(filepath.Join(dir, "report.md"))
	require.NoError(t, err)
	require.Contains(t, string(md), "42")
	require.Contains(t, string(md), "out of scope")
	html, err := os.ReadFile(filepath.Join(dir, "report.html"))
	require.NoError(t, err)
	require.Contains(t, string(html), "42")
	require.Contains(t, string(html), "out of scope")
}

func lifecycleStore() *finding.Store {
	s := finding.NewStore()
	s.Add(context.Background(), finding.Finding{Title: "Passive header leak", Class: "headers", Severity: "low", Endpoint: "/a", Consequence: "c1", Remediation: "r1"})
	s.Add(context.Background(), finding.Finding{Title: "Verified SQLi", Class: "sqli", Severity: "high", Endpoint: "/b", Consequence: "c2", Remediation: "r2", Active: true, Verification: "verified"})
	s.Add(context.Background(), finding.Finding{Title: "Rejected XSS", Class: "xss", Severity: "medium", Endpoint: "/c", Consequence: "c3", Remediation: "r3", Active: true, Verification: "rejected"})
	s.Add(context.Background(), finding.Finding{Title: "Flaky IDOR", Class: "idor", Severity: "high", Endpoint: "/d", Consequence: "c4", Remediation: "r4", Active: true, Verification: "needs_rerun"})
	return s
}

func TestRender_IncludesVerifiedExcludesRejected(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, Render(lifecycleStore(), RunStats{}, dir))
	for _, name := range []string{"report.md", "report.html"} {
		body := read(t, dir, name)
		require.Contains(t, body, "Passive header leak", name)
		require.Contains(t, body, "Verified SQLi", name)
		require.NotContains(t, body, "Rejected XSS", name)
	}
}

func TestRender_ListsNeedsRerunAsUnresolved(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, Render(lifecycleStore(), RunStats{Loopbacks: 2, Outcome: "stopped: loop-back cap reached"}, dir))
	for _, name := range []string{"report.md", "report.html"} {
		body := read(t, dir, name)
		head, unresolved, ok := strings.Cut(body, "Unresolved / Needs Re-run")
		require.True(t, ok, name)
		require.Contains(t, unresolved, "Flaky IDOR", name)
		require.NotContains(t, head, "Flaky IDOR", name, "unresolved findings must not appear as reported findings")
		require.Contains(t, body, "stopped: loop-back cap reached", name)
		require.Contains(t, body, "2 loop-back", name)
	}
}

func TestRender_ZeroFindingsAdmonition(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, Render(finding.NewStore(), RunStats{}, dir))
	for _, name := range []string{"report.md", "report.html"} {
		body := read(t, dir, name)
		require.Contains(t, body, "NOT a clean bill of health", name)
	}
}

func TestRender_NativeUnverifiedActiveIsNeverProven(t *testing.T) {
	s := finding.NewStore()
	s.Add(context.Background(), finding.Finding{Title: "Guessed IDOR", Class: "bola", Severity: "high", Endpoint: "/g",
		Consequence: "c", Remediation: "r", Active: true, Unverified: true, Verification: "verified"})
	dir := t.TempDir()
	require.NoError(t, Render(s, RunStats{}, dir))
	for _, name := range []string{"report.md", "report.html"} {
		body := read(t, dir, name)
		head, unresolved, ok := strings.Cut(body, "Unresolved / Needs Re-run")
		require.True(t, ok, name)
		require.NotContains(t, head, "Guessed IDOR", name, "must not be in the proven sections")
		require.Contains(t, unresolved, "Guessed IDOR", name)
		require.Contains(t, unresolved, "UNVERIFIED", name)
	}
}

func TestRender_FindingsJSONExcludesRejected(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, Render(lifecycleStore(), RunStats{}, dir))
	js := read(t, dir, "findings.json")
	require.NotContains(t, js, "Rejected XSS")
	require.Contains(t, js, "Verified SQLi")
	require.Contains(t, js, "Flaky IDOR")
}
