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

func TestReport_ConcernGoesToReviewTier(t *testing.T) {
	// A passive injection-risk concern: Unverified, Verification "concern",
	// grounded on a signal carried in Evidence.Note.
	const signal = "reflected input observed at /search param q (grounding signal); no active test performed"
	s := finding.NewStore()
	s.Add(context.Background(), finding.Finding{
		Title: "Possible reflected XSS", Class: "xss", Severity: "medium", Endpoint: "/search",
		Consequence: "Input may be reflected unescaped.", Remediation: "Encode output.",
		Unverified: true, Verification: "concern",
		Evidence: []finding.Evidence{{Note: signal}},
	})
	// A concern recorded after the discover snapshot can be flipped Active by
	// MarkActiveExcept; it must still route to the review tier by its sentinel.
	s.Add(context.Background(), finding.Finding{
		Title: "Possible SSTI", Class: "ssti", Severity: "medium", Endpoint: "/render",
		Consequence: "Template expression may be evaluated.", Remediation: "Sandbox templates.",
		Active: true, Unverified: true, Verification: "concern",
		Evidence: []finding.Evidence{{Note: "template metacharacters echoed back (grounding signal)"}},
	})
	dir := t.TempDir()
	require.NoError(t, Render(s, RunStats{}, dir))

	for _, name := range []string{"report.md", "report.html"} {
		body := read(t, dir, name)
		head, review, ok := strings.Cut(body, "Unresolved / Needs Re-run")
		require.True(t, ok, name)
		// Concern lives ONLY in the review tier, never in the Executive Summary
		// or Technical Report above the heading.
		require.NotContains(t, head, "Possible reflected XSS", name)
		require.NotContains(t, head, "Possible SSTI", name)
		require.Contains(t, review, "Possible reflected XSS", name)
		require.Contains(t, review, "Possible SSTI", name)
		// Labeled as a review candidate with the no-active-test wording.
		require.Contains(t, review, "review candidate", name)
		require.Contains(t, review, "no active test performed", name)
		// Grounding signal from Evidence.Note surfaced.
		require.Contains(t, review, "grounding signal", name)
		// A concern must NOT read as the native-check "UNVERIFIED" kind.
		require.NotContains(t, review, "no native-check evidence", name)
	}
	// It still exports with its sentinel (not dropped like rejected).
	js := read(t, dir, "findings.json")
	require.Contains(t, js, "\"concern\"")
}

func TestReport_VerifiedStillReported(t *testing.T) {
	// Regression: a verified active finding and a passive non-concern finding
	// both still land in the reported tier, not the review tier.
	s := finding.NewStore()
	s.Add(context.Background(), finding.Finding{Title: "Verified SQLi", Class: "sqli", Severity: "high",
		Endpoint: "/b", Consequence: "c2", Remediation: "r2", Active: true, Verification: "verified"})
	s.Add(context.Background(), finding.Finding{Title: "Passive header leak", Class: "headers", Severity: "low",
		Endpoint: "/a", Consequence: "c1", Remediation: "r1"})
	dir := t.TempDir()
	require.NoError(t, Render(s, RunStats{}, dir))
	for _, name := range []string{"report.md", "report.html"} {
		body := read(t, dir, name)
		head, review, _ := strings.Cut(body, "Unresolved / Needs Re-run")
		require.Contains(t, head, "Verified SQLi", name)
		require.Contains(t, head, "Passive header leak", name)
		require.NotContains(t, review, "Verified SQLi", name)
		require.NotContains(t, review, "Passive header leak", name)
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
