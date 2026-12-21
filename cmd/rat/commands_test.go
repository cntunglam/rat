package main

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/verifier"
	"github.com/cntunglam/rat/internal/workspace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDispatch_UnknownSubcommandErrors(t *testing.T) {
	assert.Equal(t, 2, dispatch([]string{"frobnicate"}))
}

// version is a real subcommand: it prints the build's version and exits 0, and
// must never fall through to the legacy single-shot run path.
func TestVersionHandler_PrintsBuildVersion(t *testing.T) {
	assert.Equal(t, 0, versionHandler(nil))
	assert.Equal(t, 2, versionHandler([]string{"extra"}))
}

func TestDispatch_KnownSubcommandsRecognized(t *testing.T) {
	for _, sub := range []string{"discover", "approve", "execute", "verify", "report", "run"} {
		t.Run(sub, func(t *testing.T) {
			assert.NotEqual(t, 2, dispatch([]string{sub, "-workspace", t.TempDir()}))
		})
	}
}

// pathRecorder is a minimal server that records the request paths it sees.
type pathRecorder struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen map[string]bool
}

func newPathRecorder(t *testing.T) *pathRecorder {
	t.Helper()
	pr := &pathRecorder{seen: map[string]bool{}}
	pr.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pr.mu.Lock()
		pr.seen[r.URL.Path] = true
		pr.mu.Unlock()
		_, _ = w.Write([]byte("ok")) // no links: recon stays bounded
	}))
	t.Cleanup(pr.srv.Close)
	return pr
}

func (pr *pathRecorder) saw(path string) bool {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	return pr.seen[path]
}

func TestRunAuto_EndToEndWithFakeModelVerifier(t *testing.T) {
	pr := newPathRecorder(t)
	out := t.TempDir()
	cfg := testCfg(pr.srv.URL, out)

	safeTarget := pr.srv.URL + "/safe"
	mutTarget := pr.srv.URL + "/mut"

	// One fake agent provider drives both phases in sequence: discover proposes a
	// safe and a mutating test; execute runs the approved safe test.
	agentFake := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{tc("1", "propose_action", map[string]string{
			"class": "sql-injection", "target": safeTarget, "param": "q", "rationale": "parameter looks injectable",
		})}},
		llm.Response{ToolCalls: []llm.ToolCall{tc("2", "propose_action", map[string]string{
			"class": "account-takeover", "target": mutTarget, "rationale": "password reset may be abusable",
		})}},
		llm.Response{Text: "discovery done"},
		llm.Response{ToolCalls: []llm.ToolCall{tc("3", "test_sqli", map[string]string{"url": safeTarget, "param": "q"})}},
		llm.Response{Text: "execution done"},
	)

	// The model verifier approves everything; with AllowMutations off the mutating
	// item must still be refused by the gate.
	verifierFake := llm.NewFake(
		llm.Response{Text: `{"approve_all":true}`}, // plan gate
		llm.Response{Text: `{"action":"advance"}`}, // results gate
	)
	v := verifier.ModelVerifier{P: verifierFake, AllowMutations: false}

	w, err := workspace.Create(t.TempDir(), workspace.ConfigDigest(cfg))
	require.NoError(t, err)

	require.NoError(t, runPipeline(context.Background(), w, cfg, agentFake, v, 3, &bytes.Buffer{}))

	// The run completed through report.
	assert.Equal(t, workspace.PhaseReported, w.State.Phase)
	_, statErr := os.Stat(filepath.Join(out, "report.md"))
	require.NoError(t, statErr, "an auto run must produce report.md")

	// Safety: the mutating item was rejected (never approved) and the safe item
	// was approved.
	items, err := w.LoadPlan()
	require.NoError(t, err)
	byClass := map[string]plan.Item{}
	for _, it := range items {
		byClass[it.Class] = it
	}
	assert.Equal(t, plan.StatusApproved, byClass["sql-injection"].Status, "the safe item must be approved")
	assert.Equal(t, plan.StatusRejected, byClass["account-takeover"].Status, "the mutating item must be rejected with the flag off")

	// Server-level proof: the approved safe target was probed; the rejected
	// mutating target was never requested.
	assert.True(t, pr.saw("/safe"), "the approved safe target must have been probed in execute")
	assert.False(t, pr.saw("/mut"), "the rejected mutating target must never be requested")
}

func TestRunPipeline_LoopCapStopsWithOutcome(t *testing.T) {
	pr := newPathRecorder(t)
	out := t.TempDir()
	cfg := testCfg(pr.srv.URL, out)

	// The agent proposes nothing and runs nothing; the pipeline just cycles the
	// execute/results gates under a FakeVerifier that always loops.
	agentFake := llm.NewFake(
		llm.Response{Text: "discovery done"}, // discover
		llm.Response{Text: "execute done"},   // execute round 1
		llm.Response{Text: "execute done"},   // execute round 2 (loop-back, past cap)
	)
	// Plan gate advances every round; results gate always loops to execute.
	v := &verifier.FakeVerifier{
		Plan:    []verifier.Decision{{Action: "advance"}, {Action: "advance"}},
		Results: []verifier.Decision{{Action: "loop", To: "execute"}, {Action: "loop", To: "execute"}},
	}

	w, err := workspace.Create(t.TempDir(), workspace.ConfigDigest(cfg))
	require.NoError(t, err)
	// Pre-approve so the (human-style) plan gate advances on the loop-back round.
	w.State.Phase = workspace.PhaseNew

	var buf bytes.Buffer
	require.NoError(t, runPipeline(context.Background(), w, cfg, agentFake, v, 1 /*maxLoopbacks*/, &buf))

	assert.Contains(t, buf.String(), OutcomeLoopCapReached)
	md, readErr := os.ReadFile(filepath.Join(out, "report.md"))
	require.NoError(t, readErr, "a loop-capped run still emits a partial report")
	assert.Contains(t, string(md), OutcomeLoopCapReached)
	assert.Equal(t, workspace.PhaseReported, w.State.Phase)
}

// Fix 3: when the model results gate returns a garbage reply, the pipeline must
// fail closed — no findings marked verified, no report, phase stays executed.
func TestRunPipeline_ResultsGateGarbageFailsClosed(t *testing.T) {
	pr := newPathRecorder(t)
	out := t.TempDir()
	cfg := testCfg(pr.srv.URL, out)

	w, err := workspace.Create(t.TempDir(), workspace.ConfigDigest(cfg))
	require.NoError(t, err)
	// Start at the results gate with one active finding awaiting a verdict.
	store := finding.NewStore()
	store.Add(context.Background(), finding.Finding{Title: "active", Class: "broken-access-control", Severity: "high",
		Endpoint: pr.srv.URL + "/x", Consequence: "c", Remediation: "r", Active: true})
	require.NoError(t, w.SaveResults(store))
	w.State.Phase = workspace.PhaseExecuted
	require.NoError(t, w.Save())

	v := verifier.ModelVerifier{P: llm.NewFake(llm.Response{Text: "no json here at all"})}
	err = runPipeline(context.Background(), w, cfg, llm.NewFake(), v, 3, &bytes.Buffer{})
	require.Error(t, err)
	assert.ErrorIs(t, err, verifier.ErrUnparseableResults)

	got, err := w.LoadResults()
	require.NoError(t, err)
	for _, f := range got.List() {
		assert.NotEqual(t, "verified", f.Verification, "a failed results gate must not verify findings")
	}
	assert.Equal(t, workspace.PhaseExecuted, w.State.Phase, "phase stays executed; the gate is retryable")
	_, statErr := os.Stat(filepath.Join(out, "report.md"))
	assert.True(t, os.IsNotExist(statErr), "no report on a failed-closed results gate")
}

// A target the policy engine would refuse at run time must be surfaced as a
// warning before the run: the check goes through the same engine, so it also
// catches the cases a host-glob approximation misses (path-scoped in_scope,
// out_of_scope winning over in_scope, a trailing-dot pattern).
func TestWarnUnscopedTargets_MatchesPolicyEngine(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	cfg := &config.Engagement{
		Targets: []string{
			"https://app.example.com/api/x", // in scope
			"https://app.example.com/admin", // path-scoped in_scope misses it
			"https://both.example.com",      // out_of_scope wins over in_scope
			"https://dot.example.com",       // trailing-dot pattern does not match
		},
		Scope: config.Scope{
			InScope:    []string{"app.example.com/api/*", "both.example.com", "dot.example.com."},
			OutOfScope: []string{"both.example.com"},
		},
	}
	warnUnscopedTargets(cfg)
	logged := buf.String()

	assert.NotContains(t, logged, "https://app.example.com/api/x", "an in-scope target must not warn")
	for _, want := range []string{"https://app.example.com/admin", "https://both.example.com", "https://dot.example.com"} {
		assert.Contains(t, logged, want)
	}
	assert.Equal(t, 3, strings.Count(logged, "WARNING"))
}

// output_dir is optional: a verified run renders its report into the
// workspace's report/ subdir and exits 0.
func TestRunPipeline_EmptyOutputDirRendersIntoWorkspace(t *testing.T) {
	pr := newPathRecorder(t)
	cfg := testCfg(pr.srv.URL, "")
	require.Empty(t, cfg.OutputDir)

	wsDir := t.TempDir()
	w, err := workspace.Create(wsDir, workspace.ConfigDigest(cfg))
	require.NoError(t, err)
	store := finding.NewStore()
	store.Add(context.Background(), finding.Finding{Title: "verified thing", Class: "sqli", Severity: "high",
		Endpoint: pr.srv.URL + "/x", Consequence: "c", Remediation: "r", Active: true, Verification: "verified"})
	require.NoError(t, w.SaveResults(store))
	w.State.Phase = workspace.PhaseVerified
	require.NoError(t, w.Save())

	// From PhaseVerified the pipeline short-circuits to finalReport: no model call.
	require.NoError(t, runPipeline(context.Background(), w, cfg, llm.NewFake(), verifier.HumanVerifier{}, 3, &bytes.Buffer{}),
		"the run must complete (exit 0) with output_dir unset")

	assert.Equal(t, workspace.PhaseReported, w.State.Phase)
	for _, f := range []string{"report.md", "findings.json"} {
		_, serr := os.Stat(filepath.Join(wsDir, "report", f))
		assert.NoError(t, serr, f+" must exist in the workspace report dir")
	}
}

func TestBuildVerifier_AutoRequiresVerifierModel(t *testing.T) {
	// --auto with no verifier_model must fail closed, not fall back to a cloud
	// default provider.
	_, err := buildVerifier(&config.Engagement{}, true /*auto*/)
	require.Error(t, err)
	require.Contains(t, err.Error(), "verifier_model")

	// A plain run with the human verifier needs no model and never errors.
	v, err := buildVerifier(&config.Engagement{Verifier: config.VerifierHuman}, false)
	require.NoError(t, err)
	_, ok := v.(verifier.HumanVerifier)
	assert.True(t, ok, "a non-auto human engagement uses the HumanVerifier")
}

func TestRun_HumanStopsAtApprovalGate(t *testing.T) {
	pr := newPathRecorder(t)
	out := t.TempDir()
	cfg := testCfg(pr.srv.URL, out)

	agentFake := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{tc("1", "propose_action", map[string]string{
			"class": "sql-injection", "target": pr.srv.URL + "/safe", "param": "q", "rationale": "r",
		})}},
		llm.Response{Text: "discovery done"},
	)

	w, err := workspace.Create(t.TempDir(), workspace.ConfigDigest(cfg))
	require.NoError(t, err)

	var buf bytes.Buffer
	require.NoError(t, runPipeline(context.Background(), w, cfg, agentFake, verifier.HumanVerifier{}, 3, &buf))

	assert.Contains(t, buf.String(), "approve", "the human approval gate must print how to approve")
	assert.Len(t, agentFake.Calls, 2, "only the discover agent runs; execute must not")
	_, statErr := os.Stat(filepath.Join(out, "report.md"))
	assert.True(t, os.IsNotExist(statErr), "no report is produced before the plan is approved")
}

func TestReportCmd_RendersFromWorkspace(t *testing.T) {
	dir := t.TempDir()
	w, err := workspace.Create(dir, "d")
	require.NoError(t, err)
	store := finding.NewStore()
	store.Add(context.Background(), finding.Finding{Title: "Verified thing", Class: "sqli", Severity: "high", Endpoint: "/x",
		Consequence: "c", Remediation: "r", Active: true, Verification: "verified"})
	store.Add(context.Background(), finding.Finding{Title: "Rejected thing", Class: "xss", Severity: "low", Endpoint: "/y",
		Consequence: "c", Remediation: "r", Active: true, Verification: "rejected"})
	require.NoError(t, w.SaveResults(store))
	w.State.Phase = workspace.PhaseVerified
	w.State.OutOfScopeBlocked = 7
	require.NoError(t, w.Save())

	require.Equal(t, 0, dispatch([]string{"report", "-workspace", dir}))

	md, err := os.ReadFile(filepath.Join(dir, "report", "report.md"))
	require.NoError(t, err)
	assert.Contains(t, string(md), "Verified thing")
	assert.NotContains(t, string(md), "Rejected thing")
	assert.Contains(t, string(md), "7 request(s) were blocked", "the real out-of-scope count must reach the report")
	w2, err := workspace.Open(dir)
	require.NoError(t, err)
	assert.Equal(t, workspace.PhaseReported, w2.State.Phase)
}

func TestReportCmd_AllowsStoppedRefusesEarlier(t *testing.T) {
	for phase, wantCode := range map[string]int{
		workspace.PhaseStopped:    0,
		workspace.PhaseExecuted:   1,
		workspace.PhaseDiscovered: 1,
	} {
		dir := t.TempDir()
		w, err := workspace.Create(dir, "d")
		require.NoError(t, err)
		w.State.Phase = phase
		require.NoError(t, w.Save())
		assert.Equal(t, wantCode, dispatch([]string{"report", "-workspace", dir}), phase)
	}
}
