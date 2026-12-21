package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cntunglam/rat/internal/agent"
	"github.com/cntunglam/rat/internal/audit"
	"github.com/cntunglam/rat/internal/browserrecon"
	"github.com/cntunglam/rat/internal/checks"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/kb"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/cntunglam/rat/internal/verifier"
	"github.com/cntunglam/rat/internal/workspace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

func TestApprove_AllSafeSkipsMutating(t *testing.T) {
	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseDiscovered
	require.NoError(t, w.Save())
	items := []plan.Item{
		{ID: "safe1", Class: "sql-injection", Target: "http://h/a", Mutating: false, Status: plan.StatusProposed},
		{ID: "mut1", Class: "account-takeover", Target: "http://h/b", Mutating: true, Status: plan.StatusProposed},
	}
	require.NoError(t, w.SavePlan(items))

	require.NoError(t, runApprove(w, true /*allSafe*/, "" /*item*/, "" /*reject*/, false /*done*/))

	got, err := w.LoadPlan()
	require.NoError(t, err)
	byID := map[string]plan.Item{}
	for _, it := range got {
		byID[it.ID] = it
	}
	assert.Equal(t, plan.StatusApproved, byID["safe1"].Status, "non-mutating proposed item must be approved")
	assert.Equal(t, plan.StatusProposed, byID["mut1"].Status, "mutating item requires an explicit --item")
}

func TestExecute_PausesWhenPlanNotApproved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseDiscovered // NOT plan-approved
	require.NoError(t, w.Save())
	cfg := testCfg(srv.URL, t.TempDir())
	fake := llm.NewFake(llm.Response{Text: "must not run"})

	var out bytes.Buffer
	ran, err := runExecute(context.Background(), w, cfg, fake, verifier.HumanVerifier{}, &out)
	require.NoError(t, err)
	assert.False(t, ran, "agent must not run when the plan is not approved")
	assert.Empty(t, fake.Calls, "provider must not be invoked on pause")
	assert.Contains(t, out.String(), "approve", "pause must print how to approve")
	assert.Equal(t, workspace.PhaseDiscovered, w.State.Phase, "phase must not advance on pause")
}

func TestBudget_ConsumedCarriesAcrossPhases(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("ok")) // no links, so recon makes a bounded number of requests
	}))
	defer srv.Close()

	cfg := testCfg(srv.URL, t.TempDir())
	const maxReq = 40 // recon fingerprint probes cost ~8 requests per host
	cfg.Budgets.MaxRequests = maxReq

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)

	// Phase 1: discover. Recon consumes some engine requests; they persist.
	require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"})))
	consumedByDiscover := w.State.Consumed.Requests
	require.Greater(t, consumedByDiscover, 0, "discover must consume at least one request")
	require.Less(t, consumedByDiscover, maxReq, "discover must not exhaust the whole budget for this test")
	assert.Equal(t, workspace.PhaseDiscovered, w.State.Phase)

	atomic.StoreInt32(&hits, 0) // count only execute-phase requests from here

	// Phase 2: execute. Script far more http_request calls than the remaining
	// budget allows; the engagement-wide cap (seeded from discover) must stop it.
	var script []llm.Response
	for i := 0; i < maxReq+5; i++ {
		script = append(script, llm.Response{ToolCalls: []llm.ToolCall{
			tc("r", "http_request", map[string]string{"url": srv.URL + "/p" + string(rune('a'+i))}),
		}})
	}
	execFake := llm.NewFake(script...)
	v := &verifier.FakeVerifier{Plan: []verifier.Decision{{Action: "advance"}}}

	ran, err := runExecute(context.Background(), w, cfg, execFake, v, &bytes.Buffer{})
	require.NoError(t, err)
	require.True(t, ran, "execute must run the agent when the gate advances")

	execHits := int(atomic.LoadInt32(&hits))
	// Engagement-wide budget: execute may only use what discover left.
	assert.Equal(t, maxReq-consumedByDiscover, execHits,
		"execute must be bounded by the engagement-wide cap, not a fresh per-phase budget")
	assert.Equal(t, maxReq, w.State.Consumed.Requests,
		"consumed requests must accumulate to the engagement cap across phases")
	assert.Equal(t, workspace.PhaseExecuted, w.State.Phase)
}

func TestLoopCap_StopsWithOutcome(t *testing.T) {
	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseExecuted
	require.NoError(t, w.Save())
	const maxLoopbacks = 3

	for i := 0; i < maxLoopbacks; i++ {
		// The results gate only runs from PhaseExecuted; a real engagement returns
		// there (discover -> approve -> execute) before each verify. Simulate that
		// re-arrival so the loop accounting — not the source guard — bounds the run.
		w.State.Phase = workspace.PhaseExecuted
		require.NoError(t, w.Save())
		out, err := runVerify(w, false /*advance*/, "discover", "retest", maxLoopbacks)
		require.NoError(t, err)
		assert.Empty(t, out, "a within-cap loop-back emits no terminal outcome")
		assert.Equal(t, workspace.PhaseNew, w.State.Phase, "loop-to discover re-arms the discover phase")
	}
	// One loop-back past the cap stops the engagement with the terminal outcome.
	w.State.Phase = workspace.PhaseExecuted
	require.NoError(t, w.Save())
	out, err := runVerify(w, false, "discover", "retest", maxLoopbacks)
	require.NoError(t, err)
	assert.Equal(t, OutcomeLoopCapReached, out)
	assert.Equal(t, workspace.PhaseStopped, w.State.Phase, "loop-cap sets a distinct terminal phase")
}

func TestExecute_MarksProducedFindingsActive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	// A passive finding carried in from discover must stay inactive.
	passiveEndpoint := srv.URL + "/passive"
	store := finding.NewStore()
	store.Add(context.Background(), finding.Finding{Title: "passive", Class: "exposed-secret", Endpoint: passiveEndpoint})
	require.NoError(t, w.SaveResults(store))
	w.State.Phase = workspace.PhasePlanApproved
	require.NoError(t, w.Save())

	cfg := testCfg(srv.URL, t.TempDir())
	activeEndpoint := srv.URL + "/api/x"
	fake := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{tc("1", "record_finding", map[string]string{
			"title": "active one", "class": "broken-access-control", "severity": "high", "endpoint": activeEndpoint,
			"consequence": "c", "remediation": "r",
		})}},
		llm.Response{Text: "done"},
	)
	ran, err := runExecute(context.Background(), w, cfg, fake, verifier.HumanVerifier{}, &bytes.Buffer{})
	require.NoError(t, err)
	require.True(t, ran)

	got, err := w.LoadResults()
	require.NoError(t, err)
	byEndpoint := map[string]finding.Finding{}
	for _, f := range got.List() {
		byEndpoint[f.Endpoint] = f
	}
	require.Contains(t, byEndpoint, activeEndpoint, "execute finding must be persisted")
	assert.True(t, byEndpoint[activeEndpoint].Active, "execute-produced finding must be marked Active")
	assert.False(t, byEndpoint[passiveEndpoint].Active, "discover's passive finding must stay inactive")
}

func TestExecute_ClearsStaleVerdict(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	w, err := workspace.Create(dir, "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhasePlanApproved
	require.NoError(t, w.Save())

	// A stale results-gate verdict from a previous loop-to-execute round.
	require.NoError(t, os.WriteFile(filepath.Join(dir, verifier.VerdictFile),
		[]byte(`{"action":"loop","to":"execute"}`), 0o600))

	cfg := testCfg(srv.URL, t.TempDir())
	ran, err := runExecute(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"}), verifier.HumanVerifier{}, &bytes.Buffer{})
	require.NoError(t, err)
	require.True(t, ran)

	// The stale verdict must be gone: the fresh results need a new decision, and a
	// re-read of the old loop verdict would otherwise cycle to the loop cap.
	_, statErr := os.Stat(filepath.Join(dir, verifier.VerdictFile))
	assert.True(t, os.IsNotExist(statErr), "execute must clear a stale verdict once the plan gate advances")
}

// I3: execute with browser_recon enabled but Chrome absent completes static-only
// (run_dom_xss simply not offered), never crashes, and emits a NOTE — without
// warning the WebSocket/preconnect residual, since no execute browser ran.
func TestExecute_BrowserReconChromeAbsentStaticOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhasePlanApproved
	require.NoError(t, w.Save())

	origCA := chromeAvailable
	chromeAvailable = func() bool { return false }
	defer func() { chromeAvailable = origCA }()
	origNB := newBrowser
	newBrowser = func(browserrecon.Options) (browserrecon.Browser, error) {
		t.Fatal("newBrowser must not be called when Chrome is absent")
		return nil, nil
	}
	defer func() { newBrowser = origNB }()

	var note bytes.Buffer
	origErr := stderr
	stderr = &note
	defer func() { stderr = origErr }()

	cfg := testCfg(srv.URL, t.TempDir())
	cfg.BrowserRecon = true // enabled, but ChromeAvailable() is false
	cfg.AllowDestructive = true

	ran, err := runExecute(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"}), verifier.HumanVerifier{}, &bytes.Buffer{})
	require.NoError(t, err, "execute must complete static-only when Chrome is absent")
	require.True(t, ran)
	assert.Equal(t, workspace.PhaseExecuted, w.State.Phase)
	assert.Contains(t, note.String(), "Chrome",
		"a NOTE must explain the DOM-XSS execute check is unavailable without Chrome")
	assert.NotContains(t, note.String(), browserrecon.KnownScopeLimitation,
		"the scope residual must not be warned when no execute browser ran")
}

// I3: the execute browser's out-of-scope abort tally is folded into the
// engagement's OutOfScopeBlocked total (mirroring the discover pass) so the final
// report can warn about off-scope near-misses during execute (login/inject +
// DOM-XSS probing), which were previously dropped.
func TestExecute_BrowserAbortsReachState(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhasePlanApproved
	require.NoError(t, w.Save())

	origCA := chromeAvailable
	chromeAvailable = func() bool { return true }
	defer func() { chromeAvailable = origCA }()
	// A fake execute browser that reports 3 off-scope near-misses (as the rod
	// browser would after gating off-scope login/inject or DOM-XSS requests).
	fake := browserrecon.NewFakeBrowser(map[string]browserrecon.FakePage{})
	fake.Aborted = 3
	origNB := newBrowser
	newBrowser = func(browserrecon.Options) (browserrecon.Browser, error) { return fake, nil }
	defer func() { newBrowser = origNB }()

	var discard bytes.Buffer
	origErr := stderr
	stderr = &discard
	defer func() { stderr = origErr }()

	cfg := testCfg(srv.URL, t.TempDir())
	cfg.BrowserRecon = true
	cfg.AllowDestructive = true

	ran, err := runExecute(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"}), verifier.HumanVerifier{}, &bytes.Buffer{})
	require.NoError(t, err)
	require.True(t, ran)
	assert.Equal(t, 3, w.State.OutOfScopeBlocked,
		"the execute browser's out-of-scope aborts must reach the engagement tally")
}

// Fix 2: a run whose agent stops on the request budget must be reported with an
// outcome that reflects the stop, not a clean "completed: results verified", even
// though the results gate advanced.
func TestReport_SurfacesAgentStopNotCompleted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhasePlanApproved
	require.NoError(t, w.Save())

	out := t.TempDir()
	cfg := testCfg(srv.URL, out)
	cfg.Budgets.MaxRequests = 2

	// Script more idempotent GETs than the budget allows: the engine stops the
	// agent on the request budget.
	var script []llm.Response
	for i := 0; i < 6; i++ {
		script = append(script, llm.Response{ToolCalls: []llm.ToolCall{
			tc("r", "http_request", map[string]string{"method": "GET", "url": srv.URL + "/p" + string(rune('a'+i))}),
		}})
	}
	execFake := llm.NewFake(script...)
	v := &verifier.FakeVerifier{Plan: []verifier.Decision{{Action: "advance"}}}

	ran, err := runExecute(context.Background(), w, cfg, execFake, v, &bytes.Buffer{})
	require.NoError(t, err)
	require.True(t, ran)
	require.Equal(t, agent.OutcomeRequestBudget, w.State.PhaseOutcomes["execute"],
		"the execute agent must have stopped on the request budget")

	_, err = runVerify(w, true /*advance*/, "", "", 3)
	require.NoError(t, err)
	require.NoError(t, runReport(w, out))

	md, err := os.ReadFile(filepath.Join(out, "report.md"))
	require.NoError(t, err)
	assert.Contains(t, string(md), "request budget", "the report outcome must surface the budget stop")
	assert.NotContains(t, string(md), "completed: results verified",
		"a budget-stopped run must not be reported as a clean verified completion")
}

// Fix 4: verify --advance from a pre-execute phase marks findings verified with
// nothing executed; it must be refused.
func TestVerify_RefusesAdvanceFromPreExecutePhase(t *testing.T) {
	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseDiscovered
	require.NoError(t, w.Save())
	store := finding.NewStore()
	store.Add(context.Background(), finding.Finding{Title: "x", Class: "sql-injection", Endpoint: "http://h/a", Active: true})
	require.NoError(t, w.SaveResults(store))

	_, err = runVerify(w, true /*advance*/, "", "", 3)
	require.Error(t, err, "verify --advance must be refused before anything is executed")
	assert.Equal(t, workspace.PhaseDiscovered, w.State.Phase, "a refused verify must not advance the phase")
	got, _ := w.LoadResults()
	for _, f := range got.List() {
		assert.NotEqual(t, "verified", f.Verification, "nothing may be marked verified from a pre-execute phase")
	}
}

// Fix 4: approve --done must not flip an already-executed engagement back to
// plan-approved (an uncounted re-arm of execute).
func TestApprove_RefusesFromExecutedPhase(t *testing.T) {
	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseExecuted
	require.NoError(t, w.Save())
	err = runApprove(w, false, "", "", true /*done*/)
	require.Error(t, err, "approve --done must not re-arm an already-executed engagement")
	assert.Equal(t, workspace.PhaseExecuted, w.State.Phase)
}

// Fix 4: a manual re-run that re-arms an already-completed phase is bounded by
// max_loopbacks; past the cap it stops with OutcomeLoopCapReached and makes no
// further model call.
func TestExecute_ManualRerunBoundedByLoopCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseExecuted // an already-completed execute phase
	require.NoError(t, w.Save())

	cfg := testCfg(srv.URL, t.TempDir())
	cfg.MaxLoopbacks = 2
	// Each in-cap re-run runs the agent (which returns immediately) and lands back
	// on PhaseExecuted, ready for the next manual re-run.
	execFake := llm.NewFake(llm.Response{Text: "done"}, llm.Response{Text: "done"})
	v := &verifier.FakeVerifier{Plan: []verifier.Decision{{Action: "advance"}, {Action: "advance"}}}

	for i := 0; i < cfg.MaxLoopbacks; i++ {
		ran, err := runExecute(context.Background(), w, cfg, execFake, v, &bytes.Buffer{})
		require.NoError(t, err)
		require.True(t, ran, "a within-cap manual re-run must run")
		require.Equal(t, workspace.PhaseExecuted, w.State.Phase)
	}

	callsBefore := len(execFake.Calls)
	var buf bytes.Buffer
	ran, err := runExecute(context.Background(), w, cfg, execFake, v, &buf)
	require.NoError(t, err)
	assert.False(t, ran, "a re-run past the loop cap must not run")
	assert.Equal(t, workspace.PhaseStopped, w.State.Phase, "the loop cap halts the engagement")
	assert.Contains(t, buf.String(), OutcomeLoopCapReached)
	assert.Equal(t, callsBefore, len(execFake.Calls), "no model call may be made past the loop cap")
}

// Fix 5: a recon failure must persist the requests recon already spent, so a
// retry does not re-spend them against the engagement cap.
func TestDiscover_PersistsBudgetOnReconError(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	w, err := workspace.Create(dir, "d")
	require.NoError(t, err)
	cfg := testCfg(srv.URL, t.TempDir())
	// A nonexistent API spec makes recon crawl (spending requests) and then error.
	cfg.APISpecPath = filepath.Join(t.TempDir(), "does-not-exist.yaml")

	err = runDiscover(context.Background(), w, cfg, llm.NewFake())
	require.Error(t, err, "recon must fail on a missing api spec")
	require.Greater(t, atomic.LoadInt32(&hits), int32(0), "recon must have spent at least one request")

	w2, err := workspace.Open(dir)
	require.NoError(t, err)
	assert.Greater(t, w2.State.Consumed.Requests, 0, "a failed recon must persist its request spend")
}

// An approve that re-rejects an already-rejected item must not re-transition it
// or emit a duplicate gate event; a genuine rejection is logged once, after the
// plan is persisted. (#3)
func TestApprove_AlreadyRejectedNotReLogged(t *testing.T) {
	dir := t.TempDir()
	// Pre-create the audit.db so the config-less approve phase reopens it (RA7).
	l, err := audit.Open(filepath.Join(dir, "audit.db"))
	require.NoError(t, err)
	require.NoError(t, l.Close())

	w, err := workspace.Create(dir, "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseDiscovered
	require.NoError(t, w.Save())
	require.NoError(t, w.SavePlan([]plan.Item{
		{ID: "r1", Class: "sql-injection", Target: "http://h/a", Status: plan.StatusRejected},
	}))

	require.NoError(t, runApprove(w, false, "", "r1", false))

	gates, err := audit.Query(filepath.Join(dir, "audit.db"), audit.Filter{Kind: "gate"})
	require.NoError(t, err)
	assert.Empty(t, gates, "re-rejecting an already-rejected item must emit no gate event")
}

// captureStdout runs fn and returns everything it wrote to os.Stdout.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()
	fn()
	require.NoError(t, w.Close())
	os.Stdout = orig
	return <-done
}

// approvePlanSetup creates a discovered-phase workspace holding the given plan.
func approvePlanSetup(t *testing.T, items ...plan.Item) (*workspace.Workspace, string) {
	t.Helper()
	dir := t.TempDir()
	w, err := workspace.Create(dir, "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseDiscovered
	require.NoError(t, w.Save())
	require.NoError(t, w.SavePlan(items))
	return w, dir
}

// An unknown --item ID must fail loudly and leave the plan untouched: a
// silently ignored ID would let the operator believe a switch-gated check was
// armed.
func TestApprove_UnknownItemIDErrors(t *testing.T) {
	w, _ := approvePlanSetup(t, plan.Item{ID: "abc123", Class: "sql-injection", Target: "http://h/a", Status: plan.StatusProposed})

	err := runApprove(w, false, "deadbeefdeadbeef", "", false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "matches no plan item")

	items, lerr := w.LoadPlan()
	require.NoError(t, lerr)
	assert.Equal(t, plan.StatusProposed, items[0].Status, "a failed approve must not mutate the plan")
}

func TestApprove_UnknownRejectIDErrors(t *testing.T) {
	w, _ := approvePlanSetup(t, plan.Item{ID: "abc123", Class: "sql-injection", Target: "http://h/a", Status: plan.StatusProposed})

	err := runApprove(w, false, "", "deadbeefdeadbeef", false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "matches no plan item")
}

// --item on an item that can never take the approval (rejected, executed)
// must say why instead of silently doing nothing.
func TestApprove_NonProposedItemErrorsWithReason(t *testing.T) {
	for status, want := range map[plan.Status]string{
		plan.StatusRejected: "is rejected",
		plan.StatusExecuted: "is executed",
	} {
		w, _ := approvePlanSetup(t, plan.Item{ID: "abc123", Class: "sql-injection", Target: "http://h/a", Status: status})
		err := runApprove(w, false, "abc123", "", false)
		require.Error(t, err, status)
		assert.Contains(t, err.Error(), want, status)
	}
}

// Re-running an already-applied --item is an idempotent no-op success, and a
// --done passed with it still takes effect.
func TestApprove_AlreadyApprovedItemIsNoopSuccess(t *testing.T) {
	w, dir := approvePlanSetup(t, plan.Item{ID: "safe1", Class: "sql-injection", Target: "http://h/a", Status: plan.StatusProposed})

	var err error
	out := captureStdout(t, func() { err = runApprove(w, false, "safe1", "", false) })
	require.NoError(t, err)
	require.Contains(t, out, "approved safe1")

	out2 := captureStdout(t, func() { err = runApprove(w, false, "safe1", "", true /*done*/) })
	require.NoError(t, err, "re-approving an approved item must succeed")
	assert.Contains(t, out2, "safe1 already approved", "the no-op must be confirmed")
	assert.NotContains(t, out2, "approved safe1 (", "the no-op must not print an applied-decision line")
	assert.Equal(t, workspace.PhasePlanApproved, w.State.Phase, "--done must still apply")

	items, lerr := w.LoadPlan()
	require.NoError(t, lerr)
	assert.Equal(t, plan.StatusApproved, items[0].Status)

	code := -1
	captureStdout(t, func() { code = approveHandler([]string{"-workspace", dir, "--item", "safe1"}) })
	assert.Equal(t, 0, code, "the handler exits 0 on the idempotent re-run")
}

// A valid proposed ID applies the decision, prints one line for it plus a
// summary, and the handler exits 0; an unknown ID exits 1.
func TestApprove_ValidItemPrintsDecisionAndHandlerExits0(t *testing.T) {
	w, dir := approvePlanSetup(t,
		plan.Item{ID: "safe1", Class: "sql-injection", Target: "http://h/a", Status: plan.StatusProposed},
		plan.Item{ID: "mut1", Class: "account-takeover", Target: "http://h/b", Mutating: true, Status: plan.StatusProposed})

	var err error
	out := captureStdout(t, func() { err = runApprove(w, false, "safe1", "", false) })
	require.NoError(t, err)
	assert.Contains(t, out, "approved safe1 (sql-injection)", "one line per applied decision")
	assert.Contains(t, out, "1 approved, 0 rejected, 1 still proposed", "summary counts")

	// Handler level: an unknown ID exits 1, a valid one exits 0 with its line.
	code := -1
	captureStdout(t, func() { code = approveHandler([]string{"-workspace", dir, "--item", "nope123"}) })
	assert.Equal(t, 1, code, "an unknown --item ID must exit non-zero")

	out2 := captureStdout(t, func() { code = approveHandler([]string{"-workspace", dir, "--item", "mut1", "--done"}) })
	assert.Equal(t, 0, code)
	assert.Contains(t, out2, "approved mut1 (account-takeover)")
	assert.Contains(t, out2, "2 approved, 0 rejected, 0 still proposed")
}

// output_dir is optional: unset, the report renders into the workspace's
// report/ subdir, separate from the raw workspace state.
func TestRunReportInner_EmptyOutputDirFallsBackToWorkspace(t *testing.T) {
	dir := t.TempDir()
	w, err := workspace.Create(dir, "d")
	require.NoError(t, err)
	store := finding.NewStore()
	store.Add(context.Background(), finding.Finding{Title: "thing", Class: "sqli", Severity: "high", Endpoint: "/x",
		Consequence: "c", Remediation: "r", Active: true, Verification: "verified"})
	require.NoError(t, w.SaveResults(store))
	w.State.Phase = workspace.PhaseVerified
	require.NoError(t, w.Save())

	require.NoError(t, runReportInner(w, "", nil))

	for _, f := range []string{"report.md", "report.html", "findings.json"} {
		_, serr := os.Stat(filepath.Join(dir, "report", f))
		assert.NoError(t, serr, f+" must render into the workspace report dir when output_dir is unset")
	}
	di, serr := os.Stat(filepath.Join(dir, "report"))
	require.NoError(t, serr)
	assert.Equal(t, os.FileMode(0o700), di.Mode().Perm(), "the fallback report dir must be owner-only")
	w2, err := workspace.Open(dir)
	require.NoError(t, err)
	assert.Equal(t, workspace.PhaseReported, w2.State.Phase)
}

// phaseCompleteOutcome returns the Outcome recorded on the "<phase> complete"
// event in the workspace's audit.db, or "" when it is absent.
func phaseCompleteOutcome(t *testing.T, dir, phase string) string {
	t.Helper()
	events, err := audit.Query(filepath.Join(dir, "audit.db"), audit.Filter{Phase: phase, Kind: "phase"})
	require.NoError(t, err)
	for _, e := range events {
		if e.Summary == phase+" complete" {
			return e.Outcome
		}
	}
	return ""
}

// A phase whose agent stopped early (here: token budget) must NOT be logged as a
// clean "ok" completion: agent.Run returns nil for a budget/stall stop, so the
// phase-complete event must carry the agent's real Outcome instead. (#1)
func TestDiscover_PhaseCompleteReportsAgentStopOutcome(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	w, err := workspace.Create(dir, "d")
	require.NoError(t, err)
	cfg := testCfg(srv.URL, t.TempDir())
	cfg.AuditLog = true
	cfg.Budgets.MaxTokens = 1 // the seed prompt alone trips the token budget

	require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake()))

	oc := phaseCompleteOutcome(t, dir, "discover")
	assert.NotEqual(t, "ok", oc, "a budget-stopped discover must not be logged as a clean completion")
	assert.Equal(t, agent.OutcomeTokenBudget, oc, "the phase-complete event must carry the agent's real stop reason")
}

// The analogous proof for execute: a budget stop (not a plan-gate pause, not an
// error) must surface the agent's outcome on the execute-complete event. (#1)
func TestExecute_PhaseCompleteReportsAgentStopOutcome(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	w, err := workspace.Create(dir, "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhasePlanApproved
	require.NoError(t, w.Save())
	cfg := testCfg(srv.URL, t.TempDir())
	cfg.AuditLog = true
	cfg.Budgets.MaxTokens = 1

	v := &verifier.FakeVerifier{Plan: []verifier.Decision{{Action: "advance"}}}
	ran, err := runExecute(context.Background(), w, cfg, llm.NewFake(), v, &bytes.Buffer{})
	require.NoError(t, err)
	require.True(t, ran, "the plan gate advanced, so the agent ran")

	oc := phaseCompleteOutcome(t, dir, "execute")
	assert.NotEqual(t, "ok", oc, "a budget-stopped execute must not be logged as a clean completion")
	assert.Equal(t, agent.OutcomeTokenBudget, oc)
}

// Task 7: discover must fingerprint the surface (per-host TechProfiles persisted
// to techprofiles.json) and deterministically propose the native stack checks the
// kb maps the detected techs to (CheckID set, non-mutating), merged into plan.json
// alongside the model's proposals.
func TestDiscover_ProducesTechProfileAndStackProposals(t *testing.T) {
	// A target advertising php (X-Powered-By header) and WordPress (generator
	// meta + /wp-content/ script) so Detection A fingerprints both.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		_, _ = w.Write([]byte(`<!doctype html><html><head>` +
			`<meta name="generator" content="WordPress 6.4.2">` +
			`<script src="/wp-content/themes/x/app.js"></script>` +
			`</head><body>hello</body></html>`))
	}))
	defer srv.Close()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	cfg := testCfg(srv.URL, t.TempDir())

	// The model proposes nothing; the stack-check proposals are produced
	// deterministically by the pipeline regardless of the model.
	fake := llm.NewFake(llm.Response{Text: "discovery done"})
	require.NoError(t, runDiscover(context.Background(), w, cfg, fake))
	require.Equal(t, workspace.PhaseDiscovered, w.State.Phase)

	// techprofiles.json carries the fingerprinted host.
	profiles, err := w.LoadTechProfiles()
	require.NoError(t, err)
	require.NotEmpty(t, profiles, "discover must persist at least one host tech profile")
	var techs []string
	for _, p := range profiles {
		techs = append(techs, p.Techs()...)
	}
	assert.Contains(t, techs, "php", "php must be fingerprinted from the X-Powered-By header")
	assert.Contains(t, techs, "wordpress", "wordpress must be fingerprinted from the generator meta")

	// plan.json carries proposed stack-check items (CheckID set, non-mutating).
	items, err := w.LoadPlan()
	require.NoError(t, err)
	var stack []plan.Item
	for _, it := range items {
		if it.CheckID != "" {
			stack = append(stack, it)
			assert.False(t, it.Mutating, "a native stack check is a read-only GET and must be non-mutating")
			assert.Equal(t, plan.StatusProposed, it.Status, "stack checks are proposed for approval")
		}
	}
	require.NotEmpty(t, stack, "discover must propose native stack checks for the detected techs")
	checkIDs := map[string]bool{}
	for _, it := range stack {
		checkIDs[it.CheckID] = true
	}
	// php -> php-lfi, and the generic "*" checks apply to every target.
	assert.True(t, checkIDs["php-lfi"], "php must map to the php-lfi stack check")
	assert.True(t, checkIDs["git-exposed"], "the generic git-exposed check must be proposed")
	assert.True(t, checkIDs["env-exposed"], "the generic env-exposed check must be proposed")
}

// Task 9: when injection_concerns is on, discover runs the passive surfacer over
// the recon surface, makes its one bounded provider call, and records surviving
// command-injection/XXE candidates as Unverified review-tier concerns. With the
// flag off, no concern is produced.
func TestDiscover_EmitsConcernsWhenEnabled(t *testing.T) {
	// A page linking a command-injection-shaped endpoint, so recon harvests
	// `/exec?cmd=ls` into the surface as a deterministic cmdi candidate.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/exec?cmd=ls">run</a></body></html>`))
	}))
	defer srv.Close()

	// The model's discover turn returns plain text (agent stops), then the SECOND
	// scripted reply is the surfacer's one-shot JSON conceding the cmdi candidate.
	surfacerReply := llm.Response{Text: `[{"id":0,"endpoint":"/exec?cmd","class":"command-injection","confidence":0.9,"rationale":"cmd parameter on an exec endpoint is a classic command-injection surface"}]`}

	t.Run("enabled", func(t *testing.T) {
		w, err := workspace.Create(t.TempDir(), "d")
		require.NoError(t, err)
		cfg := testCfg(srv.URL, t.TempDir())
		cfg.InjectionConcerns = true
		cfg.InjectionConcernFloor = 0.5

		fake := llm.NewFake(llm.Response{Text: "discovery done"}, surfacerReply)
		require.NoError(t, runDiscover(context.Background(), w, cfg, fake))
		assert.Len(t, fake.Calls, 2, "enabled: the agent turn plus the one surfacer call")

		got, err := w.LoadResults()
		require.NoError(t, err)
		var concerns []finding.Finding
		for _, f := range got.List() {
			if f.Verification == "concern" {
				concerns = append(concerns, f)
			}
		}
		require.Len(t, concerns, 1, "the cmdi candidate must be recorded as one concern")
		c := concerns[0]
		assert.Equal(t, checks.ClassCommandInjection, c.Class)
		assert.True(t, c.Unverified, "a concern is Unverified")
		assert.Equal(t, "/exec?cmd=ls", c.Endpoint, "the concern keeps the full candidate endpoint")
		require.Len(t, c.Evidence, 1)
		assert.Contains(t, c.Evidence[0].Note, "no active test performed")
	})

	t.Run("disabled", func(t *testing.T) {
		w, err := workspace.Create(t.TempDir(), "d")
		require.NoError(t, err)
		cfg := testCfg(srv.URL, t.TempDir())
		cfg.InjectionConcerns = false

		// The surfacer reply IS scripted; if the surfacer wrongly ran it would make a
		// 2nd call. Asserting exactly one call (the agent turn) proves it did not run.
		fake := llm.NewFake(llm.Response{Text: "discovery done"}, surfacerReply)
		require.NoError(t, runDiscover(context.Background(), w, cfg, fake))
		assert.Len(t, fake.Calls, 1, "disabled: only the agent turn runs; the surfacer makes no call")

		got, err := w.LoadResults()
		require.NoError(t, err)
		for _, f := range got.List() {
			assert.NotEqual(t, "concern", f.Verification, "no concern may be produced when injection_concerns is off")
		}
	})
}

// Task 7: when the knowledge base will not open, discover must still complete —
// no fingerprinting, no stack proposals, no crash.
func TestDiscover_NoKBDegradesGracefully(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	// Simulate an unavailable kb for this run only.
	orig := openKB
	openKB = func() (*kb.KB, error) { return nil, errors.New("kb unavailable") }
	defer func() { openKB = orig }()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	cfg := testCfg(srv.URL, t.TempDir())

	require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"})),
		"discover must complete even when the kb is unavailable")
	require.Equal(t, workspace.PhaseDiscovered, w.State.Phase)

	// No profiles, and no stack-check proposals in the plan.
	profiles, err := w.LoadTechProfiles()
	require.NoError(t, err)
	assert.Empty(t, profiles, "an unavailable kb yields no tech profiles")

	items, err := w.LoadPlan()
	require.NoError(t, err)
	posture := map[string]bool{}
	for _, id := range checks.PostureCheckIDs() {
		posture[id] = true
	}
	for _, it := range items {
		// Posture and surface-exposure checks are universal (not kb-gated); only
		// stack checks (which map techs -> CheckIDs via the kb) must be absent.
		if posture[it.CheckID] || it.CheckID == checks.UnauthExposureCheckID {
			continue
		}
		assert.Empty(t, it.CheckID, "no stack-check proposals may be produced without a kb")
	}
}

// Task 6: the opt-in browser pass renders the targets through a scope-gated,
// budget-shared browser; its runtime XHR/fetch endpoints merge into the static
// surface (and reach the provider) and its forms become approval-gated proposed
// plan items. The known scope residual is warned whenever the pass runs.
func TestDiscover_BrowserPassMergesRuntimeEndpoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	target := srv.URL + "/"
	runtimeXHR := srv.URL + "/api/runtime"

	// Force Chrome "available" and inject a FakeBrowser carrying a runtime XHR
	// endpoint and a (GET) form on the target page.
	origCA := chromeAvailable
	chromeAvailable = func() bool { return true }
	defer func() { chromeAvailable = origCA }()
	var gotOpts browserrecon.Options
	origNB := newBrowser
	newBrowser = func(opts browserrecon.Options) (browserrecon.Browser, error) {
		gotOpts = opts
		return browserrecon.NewFakeBrowser(map[string]browserrecon.FakePage{
			target: {
				Requests: []browserrecon.Request{{Method: "GET", URL: runtimeXHR, ResourceType: "xhr"}},
				FormList: []browserrecon.Form{{Action: "/search", Method: "get", Fields: []string{"q"}, Index: 0}},
			},
		}), nil
	}
	defer func() { newBrowser = origNB }()

	var warn bytes.Buffer
	origErr := stderr
	stderr = &warn
	defer func() { stderr = origErr }()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	cfg := testCfg(srv.URL, t.TempDir())
	cfg.BrowserRecon = true
	cfg.AllowDestructive = true

	// The model calls recon, so the merged surface is handed back to the provider
	// in that tool result (proving the merge happened BEFORE agent.New).
	fake := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{tc("r1", "recon", map[string]string{})}},
		llm.Response{Text: "done"},
	)
	require.NoError(t, runDiscover(context.Background(), w, cfg, fake))
	require.Equal(t, workspace.PhaseDiscovered, w.State.Phase)

	// Ruling D: the browser's only safety is the scope engine + the shared budget.
	assert.NotNil(t, gotOpts.Pol, "browser Options must carry the policy engine")
	assert.NotNil(t, gotOpts.Budget, "browser Options must carry the shared request budget")
	// The discover browser carries the operator SecretSource so a passwordless
	// login can obtain its magic link / OTP during the discover pass.
	assert.NotNil(t, gotOpts.SecretSource, "discover browser Options must carry the operator SecretSource")

	// The runtime XHR endpoint is merged into the persisted discover surface.
	surface, err := w.LoadSurface()
	require.NoError(t, err)
	assert.Contains(t, surface.Endpoints, "/api/runtime", "the browser runtime endpoint must merge into the surface")

	// ...and is actually fed onward to the provider via the recon tool result.
	calls, _ := json.Marshal(fake.Calls)
	assert.Contains(t, string(calls), "/api/runtime", "the merged surface must reach the provider")

	// A form on the page becomes an approval-gated proposed plan item with an ID.
	items, err := w.LoadPlan()
	require.NoError(t, err)
	var form *plan.Item
	for i := range items {
		if items[i].Class == "form" {
			form = &items[i]
		}
	}
	require.NotNil(t, form, "a form must be proposed as a plan item")
	assert.Equal(t, plan.StatusProposed, form.Status)
	assert.Equal(t, srv.URL+"/search", form.Target)
	assert.NotEmpty(t, form.ID, "a proposed form item needs an ID so approve --item can match it")

	// The known scope residual must be warned prominently whenever the pass runs.
	assert.Contains(t, warn.String(), browserrecon.KnownScopeLimitation,
		"the KnownScopeLimitation must be emitted when browser-recon runs")
}

// Task 6: with browser_recon off, discover is byte-identical to static-only
// discovery and never touches the browser seam or writes a session.
func TestDiscover_BrowserDisabledUnchanged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Date"] = nil // suppress the per-second Date header so the surface is deterministic
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	// The browser seam must never be reached when browser_recon is disabled.
	origNB := newBrowser
	newBrowser = func(browserrecon.Options) (browserrecon.Browser, error) {
		t.Fatal("newBrowser must not be called when browser_recon is disabled")
		return nil, nil
	}
	defer func() { newBrowser = origNB }()

	run := func() string {
		w, err := workspace.Create(t.TempDir(), "d")
		require.NoError(t, err)
		cfg := testCfg(srv.URL, t.TempDir())
		cfg.BrowserRecon = false
		require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"})))
		return w.Dir
	}
	dirA, dirB := run(), run()

	// The recon surface is deterministic, so its bytes must match exactly.
	sa, err := os.ReadFile(filepath.Join(dirA, "surface.json"))
	require.NoError(t, err)
	sb, err := os.ReadFile(filepath.Join(dirB, "surface.json"))
	require.NoError(t, err)
	assert.Equal(t, string(sa), string(sb), "disabled browser_recon must produce a byte-identical surface (static-only)")

	// Plan items carry random IDs; compare with IDs stripped.
	loadPlanNoID := func(dir string) []plan.Item {
		w, err := workspace.Open(dir)
		require.NoError(t, err)
		items, err := w.LoadPlan()
		require.NoError(t, err)
		for i := range items {
			items[i].ID = ""
		}
		return items
	}
	assert.Equal(t, loadPlanNoID(dirA), loadPlanNoID(dirB),
		"disabled browser_recon must produce an identical plan (static-only)")

	// No session artifact is written when the browser never runs.
	_, serr := os.Stat(filepath.Join(dirA, "session.json"))
	assert.True(t, os.IsNotExist(serr), "no session.json may be written when browser_recon is off")
}

// Task 6: browser_recon enabled but no local Chrome degrades to static-only
// discovery with a clear note and NO scope-residual warning (the pass did not run).
func TestDiscover_ChromeAbsentDegradesGracefully(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	origCA := chromeAvailable
	chromeAvailable = func() bool { return false }
	defer func() { chromeAvailable = origCA }()
	origNB := newBrowser
	newBrowser = func(browserrecon.Options) (browserrecon.Browser, error) {
		t.Fatal("newBrowser must not be called when Chrome is absent")
		return nil, nil
	}
	defer func() { newBrowser = origNB }()

	var note bytes.Buffer
	origErr := stderr
	stderr = &note
	defer func() { stderr = origErr }()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	cfg := testCfg(srv.URL, t.TempDir())
	cfg.BrowserRecon = true // enabled, but ChromeAvailable() is false
	cfg.AllowDestructive = true

	require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"})),
		"discover must complete static-only when Chrome is absent")
	require.Equal(t, workspace.PhaseDiscovered, w.State.Phase)

	assert.Contains(t, note.String(), "Chrome", "a clear note must explain the Chrome-absent degradation")
	assert.NotContains(t, note.String(), browserrecon.KnownScopeLimitation,
		"the scope residual must not be warned when the browser pass did not run")

	_, serr := os.Stat(filepath.Join(w.Dir, "session.json"))
	assert.True(t, os.IsNotExist(serr), "no session.json may be written when the browser never ran")
}

func TestVerify_AdvanceSetsVerifiedAndWritesVerdict(t *testing.T) {
	dir := t.TempDir()
	w, err := workspace.Create(dir, "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseExecuted
	require.NoError(t, w.Save())

	out, err := runVerify(w, true /*advance*/, "", "", 3)
	require.NoError(t, err)
	assert.Empty(t, out)
	assert.Equal(t, workspace.PhaseVerified, w.State.Phase)

	// The verdict a human verifier would read back is the advance decision.
	var hv verifier.HumanVerifier
	dec, err := hv.ReviewResults(context.Background(), w)
	require.NoError(t, err)
	assert.Equal(t, "advance", dec.Action)
}

func TestReport_HistoryUnwritableWarnsNotFails(t *testing.T) {
	// A regular file used as a parent directory makes the history path unwritable.
	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	old := historyPath
	historyPath = func() string { return filepath.Join(blocker, "sub", "history.db") }
	defer func() { historyPath = old }()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseVerified
	require.NoError(t, w.Save())

	out := t.TempDir()
	require.NoError(t, runReport(w, out), "an unwritable history must not fail the report")
	_, err = os.Stat(filepath.Join(out, "report.md"))
	require.NoError(t, err)
	require.Equal(t, workspace.PhaseReported, w.State.Phase)
}

func TestReport_AppendsHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h", "history.db")
	old := historyPath
	historyPath = func() string { return path }
	defer func() { historyPath = old }()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseVerified
	require.NoError(t, w.Save())
	store := finding.NewStore()
	store.Add(context.Background(), finding.Finding{Title: "t", Class: "misconfig", Severity: "high", Endpoint: "http://x/y"})
	require.NoError(t, w.SaveResults(store))
	require.NoError(t, runReport(w, t.TempDir()))

	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM engagements`).Scan(&n))
	require.Equal(t, 1, n, "report must persist one engagement row")
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM findings`).Scan(&n))
	require.Equal(t, 1, n, "report must persist the finding row")
}

func TestPostureProposals_OnePerCheckPerInScopeHost(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"example.com"}}, config.PolicyConfig{})
	items := postureCheckProposals([]string{"https://example.com"}, pol)
	require.Len(t, items, len(checks.PostureCheckIDs()))
	ids := map[string]bool{}
	for _, it := range items {
		ids[it.CheckID] = true
		assert.False(t, it.Mutating)
		assert.Equal(t, plan.StatusProposed, it.Status)
	}
	for _, id := range checks.PostureCheckIDs() {
		assert.True(t, ids[id], id)
	}
}

func TestPostureProposals_SkipsOutOfScope(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"example.com"}}, config.PolicyConfig{})
	assert.Empty(t, postureCheckProposals([]string{"https://other.invalid"}, pol))
}

func TestDiscover_ProposesPostureItems(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>hi</body></html>"))
	}))
	defer srv.Close()
	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	cfg := testCfg(srv.URL, t.TempDir())
	fake := llm.NewFake(llm.Response{Text: "discovery done"})
	require.NoError(t, runDiscover(context.Background(), w, cfg, fake))
	items, err := w.LoadPlan()
	require.NoError(t, err)
	got := map[string]bool{}
	for _, it := range items {
		got[it.CheckID] = true
	}
	for _, id := range checks.PostureCheckIDs() {
		assert.True(t, got[id], "plan must contain posture check %s", id)
	}
}

// postureExecSetup writes a plan-approved workspace holding one security-headers
// posture item with the given status, returning the workspace.
func postureExecSetup(t *testing.T, status plan.Status, target string) *workspace.Workspace {
	t.Helper()
	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	it, ok := checks.PostureProposedItem("security-headers", target)
	require.True(t, ok)
	it.Status = status
	require.NoError(t, w.SavePlan([]plan.Item{it}))
	w.State.Phase = workspace.PhasePlanApproved
	require.NoError(t, w.Save())
	return w
}

func postureFindings(t *testing.T, w *workspace.Workspace) []finding.Finding {
	t.Helper()
	got, err := w.LoadResults()
	require.NoError(t, err)
	return got.List()
}

func bareServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte("ok"))
	}))
}

func TestPostureSweep_ApprovedItemRecordsFindings(t *testing.T) {
	srv := bareServer()
	defer srv.Close()
	w := postureExecSetup(t, plan.StatusApproved, srv.URL+"/")
	cfg := testCfg(srv.URL, t.TempDir())
	ran, err := runExecute(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"}), verifier.HumanVerifier{}, &bytes.Buffer{})
	require.NoError(t, err)
	require.True(t, ran)
	fs := postureFindings(t, w)
	require.NotEmpty(t, fs, "header-less target must yield posture findings")
	for _, f := range fs {
		assert.True(t, f.Active, "posture finding must be Active via MarkActiveExcept")
		assert.False(t, f.Unverified)
	}
}

func TestPostureSweep_UnapprovedItemSkipped(t *testing.T) {
	srv := bareServer()
	defer srv.Close()
	w := postureExecSetup(t, plan.StatusProposed, srv.URL+"/")
	cfg := testCfg(srv.URL, t.TempDir())
	_, err := runExecute(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"}), verifier.HumanVerifier{}, &bytes.Buffer{})
	require.NoError(t, err)
	assert.Empty(t, postureFindings(t, w))
}

func TestPostureSweep_NoAccounts(t *testing.T) {
	srv := bareServer()
	defer srv.Close()
	w := postureExecSetup(t, plan.StatusApproved, srv.URL+"/")
	cfg := testCfg(srv.URL, t.TempDir())
	cfg.Accounts = nil
	_, err := runExecute(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"}), verifier.HumanVerifier{}, &bytes.Buffer{})
	require.NoError(t, err)
	assert.NotEmpty(t, postureFindings(t, w))
}

func TestPostureSweep_CheckErrorNonFatal(t *testing.T) {
	srv := bareServer()
	defer srv.Close()
	// Out-of-scope target: the engine's scope gate makes the check error.
	w := postureExecSetup(t, plan.StatusApproved, "https://out-of-scope.invalid/")
	cfg := testCfg(srv.URL, t.TempDir())
	ran, err := runExecute(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"}), verifier.HumanVerifier{}, &bytes.Buffer{})
	require.NoError(t, err)
	require.True(t, ran)
	assert.Empty(t, postureFindings(t, w))
	assert.Equal(t, workspace.PhaseExecuted, w.State.Phase)
}

// A posture check that returns findings AND an error (cookie-security: the
// anonymous probe finds a flaw, the authenticated probe is denied by the spent
// budget) must still have its findings recorded.
func TestRunPostureChecks_KeepsPartialFindingsOnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Add("Set-Cookie", "sid=x")
		rw.WriteHeader(200)
	}))
	defer srv.Close()
	cfg := testCfg(srv.URL, t.TempDir())
	pol := policy.New(cfg.Scope, config.PolicyConfig{})
	eng := httpengine.New(cfg.Accounts, pol, 1)
	it, ok := checks.PostureProposedItem("cookie-security", srv.URL+"/")
	require.True(t, ok)
	store := finding.NewStore()
	runPostureChecks(context.Background(), []plan.Item{it}, eng, "alice", false, store)
	var classes []string
	for _, f := range store.List() {
		classes = append(classes, f.Class)
	}
	assert.Contains(t, classes, "cookie-no-httponly")
}

// allow_destructive gates browser-recon's unpreventable off-scope-leak residual.
func TestBrowserReconRequiresDestructive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	origCA := chromeAvailable
	chromeAvailable = func() bool { return true }
	defer func() { chromeAvailable = origCA }()
	origNB := newBrowser
	var browserBuilt int
	newBrowser = func(opts browserrecon.Options) (browserrecon.Browser, error) {
		browserBuilt++
		return browserrecon.NewFakeBrowser(map[string]browserrecon.FakePage{}), nil
	}
	defer func() { newBrowser = origNB }()

	run := func(allow bool) string {
		var buf bytes.Buffer
		origErr := stderr
		stderr = &buf
		defer func() { stderr = origErr }()
		w, err := workspace.Create(t.TempDir(), "d")
		require.NoError(t, err)
		cfg := testCfg(srv.URL, t.TempDir())
		cfg.BrowserRecon = true
		cfg.AllowDestructive = allow
		require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"})))
		require.Equal(t, workspace.PhaseDiscovered, w.State.Phase)
		return buf.String()
	}

	note := run(false)
	assert.Zero(t, browserBuilt, "browser must not be built when allow_destructive is off")
	assert.Contains(t, note, "allow_destructive")
	assert.NotContains(t, note, browserrecon.KnownScopeLimitation)

	run(true)
	assert.Equal(t, 1, browserBuilt, "browser pass must run when allow_destructive is on")
}

// phasesTestJWT builds a JWT-shaped HS256 token (header.payload.sig) for the
// payload. The signature segment is arbitrary: the oracle below accepts a forged
// alg:none token or the exact real token by string identity, so it never needs to
// verify the HMAC. checks.IsJWT accepts it (3 segments, header carries "alg").
func phasesTestJWT(t *testing.T, payload map[string]any) string {
	t.Helper()
	hdr, err := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
	require.NoError(t, err)
	pl, err := json.Marshal(payload)
	require.NoError(t, err)
	enc := base64.RawURLEncoding
	return enc.EncodeToString(hdr) + "." + enc.EncodeToString(pl) + "." + enc.EncodeToString([]byte("sig"))
}

// phasesJWTHeaderAlg returns the "alg" of a 3-segment token, or "" when it is not
// a decodable 3-segment JWT (so a 4-segment junk token reads as "").
func phasesJWTHeaderAlg(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	s, _ := m["alg"].(string)
	return s
}

// jwtOracleServer serves an HTML root (so recon harvests the /me endpoint) and a
// /me resource that is a JWT-forgery oracle: it returns success-shaped data for a
// forged alg:none token or the exact real token, and rejects an unauthenticated
// request and a junk token. That is the minimum oracle CheckJWTForgery needs.
func jwtOracleServer(t *testing.T, realToken string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="/me">dashboard</a></body></html>`))
			return
		}
		tok := ""
		if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
			tok = strings.TrimPrefix(a, "Bearer ")
		}
		if alg := phasesJWTHeaderAlg(tok); alg == "none" || alg == "None" || alg == "NONE" || tok == realToken {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("TOP SECRET DASHBOARD DATA for the signed-in user"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("unauthorized"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Task 4 (A07): discover proposes a switch-gated jwt-forgery plan item when
// allow_destructive is on and an account carries a JWT. It is excluded from the
// --all-safe sweep (never auto-approved), and only after an explicit operator
// approve does execute run test_jwt against it, recording a proven jwt-forgery
// finding that renders in the report. With allow_destructive off, no jwt-forgery
// item is proposed.
func TestPhases_JWTForgeryProposedAndGated(t *testing.T) {
	realToken := phasesTestJWT(t, map[string]any{"sub": "alice", "role": "user"})

	t.Run("switch on: proposed, gated, executed, reported", func(t *testing.T) {
		srv := jwtOracleServer(t, realToken)
		u, _ := url.Parse(srv.URL)

		w, err := workspace.Create(t.TempDir(), "d")
		require.NoError(t, err)
		cfg := testCfg(srv.URL, t.TempDir())
		cfg.Scope = config.Scope{InScope: []string{u.Hostname()}}
		cfg.Accounts = []config.Account{{ID: "alice", Role: "user", BearerToken: realToken}}
		cfg.AllowDestructive = true

		// Discover proposes exactly one jwt-forgery item, StatusProposed, targeting a
		// discovered protected endpoint.
		require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"})))
		require.Equal(t, workspace.PhaseDiscovered, w.State.Phase)

		items, err := w.LoadPlan()
		require.NoError(t, err)
		var jwtItems []plan.Item
		for _, it := range items {
			if it.Class == "jwt-forgery" {
				jwtItems = append(jwtItems, it)
			}
		}
		require.Len(t, jwtItems, 1, "discover must propose exactly one jwt-forgery item")
		item := jwtItems[0]
		assert.Equal(t, plan.StatusProposed, item.Status)
		assert.False(t, item.Mutating, "jwt-forgery is a GET-replay class (non-mutating)")
		assert.False(t, plan.AutoApprovable(item), "a switch-gated jwt-forgery item is never auto-approvable")

		// The --all-safe sweep must NOT approve it (switch-gated); it stays proposed.
		require.NoError(t, runApprove(w, true /*allSafe*/, "", "", false))
		items, err = w.LoadPlan()
		require.NoError(t, err)
		for _, it := range items {
			if it.Class == "jwt-forgery" {
				require.Equal(t, plan.StatusProposed, it.Status, "--all-safe must not approve a switch-gated item")
			}
		}

		// Only an explicit operator approve of the item opens the gate; then --done.
		require.NoError(t, runApprove(w, false, item.ID, "", true /*done*/))

		// Execute: the model runs the approved test_jwt against the target and records
		// the resulting finding (the normal approved-item execution loop).
		execFake := llm.NewFake(
			llm.Response{ToolCalls: []llm.ToolCall{tc("j", "test_jwt", map[string]string{"target": item.Target})}},
			llm.Response{ToolCalls: []llm.ToolCall{tc("r", "record_finding", map[string]string{
				"title": "JWT forgery accepted", "class": "jwt-forgery", "severity": "high",
				"endpoint": item.Target, "consequence": "authentication bypass", "remediation": "verify JWT signatures",
			})}},
			llm.Response{Text: "done"},
		)
		ran, err := runExecute(context.Background(), w, cfg, execFake, verifier.HumanVerifier{}, &bytes.Buffer{})
		require.NoError(t, err)
		require.True(t, ran, "execute must run once the jwt-forgery item is approved")

		got, err := w.LoadResults()
		require.NoError(t, err)
		var jwtFindings []finding.Finding
		for _, f := range got.List() {
			if f.Class == "jwt-forgery" {
				jwtFindings = append(jwtFindings, f)
			}
		}
		require.Len(t, jwtFindings, 1, "execute must record the jwt-forgery finding")
		f := jwtFindings[0]
		assert.True(t, f.Active, "an executed jwt-forgery finding is active")
		assert.False(t, f.Unverified, "the finding is backed by the native test_jwt check")
		assert.NotEqual(t, "concern", f.Verification, "a proven forgery is not a review-tier concern")

		// Report: advance the results gate, render, and confirm the proven finding is
		// in the report (proven tier).
		out := t.TempDir()
		_, err = runVerify(w, true /*advance*/, "", "", 3)
		require.NoError(t, err)
		require.NoError(t, runReport(w, out))
		md, err := os.ReadFile(filepath.Join(out, "report.md"))
		require.NoError(t, err)
		assert.Contains(t, string(md), "JWT forgery accepted", "the proven jwt-forgery finding must render in the report")
	})

	t.Run("switch off: nothing proposed", func(t *testing.T) {
		srv := jwtOracleServer(t, realToken)
		u, _ := url.Parse(srv.URL)

		w, err := workspace.Create(t.TempDir(), "d")
		require.NoError(t, err)
		cfg := testCfg(srv.URL, t.TempDir())
		cfg.Scope = config.Scope{InScope: []string{u.Hostname()}}
		cfg.Accounts = []config.Account{{ID: "alice", Role: "user", BearerToken: realToken}}
		cfg.AllowDestructive = false

		require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"})))
		items, err := w.LoadPlan()
		require.NoError(t, err)
		for _, it := range items {
			assert.NotEqual(t, "jwt-forgery", it.Class, "no jwt-forgery item may be proposed with allow_destructive off")
		}
	})
}

// phasesSignHS256 builds a REAL HS256 JWT for payload, signed with secret.
// phasesTestJWT only fakes the signature ("sig"), so a weak-secret crack needs a
// genuinely HMAC-signed token.
func phasesSignHS256(t *testing.T, payload map[string]any, secret string) string {
	t.Helper()
	enc := base64.RawURLEncoding
	hdr, err := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
	require.NoError(t, err)
	pl, err := json.Marshal(payload)
	require.NoError(t, err)
	signing := enc.EncodeToString(hdr) + "." + enc.EncodeToString(pl)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signing))
	return signing + "." + enc.EncodeToString(mac.Sum(nil))
}

// jwtWeakSecretOracleServer serves an HTML root (so recon harvests /me) and a
// /me resource that VERIFIES the HS256 signature with the weak secret and pins
// the token's jti to a single use. The real token is accepted once (consuming
// its jti); every forged replay is rejected — alg:none (unsigned), tampered
// claims (stale signature), and a resign that reuses the now-consumed jti. So
// CheckJWTForgery cracks the weak secret but accepts no forgery: a review-tier
// concern, never a proven forgery.
func jwtWeakSecretOracleServer(t *testing.T, secret string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	usedJTI := map[string]string{} // jti -> the signature that first claimed it
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="/me">dashboard</a></body></html>`))
			return
		}
		tok := ""
		if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
			tok = strings.TrimPrefix(a, "Bearer ")
		}
		reject := func() {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized"))
		}
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			reject()
			return
		}
		// Reject the alg:none spellings outright (unsigned token).
		if alg := phasesJWTHeaderAlg(tok); alg == "none" || alg == "None" || alg == "NONE" {
			reject()
			return
		}
		// Verify the HS256 signature with the weak secret.
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(parts[0] + "." + parts[1]))
		want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(parts[2]), []byte(want)) {
			reject()
			return
		}
		// Enforce single-use jti per SIGNATURE: the real token may be replayed as
		// often as the crawler likes (the authenticated crawl legitimately does),
		// but a RESIGNED token reusing the same jti is rejected — which is the
		// property the weak-secret concern depends on.
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			reject()
			return
		}
		var claims map[string]any
		_ = json.Unmarshal(raw, &claims)
		jti, _ := claims["jti"].(string)
		mu.Lock()
		defer mu.Unlock()
		if jti == "" {
			reject()
			return
		}
		sig := parts[2]
		if first, ok := usedJTI[jti]; ok {
			if first != sig {
				reject() // a DIFFERENT token reusing this jti: a forgery
				return
			}
		} else {
			usedJTI[jti] = sig // first use: remember which token claimed the jti
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("TOP SECRET DASHBOARD DATA for the signed-in user"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Task 4 (A07) concern path: when the acting account's JWT is HS256 signed with
// a weak/guessable secret but every forged replay is rejected (here the jti is
// single-use), CheckJWTForgery emits a review-tier CONCERN, not a proven
// forgery. test_jwt must store that concern DIRECTLY (preserving
// Verification="concern") so report.partition routes it to the review tier and
// it is NEVER counted as proven. (The proven path is covered by
// TestPhases_JWTForgeryProposedAndGated.)
func TestPhases_JWTForgeryWeakSecretConcern(t *testing.T) {
	const weak = "secret" // in the embedded weak-secret wordlist
	realToken := phasesSignHS256(t, map[string]any{"sub": "alice", "role": "user", "jti": "J1"}, weak)

	srv := jwtWeakSecretOracleServer(t, weak)
	u, _ := url.Parse(srv.URL)

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	cfg := testCfg(srv.URL, t.TempDir())
	cfg.Scope = config.Scope{InScope: []string{u.Hostname()}}
	cfg.Accounts = []config.Account{{ID: "alice", Role: "user", BearerToken: realToken}}
	cfg.AllowDestructive = true

	// Discover proposes exactly one jwt-forgery item against the harvested /me.
	require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"})))
	items, err := w.LoadPlan()
	require.NoError(t, err)
	var item plan.Item
	var found bool
	for _, it := range items {
		if it.Class == "jwt-forgery" {
			item = it
			found = true
		}
	}
	require.True(t, found, "discover must propose a jwt-forgery item")

	// Explicit operator approve opens the switch-gated item; then --done.
	require.NoError(t, runApprove(w, false, item.ID, "", true /*done*/))

	// Execute: the model runs test_jwt. A concern is NOT a verified issue, so the
	// model records nothing — the concern must still reach the report because
	// test_jwt stores it directly.
	execFake := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{tc("j", "test_jwt", map[string]string{"target": item.Target})}},
		llm.Response{Text: "done"},
	)
	ran, err := runExecute(context.Background(), w, cfg, execFake, verifier.HumanVerifier{}, &bytes.Buffer{})
	require.NoError(t, err)
	require.True(t, ran, "execute must run once the jwt-forgery item is approved")

	got, err := w.LoadResults()
	require.NoError(t, err)
	var jwtFindings []finding.Finding
	for _, f := range got.List() {
		if f.Class == "jwt-forgery" {
			jwtFindings = append(jwtFindings, f)
		}
	}
	require.Len(t, jwtFindings, 1, "test_jwt must record the concern exactly once")
	f := jwtFindings[0]
	assert.Equal(t, "concern", f.Verification, "a cracked-but-rejected-replay result is a review-tier concern")
	assert.True(t, f.Unverified, "a concern is unverified")

	// Report: advance the results gate and render. The concern must land in the
	// review tier (Unresolved), NEVER in the proven Technical Report section.
	out := t.TempDir()
	_, err = runVerify(w, true /*advance*/, "", "", 3)
	require.NoError(t, err)
	require.NoError(t, runReport(w, out))
	mdBytes, err := os.ReadFile(filepath.Join(out, "report.md"))
	require.NoError(t, err)
	md := string(mdBytes)
	sections := strings.SplitN(md, "## Unresolved", 2)
	require.Len(t, sections, 2, "report must have an Unresolved / review section")
	provenPart, reviewPart := sections[0], sections[1]
	assert.NotContains(t, provenPart, "weak/guessable secret", "a concern must NOT appear in the proven tier")
	assert.Contains(t, reviewPart, "weak/guessable secret", "the concern must appear in the review tier")
	assert.Contains(t, reviewPart, "review candidate", "the concern must be flagged as a review candidate")
}

// The execute browser carries the same off-scope-leak residual as the discover
// pass, so it is gated on allow_destructive: off -> never built (run_dom_xss is
// then not offered); on -> built as before.
func TestExecuteBrowserRequiresDestructive(t *testing.T) {
	origCA := chromeAvailable
	chromeAvailable = func() bool { return true }
	defer func() { chromeAvailable = origCA }()
	origNB := newBrowser
	built := 0
	var gotOpts browserrecon.Options
	newBrowser = func(opts browserrecon.Options) (browserrecon.Browser, error) {
		built++
		gotOpts = opts
		return browserrecon.NewFakeBrowser(map[string]browserrecon.FakePage{}), nil
	}
	defer func() { newBrowser = origNB }()

	var buf bytes.Buffer
	origErr := stderr
	stderr = &buf
	defer func() { stderr = origErr }()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	cfg := testCfg("http://127.0.0.1:1", t.TempDir())
	cfg.BrowserRecon = true

	b := buildExecuteBrowser(context.Background(), w, cfg, nil, nil)
	assert.Nil(t, b, "execute browser must not be built when allow_destructive is off")
	assert.Zero(t, built)
	assert.Contains(t, buf.String(), "allow_destructive")
	assert.Contains(t, buf.String(), "run_dom_xss")
	assert.Contains(t, buf.String(), "test_session",
		"the NOTE must also say the session-lifecycle checks are unavailable, so the operator knows why test_session was skipped")

	cfg.AllowDestructive = true
	b = buildExecuteBrowser(context.Background(), w, cfg, nil, nil)
	assert.NotNil(t, b)
	assert.Equal(t, 1, built)
	assert.NotNil(t, gotOpts.SecretSource,
		"the execute browser must carry an operator SecretSource for passwordless login flows")
}

// The execute wiring must re-authenticate the SHARED execute browser after
// test_session (whose login resets the jar and whose invalidation logout logs the
// browser out), so a later run_dom_xss is logged in again. This drives a full
// discover -> approve -> execute with a FakeBrowser and asserts the execute
// browser was authenticated TWICE: once at build (buildExecuteBrowser) and once
// by the ReauthBrowser hook after the session checks. A nil/unset hook authenticates
// it only once and fails this test.
func TestExecute_ReauthenticatesSharedBrowserAfterTestSession(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="/account">account</a></body></html>`))
			return
		}
		if c, err := r.Cookie("session"); err == nil && c.Value == "FIXED" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("TOP SECRET DASHBOARD DATA for the signed-in user"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("please log in"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	target := srv.URL + "/account"
	authed := browserrecon.Session{Cookies: []*http.Cookie{{Name: "session", Value: "FIXED"}}}
	pages := map[string]browserrecon.FakePage{
		srv.URL + "/": {},
		srv.URL + "/login": {
			Form:           []browserrecon.FormField{{Selector: "#u", Name: "username", Type: "text"}, {Selector: "#pw", Type: "password"}},
			LoginSession:   authed,
			PreAuthSession: authed,
		},
		target:              {},
		srv.URL + "/logout": {},
	}

	origCA := chromeAvailable
	chromeAvailable = func() bool { return true }
	defer func() { chromeAvailable = origCA }()
	origNB := newBrowser
	var created []*browserrecon.FakeBrowser
	newBrowser = func(browserrecon.Options) (browserrecon.Browser, error) {
		fb := browserrecon.NewFakeBrowser(pages)
		created = append(created, fb)
		return fb, nil
	}
	defer func() { newBrowser = origNB }()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	cfg := testCfg(srv.URL, t.TempDir())
	cfg.Scope = config.Scope{InScope: []string{u.Hostname()}}
	cfg.Accounts = []config.Account{{ID: "alice", Role: "user"}}
	cfg.BrowserRecon = true
	cfg.AllowDestructive = true
	cfg.BrowserLogin = config.LoginSpec{URL: srv.URL + "/login", Username: "u", Password: "p", Logout: "/logout"}

	require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"})))
	require.NoError(t, runApprove(w, true /*allSafe*/, "", "", false))
	require.NoError(t, runApprove(w, false, "", "", true /*done*/))

	execFake := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{tc("s", "test_session", map[string]string{"target": target})}},
		llm.Response{Text: "done"},
	)
	ran, err := runExecute(context.Background(), w, cfg, execFake, verifier.HumanVerifier{}, &bytes.Buffer{})
	require.NoError(t, err)
	require.True(t, ran)

	require.NotEmpty(t, created, "a browser must have been built")
	execBrowser := created[len(created)-1] // the execute browser is created last (after discover's)
	assert.GreaterOrEqual(t, execBrowser.SetSessionCalls, 2,
		"the shared execute browser must be authenticated at build AND re-authenticated after test_session")
}

// Task 5 (A07): discover proposes BOTH a session-fixation and a
// session-invalidation plan item when the discover browser pass runs AND an
// engagement-level browser_login is configured (so the execute test_session tool
// has an account to log in and out with). The two classes are ordinary
// non-mutating classes — NOT switch-gated — so the --all-safe sweep approves
// them; execute then runs test_session and records native-verified session
// findings that render in the proven tier. With no browser_login configured,
// neither item is proposed.
// swapStderr redirects the operator-facing stderr to buf for the duration of the
// test, restoring it on cleanup. It returns the buffer to assert NOTE lines on.
func swapStderr(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := stderr
	stderr = &buf
	t.Cleanup(func() { stderr = orig })
	return &buf
}

func TestRateLimitProposals_ProposesWhenReady(t *testing.T) {
	// browser_login set + the discover browser ran + allow_destructive on: the three
	// conditions test_rate_limit needs at execute. Exactly one switch-gated
	// missing-rate-limit item is proposed, targeting the configured login page.
	loginURL := "http://app.example.com/login"
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{BrowserLogin: config.LoginSpec{URL: loginURL}, AllowDestructive: true}
	buf := swapStderr(t)

	items := rateLimitProposals(cfg, pol, true /*browserRan*/)
	require.Len(t, items, 1)
	it := items[0]
	assert.Equal(t, "missing-rate-limit", it.Class)
	assert.Equal(t, loginURL, it.Target, "target MUST be the configured login page (the test_rate_limit gate key)")
	assert.Equal(t, plan.StatusProposed, it.Status)
	assert.Equal(t, plan.Classify("missing-rate-limit", ""), it.Mutating)
	assert.False(t, plan.AutoApprovable(it), "switch-gated: must NOT ride the --all-safe sweep")
	assert.Empty(t, buf.String(), "the ready path prints no NOTE")
}

func TestRateLimitProposals_NoneWhenSwitchOff(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{BrowserLogin: config.LoginSpec{URL: "http://app.example.com/login"}, AllowDestructive: false}
	buf := swapStderr(t)

	assert.Nil(t, rateLimitProposals(cfg, pol, true /*browserRan*/))
	assert.Contains(t, buf.String(), "NOTE", "the near-miss (switch off) is not silent")
}

func TestRateLimitProposals_NoneWhenBrowserDidNotRun(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{BrowserLogin: config.LoginSpec{URL: "http://app.example.com/login"}, AllowDestructive: true}
	buf := swapStderr(t)

	assert.Nil(t, rateLimitProposals(cfg, pol, false /*browserRan*/))
	assert.Contains(t, buf.String(), "NOTE", "the near-miss (browser did not run) is not silent")
}

func TestRateLimitProposals_NoneWhenNoLogin(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{AllowDestructive: true}
	buf := swapStderr(t)

	assert.Nil(t, rateLimitProposals(cfg, pol, true /*browserRan*/))
	assert.Empty(t, buf.String(), "no login configured is the common case: stay silent")
}

// The DOM-XSS driver is aimed at the hash routes the discover crawl found: a
// discovered fragment route carrying a query parameter becomes a proposed target,
// probed on the document it was found on, alongside the well-known seed (which is
// false-positive-safe and covers the classic sink an app may not link to). A
// server path has no fragment sink and a route without a parameter has no
// injection point, so neither is proposed.
func TestDOMXSSProposals_TargetsDiscoveredFragmentRoutes(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{Targets: []string{"http://app.example.com"}}
	surface := recon.Surface{Endpoints: []string{
		"/#/lookup?term=cat",    // a discovered client-side route with a param
		"/app#/lookup?term=dog", // the same route under a sub-path: its own document
		"/api/users?id=1",       // a server path: no fragment sink to inject into
		"/#/orders",             // a route with no param: nothing to inject into
	}}

	items := domXSSProposals(cfg, surface, pol, true /*browserRan*/)
	require.Len(t, items, 3, "the known seed plus one probe per discovered (document, route, parameter)")
	assert.Equal(t, "http://app.example.com/#/search?q=", items[0].Target)
	assert.Equal(t, "q", items[0].Param)
	assert.Equal(t, "http://app.example.com/#/lookup?term=", items[1].Target,
		"the discovered route, its probed value left empty for the marked payload")
	assert.Equal(t, "term", items[1].Param)
	assert.Equal(t, "http://app.example.com/app#/lookup?term=", items[2].Target,
		"a route discovered under a sub-path is probed on that document, not the site root")

	for _, it := range items {
		assert.Equal(t, "dom-xss", it.Class)
		assert.Equal(t, browserrecon.DOMXSSCheckID, it.CheckID, "routed to the deterministic DOM-XSS executor")
		assert.False(t, it.Mutating)
		assert.Equal(t, plan.StatusProposed, it.Status)
		assert.True(t, plan.AutoApprovable(it), "read-class: the --all-safe sweep accepts it")
	}
}

// With nothing discovered — no endpoints at all, or none a fragment probe can use
// — the well-known sink is still proposed, so an engagement whose crawl found no
// hash route keeps its deterministic DOM-XSS coverage.
func TestDOMXSSProposals_FallsBackToKnownSeedWhenNothingDiscovered(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{Targets: []string{"http://app.example.com"}}

	for _, surface := range []recon.Surface{
		{},
		{Endpoints: []string{"/api/users?id=1", "/#/orders"}},
	} {
		items := domXSSProposals(cfg, surface, pol, true /*browserRan*/)
		require.Len(t, items, 1, "endpoints=%v", surface.Endpoints)
		assert.Equal(t, "http://app.example.com/#/search?q=", items[0].Target)
		assert.Equal(t, "q", items[0].Param)
		assert.Equal(t, browserrecon.DOMXSSCheckID, items[0].CheckID)
	}

	assert.Nil(t, domXSSProposals(cfg, recon.Surface{}, pol, false /*browserRan*/),
		"no browser pass: no DOM-XSS item (the check needs a real browser)")
}

func TestResetRateLimitProposals_ProposesWhenReady(t *testing.T) {
	// password_reset_flow set + the discover browser ran + allow_destructive on: the
	// three conditions test_reset_rate_limit needs at execute. Exactly one
	// switch-gated missing-rate-limit item is proposed, targeting the configured
	// password-reset page (the test_reset_rate_limit gate key).
	resetURL := "http://app.example.com/forgot"
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{PasswordResetFlow: config.PasswordResetFlow{URL: resetURL, EmailField: "#email", SubmitField: "#go"}, AllowDestructive: true}
	buf := swapStderr(t)

	items := resetRateLimitProposals(cfg, pol, true /*browserRan*/)
	require.Len(t, items, 1)
	it := items[0]
	assert.Equal(t, "missing-rate-limit-reset", it.Class, "reset proposal carries its OWN class, distinct from the login item")
	assert.Equal(t, resetURL, it.Target, "target MUST be the configured password-reset page (the test_reset_rate_limit gate key)")
	assert.Equal(t, plan.StatusProposed, it.Status)
	assert.Equal(t, plan.Classify("missing-rate-limit-reset", ""), it.Mutating)
	assert.False(t, plan.AutoApprovable(it), "switch-gated: must NOT ride the --all-safe sweep")
	assert.Empty(t, buf.String(), "the ready path prints no NOTE")
}

func TestResetRateLimitProposals_NoneWhenSwitchOff(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{PasswordResetFlow: config.PasswordResetFlow{URL: "http://app.example.com/forgot"}, AllowDestructive: false}
	buf := swapStderr(t)

	assert.Nil(t, resetRateLimitProposals(cfg, pol, true /*browserRan*/))
	assert.Contains(t, buf.String(), "NOTE", "the near-miss (switch off) is not silent")
}

func TestResetRateLimitProposals_NoneWhenBrowserDidNotRun(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{PasswordResetFlow: config.PasswordResetFlow{URL: "http://app.example.com/forgot"}, AllowDestructive: true}
	buf := swapStderr(t)

	assert.Nil(t, resetRateLimitProposals(cfg, pol, false /*browserRan*/))
	assert.Contains(t, buf.String(), "NOTE", "the near-miss (browser did not run) is not silent")
}

func TestResetRateLimitProposals_NoneWhenNoResetFlow(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{AllowDestructive: true}
	buf := swapStderr(t)

	assert.Nil(t, resetRateLimitProposals(cfg, pol, true /*browserRan*/))
	assert.Empty(t, buf.String(), "no reset flow configured is the common case: stay silent")
}

// A07 v1.1c: registration rate-limit proposal. Mirrors the reset proposal tests,
// plus the extra no-identity guard (test_registration_rate_limit can only run
// when BrowserLogin.Username supplies the duplicate identity).

func TestRegistrationRateLimitProposals_Armed(t *testing.T) {
	// registration_flow set + a login identity to duplicate + the discover browser
	// ran + allow_destructive on + in scope: the conditions
	// test_registration_rate_limit needs at execute. Exactly one switch-gated
	// missing-rate-limit-registration item is proposed, targeting the configured
	// sign-up page EXACTLY (the test_registration_rate_limit gate key).
	regURL := "http://app.example.com/register"
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{
		RegistrationFlow: config.RegistrationFlow{URL: regURL, SubmitField: "#go"},
		BrowserLogin:     config.LoginSpec{URL: "http://app.example.com/login", Username: "operator@app.example.com"},
		AllowDestructive: true,
	}
	buf := swapStderr(t)

	items := registrationRateLimitProposals(cfg, pol, true /*browserRan*/)
	require.Len(t, items, 1)
	it := items[0]
	assert.Equal(t, "missing-rate-limit-registration", it.Class, "registration proposal carries its OWN class, distinct from login and reset")
	assert.Equal(t, regURL, it.Target, "target MUST be the configured sign-up page (the test_registration_rate_limit gate key)")
	assert.Equal(t, plan.StatusProposed, it.Status)
	assert.Equal(t, plan.Classify("missing-rate-limit-registration", ""), it.Mutating)
	assert.False(t, plan.AutoApprovable(it), "switch-gated: must NOT ride the --all-safe sweep")
	assert.Empty(t, buf.String(), "the ready path prints no NOTE")
}

func TestRegistrationRateLimitProposals_NoFlow_Nil(t *testing.T) {
	// No registration_flow is the common case: stay silent, propose nothing. Every
	// other arming condition is satisfied so the nil is attributable to the flow.
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{
		BrowserLogin:     config.LoginSpec{URL: "http://app.example.com/login", Username: "operator@app.example.com"},
		AllowDestructive: true,
	}
	buf := swapStderr(t)

	assert.Nil(t, registrationRateLimitProposals(cfg, pol, true /*browserRan*/))
	assert.Empty(t, buf.String(), "no registration flow configured is the common case: stay silent")
}

func TestRegistrationRateLimitProposals_NoIdentity_Nil(t *testing.T) {
	// registration_flow set and otherwise fully armed, but no BrowserLogin.Username:
	// there is no identity to duplicate, so test_registration_rate_limit can never
	// run — propose nothing, silently (this guard is NOT in the reset version).
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{
		RegistrationFlow: config.RegistrationFlow{URL: "http://app.example.com/register", SubmitField: "#go"},
		BrowserLogin:     config.LoginSpec{URL: "http://app.example.com/login"}, // Username == ""
		AllowDestructive: true,
	}
	buf := swapStderr(t)

	assert.Nil(t, registrationRateLimitProposals(cfg, pol, true /*browserRan*/))
	assert.Empty(t, buf.String(), "no identity to duplicate: stay silent, the empty NOTE proves the identity guard fired before the NOTE path")
}

func TestRegistrationRateLimitProposals_GatedOffWithoutDestructive_Nil(t *testing.T) {
	// A flow and an identity are configured, but not (browserRan && allow_destructive):
	// propose nothing, yet print a NOTE so the near-miss is not silent.
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{
		RegistrationFlow: config.RegistrationFlow{URL: "http://app.example.com/register", SubmitField: "#go"},
		BrowserLogin:     config.LoginSpec{URL: "http://app.example.com/login", Username: "operator@app.example.com"},
	}

	t.Run("switch off, browser ran", func(t *testing.T) {
		cfg.AllowDestructive = false
		buf := swapStderr(t)
		assert.Nil(t, registrationRateLimitProposals(cfg, pol, true /*browserRan*/))
		assert.Contains(t, buf.String(), "test_registration_rate_limit", "the near-miss (switch off) is not silent")
	})
	t.Run("switch on, browser did not run", func(t *testing.T) {
		cfg.AllowDestructive = true
		buf := swapStderr(t)
		assert.Nil(t, registrationRateLimitProposals(cfg, pol, false /*browserRan*/))
		assert.Contains(t, buf.String(), "test_registration_rate_limit", "the near-miss (browser did not run) is not silent")
	})
}

func TestRegistrationRateLimitProposals_OutOfScope_Nil(t *testing.T) {
	// Fully armed, but the sign-up page is out of scope: never propose an
	// out-of-scope URL.
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cfg := &config.Engagement{
		RegistrationFlow: config.RegistrationFlow{URL: "http://evil.example.net/register", SubmitField: "#go"},
		BrowserLogin:     config.LoginSpec{URL: "http://app.example.com/login", Username: "operator@app.example.com"},
		AllowDestructive: true,
	}
	buf := swapStderr(t)

	assert.Nil(t, registrationRateLimitProposals(cfg, pol, true /*browserRan*/))
	assert.Empty(t, buf.String(), "an out-of-scope target is dropped silently")
}

// Regression (A07 v1.1b): on a hash-routed SPA the login (/#/login) and reset
// (/#/forgot-password) pages canonicalise to the SAME plan.CanonTarget (the
// fragment is stripped). Before the reset check got its own class, plan.Merge
// would silently DROP the reset proposal as a login duplicate. With the distinct
// missing-rate-limit-reset class, merging both proposal sets (in the phases.go
// order) must keep BOTH items. This is the collision Juice Shop (the default eval
// target) triggers.
func TestRateLimitProposals_SPACollision_BothSurviveMerge(t *testing.T) {
	const loginURL = "http://localhost:3000/#/login"
	const resetURL = "http://localhost:3000/#/forgot-password"
	// Precondition: the two SPA routes really do canonicalise identically.
	require.Equal(t, plan.CanonTarget(loginURL), plan.CanonTarget(resetURL),
		"precondition: login and reset routes must share a canonical target")

	pol := policy.New(config.Scope{InScope: []string{"localhost"}}, config.PolicyConfig{})
	cfg := &config.Engagement{
		BrowserLogin:      config.LoginSpec{URL: loginURL},
		PasswordResetFlow: config.PasswordResetFlow{URL: resetURL, EmailField: "#email", SubmitField: "#go"},
		AllowDestructive:  true,
	}

	// Each proposal set yields exactly one item (a scope miss would also be nil, so
	// require 1 before merging — that way a dropped item can only be a dedup).
	loginItems := rateLimitProposals(cfg, pol, true /*browserRan*/)
	require.Len(t, loginItems, 1, "login proposal must be emitted")
	resetItems := resetRateLimitProposals(cfg, pol, true /*browserRan*/)
	require.Len(t, resetItems, 1, "reset proposal must be emitted")

	// Merge in the SAME order as discover (phases.go): login first, then reset.
	merged := plan.Merge(nil, loginItems)
	merged = plan.Merge(merged, resetItems)

	var login, reset int
	for _, it := range merged {
		switch it.Class {
		case "missing-rate-limit":
			login++
		case "missing-rate-limit-reset":
			reset++
		}
	}
	assert.Equal(t, 1, login, "the login rate-limit item must survive the merge")
	assert.Equal(t, 1, reset, "the reset rate-limit item must NOT be deduped away despite the colliding canonical target")
}

func TestPhases_SessionProposedOnlyWithBrowserLogin(t *testing.T) {
	// A protected endpoint that authenticates the captured session=FIXED cookie
	// forever (so it survives logout -> invalidation) and is body-shape-distinct
	// unauthenticated (a valid oracle). "/" links to /account so static recon
	// harvests it as the deeper, authenticated target the session items point at.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="/account">account</a></body></html>`))
			return
		}
		if c, err := r.Cookie("session"); err == nil && c.Value == "FIXED" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("TOP SECRET DASHBOARD DATA for the signed-in user"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("please log in"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	target := srv.URL + "/account"

	// The login FakePage: the pre-submit baseline and the post-login session carry
	// the SAME session=FIXED cookie, so the SID is NOT rotated on login (fixation),
	// and the authed cookie is available for the invalidation probe.
	authed := browserrecon.Session{Cookies: []*http.Cookie{{Name: "session", Value: "FIXED"}}}
	pages := map[string]browserrecon.FakePage{
		srv.URL + "/": {},
		srv.URL + "/login": {
			Form:           []browserrecon.FormField{{Selector: "#u", Name: "username", Type: "text"}, {Selector: "#pw", Type: "password"}},
			LoginSession:   authed,
			PreAuthSession: authed,
		},
		target:              {}, // rendered by Logout (the authed page)
		srv.URL + "/logout": {}, // the logout navigation target
	}

	// Force Chrome "available" and inject the FakeBrowser so the discover browser
	// pass runs (gating the proposal) AND the execute browser is built (so
	// test_session is advertised and can log the engagement account in/out).
	origCA := chromeAvailable
	chromeAvailable = func() bool { return true }
	defer func() { chromeAvailable = origCA }()
	origNB := newBrowser
	newBrowser = func(browserrecon.Options) (browserrecon.Browser, error) {
		return browserrecon.NewFakeBrowser(pages), nil
	}
	defer func() { newBrowser = origNB }()

	baseCfg := func(out string) *config.Engagement {
		cfg := testCfg(srv.URL, out)
		cfg.Scope = config.Scope{InScope: []string{u.Hostname()}}
		cfg.Accounts = []config.Account{{ID: "alice", Role: "user"}}
		cfg.BrowserRecon = true
		cfg.AllowDestructive = true // the execute browser (shared with DOM-XSS) is gated on it
		return cfg
	}

	t.Run("browser login set: both proposed, approved, executed, reported", func(t *testing.T) {
		w, err := workspace.Create(t.TempDir(), "d")
		require.NoError(t, err)
		cfg := baseCfg(t.TempDir())
		cfg.BrowserLogin = config.LoginSpec{URL: srv.URL + "/login", Username: "u", Password: "p", Logout: "/logout"}

		require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"})))
		require.Equal(t, workspace.PhaseDiscovered, w.State.Phase)

		items, err := w.LoadPlan()
		require.NoError(t, err)
		byClass := map[string]plan.Item{}
		for _, it := range items {
			if it.Class == "session-fixation" || it.Class == "session-invalidation" {
				byClass[it.Class] = it
			}
		}
		require.Contains(t, byClass, "session-fixation", "discover must propose a session-fixation item")
		require.Contains(t, byClass, "session-invalidation", "discover must propose a session-invalidation item")
		for _, c := range []string{"session-fixation", "session-invalidation"} {
			it := byClass[c]
			assert.Equal(t, plan.StatusProposed, it.Status, c+" is proposed")
			assert.False(t, it.Mutating, c+" is a non-mutating class")
			assert.True(t, plan.AutoApprovable(it), c+" must be auto-approvable (rides --all-safe)")
			assert.Equal(t, target, it.Target, c+" must target the discovered authenticated endpoint")
		}

		// The --all-safe sweep approves both (neither is switch-gated); then --done.
		require.NoError(t, runApprove(w, true /*allSafe*/, "", "", false))
		require.NoError(t, runApprove(w, false, "", "", true /*done*/))
		items, err = w.LoadPlan()
		require.NoError(t, err)
		for _, it := range items {
			if it.Class == "session-fixation" || it.Class == "session-invalidation" {
				require.Equal(t, plan.StatusApproved, it.Status, it.Class+" must be approved by --all-safe")
			}
		}

		// Execute: the model runs the approved test_session against the target; the
		// tool stores the native session findings directly (no record_finding).
		execFake := llm.NewFake(
			llm.Response{ToolCalls: []llm.ToolCall{tc("s", "test_session", map[string]string{"target": target})}},
			llm.Response{Text: "done"},
		)
		ran, err := runExecute(context.Background(), w, cfg, execFake, verifier.HumanVerifier{}, &bytes.Buffer{})
		require.NoError(t, err)
		require.True(t, ran, "execute must run against the approved session plan")

		got, err := w.LoadResults()
		require.NoError(t, err)
		titles := map[string]string{}
		for _, f := range got.List() {
			if f.Class == "session-fixation" || f.Class == "session-invalidation" {
				assert.False(t, f.Unverified, f.Class+" is native-verified")
				assert.True(t, f.Active, f.Class+" must be flagged active")
				titles[f.Class] = f.Title
			}
		}
		require.Contains(t, titles, "session-invalidation", "execute must record the native session-invalidation finding")

		// Report: advance the results gate, render, and confirm the native-verified
		// session finding lands in the proven tier (before the review/Unresolved cut).
		out := t.TempDir()
		_, err = runVerify(w, true /*advance*/, "", "", 3)
		require.NoError(t, err)
		require.NoError(t, runReport(w, out))
		mdBytes, err := os.ReadFile(filepath.Join(out, "report.md"))
		require.NoError(t, err)
		md := string(mdBytes)
		require.Contains(t, md, titles["session-invalidation"], "the proven session finding must render in the report")
		proven := md
		if i := strings.Index(md, "## Unresolved"); i >= 0 {
			proven = md[:i]
		}
		assert.Contains(t, proven, titles["session-invalidation"], "the native-verified session finding belongs in the proven tier")
	})

	t.Run("no browser login: neither proposed", func(t *testing.T) {
		w, err := workspace.Create(t.TempDir(), "d")
		require.NoError(t, err)
		cfg := baseCfg(t.TempDir()) // same harness, only BrowserLogin left empty

		require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"})))
		items, err := w.LoadPlan()
		require.NoError(t, err)
		for _, it := range items {
			assert.NotEqual(t, "session-fixation", it.Class, "no session-fixation item without a browser_login")
			assert.NotEqual(t, "session-invalidation", it.Class, "no session-invalidation item without a browser_login")
		}
	})
}

func TestCSRFConcerns_SkipsOffScope(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cookies := []*http.Cookie{{Name: "sessionid", Value: "x", SameSite: http.SameSiteNoneMode}}
	in := browserrecon.Form{Action: "https://app.example.com/transfer", Method: "POST", Fields: []string{"to", "amount"}}
	off := browserrecon.Form{Action: "https://evil.example.org/transfer", Method: "POST", Fields: []string{"to"}}

	got := csrfConcerns([]browserrecon.Form{in, off}, cookies, pol)
	require.Len(t, got, 1)
	assert.Equal(t, "csrf", got[0].Class)
	assert.Equal(t, in.Action, got[0].Endpoint)

	assert.Empty(t, csrfConcerns([]browserrecon.Form{off}, cookies, pol))
}

func TestRunCSRFChecks_ResolvesActionActiveSupersedes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The session cookie is load-bearing: without it the request is rejected.
		if _, err := r.Cookie("sessionid"); err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok","saved":true}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 1000)

	page := srv.URL + "/profile"
	abs := srv.URL + "/save"
	store := finding.NewStore()
	ctx := context.Background()
	id := store.Add(ctx, finding.Finding{Title: "concern", Class: "csrf", Endpoint: abs, Verification: "concern"})

	fb := &browserrecon.FakeBrowser{FormValuesByIndex: map[int]browserrecon.FormValues{
		1: {Action: "/save", Method: "POST", Fields: map[string]string{"name": "bob"}},
	}}
	cookies := []*http.Cookie{{Name: "sessionid", Value: "S", SameSite: http.SameSiteNoneMode}}
	approved := []plan.Item{{Class: "csrf", Target: page, Param: "1", Mutating: true}}
	runCSRFChecks(ctx, approved, fb, eng, cookies, store)

	list := store.List()
	require.Len(t, list, 1, "proven finding must supersede the concern, not duplicate it")
	assert.Equal(t, id, list[0].ID)
	assert.Equal(t, abs, list[0].Endpoint)
	assert.True(t, list[0].Active)
	assert.NotEqual(t, "concern", list[0].Verification)
}

func TestCSRFProposals_Gated(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	cookies := []*http.Cookie{{Name: "sessionid", Value: "x", SameSite: http.SameSiteNoneMode}}
	page := "https://app.example.com/profile"
	form := browserrecon.Form{PageURL: page, Action: "https://app.example.com/transfer", Method: "POST", Fields: []string{"to"}, Index: 2}
	offAction := form
	offAction.Action = "https://evil.example.org/transfer"
	offPage := form
	offPage.PageURL = "https://evil.example.org/p"

	armed := &config.Engagement{AllowDestructive: true}
	assert.Empty(t, csrfProposals([]browserrecon.Form{form}, cookies, armed, pol, false))
	assert.Empty(t, csrfProposals([]browserrecon.Form{form}, cookies, &config.Engagement{}, pol, true))
	assert.Empty(t, csrfProposals([]browserrecon.Form{offAction, offPage}, cookies, armed, pol, true))
	assert.Empty(t, csrfProposals([]browserrecon.Form{form}, nil, armed, pol, true))

	got := csrfProposals([]browserrecon.Form{form}, cookies, armed, pol, true)
	require.Len(t, got, 1)
	it := got[0]
	assert.Equal(t, "csrf", it.Class)
	assert.True(t, plan.IsSwitchGated("csrf"))
	assert.False(t, plan.AutoApprovable(it))
	assert.True(t, it.Mutating)
	assert.Equal(t, page, it.Target)
	assert.Equal(t, "2", it.Param)
}

// TestPostureCheckProposals_CollapsesPerHost pins posture-J: two in-scope targets
// on the same host-root must yield one set of posture proposals, not two, so the
// root is not probed (and budget spent) twice. Distinct roots stay distinct.
func TestPostureCheckProposals_CollapsesPerHost(t *testing.T) {
	targets := []string{"http://x.test/a", "http://x.test/b", "https://y.test/"}
	items := postureCheckProposals(targets, nil)
	n := len(checks.PostureCheckIDs())
	// Two distinct roots (http://x.test, https://y.test) × n checks.
	assert.Len(t, items, 2*n, "same-host targets must collapse to one proposal set per root")
	roots := map[string]bool{}
	for _, it := range items {
		roots[checks.RootURL(it.Target)] = true
	}
	assert.Len(t, roots, 2)
}

// TestRunPostureChecks_CancelledCtxIssuesNoRequests pins posture-I: a cancelled
// context must stop the sweep before any probe is sent (the engine builds requests
// without the context, so without the guard a cancelled execute still fires GETs).
func TestRunPostureChecks_CancelledCtxIssuesNoRequests(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	eng := httpengine.New(nil, policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{}), 100)

	approved := []plan.Item{{CheckID: "security-headers", Target: srv.URL}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runPostureChecks(ctx, approved, eng, "", false, finding.NewStore())
	assert.Zero(t, atomic.LoadInt32(&hits), "a cancelled context must issue no posture probes")
}

// TestRunPostureChecks_PerCheckChildSpan pins RA6: each posture check's findings
// are logged under a per-check child span (ParentID = the phase span, SpanID a
// fresh id), not flat under the phase span itself.
func TestRunPostureChecks_PerCheckChildSpan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html>ok</html>")) // missing all security headers
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	eng := httpengine.New(nil, policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{}), 100)

	dbp := filepath.Join(t.TempDir(), "audit.db")
	log, err := audit.Open(dbp)
	require.NoError(t, err)
	store := finding.NewStore()
	store.SetAudit(log)

	ctx := audit.WithSpan(context.Background(), audit.Span{ID: "PHASE", Phase: "execute"})
	runPostureChecks(ctx, []plan.Item{{CheckID: "security-headers", Target: srv.URL}}, eng, "", false, store)
	require.NoError(t, log.Close())

	events, err := audit.Query(dbp, audit.Filter{})
	require.NoError(t, err)
	var findings int
	for _, e := range events {
		if e.Kind != "finding" {
			continue
		}
		findings++
		assert.NotEqual(t, "PHASE", e.SpanID, "a posture finding must sit under a per-check child span, not the phase span")
		assert.Equal(t, "PHASE", e.ParentID, "the per-check span's parent is the phase span")
	}
	require.Positive(t, findings, "the probe is missing security headers, so findings must be recorded")
}

// TestExposureProposals_RelativeEndpointYieldsAbsoluteItem: a recon-shaped
// RELATIVE sensitive endpoint must yield exactly one proposed
// missing-authentication plan item with an absolute Target — the policy gate
// denies hostless URLs, so the resolved absolute form is what reaches the
// deterministic exposure sweep.
func TestExposureProposals_RelativeEndpointYieldsAbsoluteItem(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.test"}}, config.PolicyConfig{})
	surface := recon.Surface{Endpoints: []string{"/admin/config", "/admin/config"}}

	items := exposureProposals(surface, []string{"https://app.test"}, pol)

	var resolved []plan.Item
	for _, it := range items {
		u, err := url.Parse(it.Target)
		require.NoError(t, err)
		assert.NotEmpty(t, u.Host, "every proposed exposure target must be absolute: %q", it.Target)
		if it.Target == "https://app.test/admin/config" {
			resolved = append(resolved, it)
		}
	}
	require.Len(t, resolved, 1, "exactly one item for the resolved relative endpoint")
	assert.Equal(t, "missing-authentication", resolved[0].Class)
	assert.Equal(t, checks.UnauthExposureCheckID, resolved[0].CheckID)
	assert.False(t, resolved[0].Mutating)
	assert.Equal(t, plan.StatusProposed, resolved[0].Status)
}

// TestExposureProposals_Soft404SignalStillProposes: a recon Soft404 signal
// (set on any 200 canary, without body comparison) must NOT remove the
// exposure floor for a host — SPA-fallback hosts set the signal while still
// gating privileged JSON endpoints, so skipping them at proposal time would
// drop true positives. The per-target sibling canary in the check itself
// distinguishes a catch-all body from real data.
func TestExposureProposals_Soft404SignalStillProposes(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.test"}}, config.PolicyConfig{})
	surface := recon.Surface{
		Endpoints: []string{"/admin/config"},
		Signals:   map[string]recon.HostSignals{"app.test": {Soft404: true}},
	}
	items := exposureProposals(surface, []string{"https://app.test"}, pol)
	assert.NotEmpty(t, items, "a Soft404 signal must not drop the exposure floor")
	var resolved int
	for _, it := range items {
		if it.Target == "https://app.test/admin/config" {
			resolved++
		}
	}
	assert.Equal(t, 1, resolved, "the discovered endpoint must still be proposed")
}

// An engagement with NO accounts is a first-class unauthenticated scan: discover
// runs, no cross-account items are proposed, and the operator is told why rather
// than silently getting no access-control coverage.
func TestDiscover_NoAccountsRunsAnonymouslyAndSaysSo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/api/search?q=x">s</a></body></html>`))
	}))
	defer srv.Close()

	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	cfg := testCfg(srv.URL, t.TempDir())
	cfg.Accounts = nil // unauthenticated engagement
	su, perr := url.Parse(srv.URL)
	require.NoError(t, perr)
	cfg.Scope = config.Scope{InScope: []string{su.Hostname()}}

	var buf bytes.Buffer
	origErr := stderr
	stderr = &buf
	defer func() { stderr = origErr }()

	require.NoError(t, runDiscover(context.Background(), w, cfg, llm.NewFake(llm.Response{Text: "done"})))

	items, err := w.LoadPlan()
	require.NoError(t, err)
	for _, it := range items {
		assert.NotEqual(t, checks.IDORCheckID, it.CheckID,
			"cross-account checks cannot be proposed without two identities")
	}
	assert.Contains(t, buf.String(), "cross-account (IDOR/BOLA) checks need two identities",
		"the operator must be told why no access-control items appeared")
}
