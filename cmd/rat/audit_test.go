package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cntunglam/rat/internal/audit"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/verifier"
	"github.com/cntunglam/rat/internal/workspace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// auditPipelineFakes builds a minimal fake agent provider + model verifier that
// drives a full run: discover proposes one safe test; the model gate approves it;
// execute records a finding. recon produces http events; the tool call produces a
// tool_call + finding; the gate produces a gate event — enough to assert a
// correlated tree.
func auditPipelineFakes(target string) (llm.Provider, verifier.Verifier) {
	agentFake := llm.NewFake(
		// discover
		llm.Response{ToolCalls: []llm.ToolCall{tc("1", "propose_action", map[string]string{
			"class": "sql-injection", "target": target, "param": "q", "rationale": "parameter looks injectable",
		})}},
		llm.Response{Text: "discovery done"},
		// execute: record a finding so a finding event is deterministic.
		llm.Response{ToolCalls: []llm.ToolCall{tc("2", "record_finding", map[string]string{
			"title": "SQLi on q", "class": "sql-injection", "severity": "high", "endpoint": target,
			"consequence": "data exposure", "remediation": "parameterize queries",
		})}},
		llm.Response{Text: "execution done"},
	)
	verifierFake := llm.NewFake(
		llm.Response{Text: `{"approve_all":true}`}, // plan gate
		llm.Response{Text: `{"action":"advance"}`}, // results gate
	)
	return agentFake, verifier.ModelVerifier{P: verifierFake, AllowMutations: false}
}

func TestRun_AuditEnabledWritesDB(t *testing.T) {
	pr := newPathRecorder(t)
	out := t.TempDir()
	cfg := testCfg(pr.srv.URL, out)
	cfg.AuditLog = true
	target := pr.srv.URL + "/"

	w, err := workspace.Create(t.TempDir(), workspace.ConfigDigest(cfg))
	require.NoError(t, err)

	agentFake, v := auditPipelineFakes(target)

	// Open the audit log exactly as runHandler does and thread it on ctx.
	ctx, log, closeAudit := acquireAudit(context.Background(), cfg, w.Dir)
	require.NotNil(t, log, "audit_log on must open a log")
	require.NoError(t, runPipeline(ctx, w, cfg, agentFake, v, 3, &bytes.Buffer{}))
	require.Equal(t, workspace.PhaseReported, w.State.Phase)
	closeAudit() // flush/close before the read-only query

	dbPath := filepath.Join(w.Dir, "audit.db")
	_, statErr := os.Stat(dbPath)
	require.NoError(t, statErr, "audit.db must exist when audit_log is on")

	events, err := audit.Query(dbPath, audit.Filter{})
	require.NoError(t, err)
	require.NotEmpty(t, events)

	kinds := map[string]int{}
	spanIDs := map[string]bool{}
	phases := map[string]bool{}
	for _, e := range events {
		kinds[e.Kind]++
		spanIDs[e.SpanID] = true
		phases[e.Phase] = true
	}
	// The full operational trail: phase roots, HTTP from recon, the finding, the
	// tool call that produced it, and the plan gate decision.
	assert.Positive(t, kinds["phase"], "phase events must be recorded")
	assert.Positive(t, kinds["http"], "http events must be recorded")
	assert.Positive(t, kinds["finding"], "finding events must be recorded")
	assert.Positive(t, kinds["tool_call"], "tool_call events must be recorded")
	assert.Positive(t, kinds["gate"], "a plan gate decision must be recorded")

	// Both discover and execute phases are present and correlated.
	assert.True(t, phases["discover"], "discover phase must appear")
	assert.True(t, phases["execute"], "execute phase must appear")

	// Autonomous `run` resolves the results gate inline, but it must still record
	// the verdict: a verify-phase gate event with the decision outcome.
	assert.True(t, phases["verify"], "the results gate must record a verify-phase event in run mode")
	var resultsGate bool
	for _, e := range events {
		if e.Phase == "verify" && e.Kind == "gate" {
			resultsGate = true
			assert.Equal(t, "advance", e.Outcome, "the results-gate event carries the decision")
		}
	}
	assert.True(t, resultsGate, "a results-gate event must be recorded in run mode")

	// No event fell back to the engine/store "unknown" phase: every HTTP/finding
	// event resolved a span from ctx, proving the phase ctx was threaded through.
	assert.False(t, phases["unknown"], "no event may carry the fallback 'unknown' phase")

	// Every non-root event's parent span resolves to a span that exists: the tree
	// is connected, not a flat stream of orphans.
	for _, e := range events {
		if e.ParentID == "" {
			continue
		}
		assert.Truef(t, spanIDs[e.ParentID], "event %s/%s has unresolved parent %q", e.Phase, e.Kind, e.ParentID)
	}
}

func TestRun_AuditDisabledNoDB(t *testing.T) {
	pr := newPathRecorder(t)
	out := t.TempDir()
	cfg := testCfg(pr.srv.URL, out)
	cfg.AuditLog = false
	target := pr.srv.URL + "/"

	w, err := workspace.Create(t.TempDir(), workspace.ConfigDigest(cfg))
	require.NoError(t, err)

	agentFake, v := auditPipelineFakes(target)

	ctx, log, closeAudit := acquireAudit(context.Background(), cfg, w.Dir)
	defer closeAudit()
	require.Nil(t, log, "audit_log: false must not open a log")

	require.NoError(t, runPipeline(ctx, w, cfg, agentFake, v, 3, &bytes.Buffer{}))
	// Behavior identical to today: the run still reaches report.
	require.Equal(t, workspace.PhaseReported, w.State.Phase)

	_, statErr := os.Stat(filepath.Join(w.Dir, "audit.db"))
	assert.True(t, os.IsNotExist(statErr), "no audit.db may be created when audit_log is off")
}

func TestRun_AuditOpenFailureNonFatal(t *testing.T) {
	pr := newPathRecorder(t)
	out := t.TempDir()
	cfg := testCfg(pr.srv.URL, out)
	cfg.AuditLog = true
	target := pr.srv.URL + "/"

	w, err := workspace.Create(t.TempDir(), workspace.ConfigDigest(cfg))
	require.NoError(t, err)

	// Make the audit.db path unopenable: a directory where the file must go.
	require.NoError(t, os.Mkdir(filepath.Join(w.Dir, "audit.db"), 0o755))

	// acquireAudit swallows the open error and returns a nil log + a warning.
	ctx, log, closeAudit := acquireAudit(context.Background(), cfg, w.Dir)
	defer closeAudit()
	require.Nil(t, log, "an unopenable audit path must degrade to no log, not a handle")

	agentFake, v := auditPipelineFakes(target)
	// The run proceeds to completion despite the audit-open failure.
	require.NoError(t, runPipeline(ctx, w, cfg, agentFake, v, 3, &bytes.Buffer{}))
	require.Equal(t, workspace.PhaseReported, w.State.Phase)
}
