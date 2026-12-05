package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cntunglam/rat/internal/audit"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/verifier"
	"github.com/cntunglam/rat/internal/workspace"
)

// auditFileName is the per-workspace audit database.
const auditFileName = "audit.db"

// logKey carries the opened *audit.Log on a context so the phase runners (which
// build the engine/agent/store themselves) can reach the single per-run handle
// without a parameter threaded through ~35 call sites. The span travels
// separately via audit.WithSpan/SpanFrom. A nil *audit.Log is a valid no-op
// Sink, but the runners only install/emit when the handle is non-nil, so an
// audit-disabled run is byte-identical to today.
type logKey struct{}

// withLog returns a context carrying log (nil is left off the context).
func withLog(ctx context.Context, log *audit.Log) context.Context {
	if log == nil {
		return ctx
	}
	return context.WithValue(ctx, logKey{}, log)
}

// logFrom returns the *audit.Log carried by ctx, or nil.
func logFrom(ctx context.Context) *audit.Log {
	l, _ := ctx.Value(logKey{}).(*audit.Log)
	return l
}

// acquireAudit resolves the single per-run audit log for a workspace. It is
// idempotent and best-effort:
//
//   - If ctx already carries a log (a nested phase under `run`), it is reused and
//     the returned closer is a no-op so the outermost acquirer owns Close.
//   - Otherwise, when cfg is non-nil the log is opened iff cfg.AuditLog; when cfg
//     is nil (a config-less phase such as approve) it is opened iff an audit.db
//     already exists (RA7: a separate phase reopens the same audit.db in append
//     mode).
//   - On open failure the run proceeds with a nil log and a redacted warning;
//     auditing never changes control flow.
//
// The returned context carries the log (when one is open); the caller passes it
// down so the engine/agent/store log under it. The caller must defer the closer.
func acquireAudit(ctx context.Context, cfg *config.Engagement, dir string) (context.Context, *audit.Log, func()) {
	if existing := logFrom(ctx); existing != nil {
		return ctx, existing, func() {}
	}
	open := false
	path := filepath.Join(dir, auditFileName)
	switch {
	case cfg != nil:
		open = cfg.AuditLog
	default:
		if _, err := os.Stat(path); err == nil {
			open = true
		}
	}
	if !open {
		return ctx, nil, func() {}
	}
	log, err := audit.Open(path)
	if err != nil {
		fmt.Fprintf(stderr, "WARNING: audit log disabled: %s; continuing without an audit trail.\n", llm.Redact(err.Error()))
		return ctx, nil, func() {}
	}
	return withLog(ctx, log), log, func() { _ = log.Close() }
}

// emitPhase logs a phase start/complete event under the phase root span. It is a
// no-op when log is nil.
func emitPhase(log *audit.Log, span audit.Span, summary, outcome string, reqsUsed int) {
	if log == nil {
		return
	}
	log.Log(audit.Event{
		Phase: span.Phase, Kind: "phase", SpanID: span.ID, ParentID: span.ParentID,
		Summary: summary, Outcome: outcome, ReqsUsed: reqsUsed,
	})
}

// auditWarn emits a warning event under the current ctx span, mirroring an
// operator-facing WARNING: stderr/log line. It is a no-op when no log is on ctx.
// The stderr/log print stays the caller's responsibility (and byte-identical).
func auditWarn(ctx context.Context, msg string) {
	log := logFrom(ctx)
	if log == nil {
		return
	}
	sp, ok := audit.SpanFrom(ctx)
	if !ok {
		sp = audit.Span{Phase: "unknown", ID: audit.NewSpanID()}
	}
	log.Log(audit.Event{
		Phase: sp.Phase, Kind: "warning", SpanID: sp.ID, ParentID: sp.ParentID,
		Summary: msg,
	})
}

// emitGate logs a plan gate decision (approve/reject) under the current ctx span.
// item is the plan item's ID, class its vulnerability class, decision the outcome
// (approved/rejected). It is a no-op when no log is on ctx.
func emitGate(ctx context.Context, itemID, class, decision string) {
	log := logFrom(ctx)
	if log == nil {
		return
	}
	sp, ok := audit.SpanFrom(ctx)
	if !ok {
		sp = audit.Span{Phase: "unknown", ID: audit.NewSpanID()}
	}
	log.Log(audit.Event{
		Phase: sp.Phase, Kind: "gate", SpanID: sp.ID, ParentID: sp.ParentID,
		Summary: "gate " + class + " " + itemID, Outcome: decision,
	})
}

// emitResultsGate logs the results-gate verdict in autonomous `run` mode.
// runPipeline resolves the gate inline (it never calls runVerify, which when run
// standalone emits verify-phase start/complete events), so without this the audit
// trail would show nothing for the results gate. The verdict is logged as a gate
// event under a fresh verify-phase span; a HumanVerifier pause records
// Outcome="pause", which is accurate. No-op when no log is on ctx.
func emitResultsGate(ctx context.Context, dec verifier.Decision) {
	log := logFrom(ctx)
	if log == nil {
		return
	}
	sp := audit.Span{Phase: "verify", ID: audit.NewSpanID()}
	summary := "results gate"
	if dec.Action == "loop" && dec.To != "" {
		summary = "results gate -> " + dec.To
	}
	log.Log(audit.Event{
		Phase: sp.Phase, Kind: "gate", SpanID: sp.ID,
		Summary: summary, Outcome: dec.Action,
	})
}

// emitPlanGateDecisions emits a gate event for each plan item whose status moved
// to approved or rejected between the pre-gate snapshot and the plan now
// persisted by the model plan gate (verifier.ReviewPlan). It is best-effort: a
// plan-load failure yields no events and never affects control flow.
func emitPlanGateDecisions(ctx context.Context, pre []plan.Item, w *workspace.Workspace) {
	prev := make(map[string]plan.Status, len(pre))
	for _, it := range pre {
		prev[it.ID] = it.Status
	}
	now, err := w.LoadPlan()
	if err != nil {
		return
	}
	for _, it := range now {
		if it.Status == prev[it.ID] {
			continue
		}
		switch it.Status {
		case plan.StatusApproved:
			emitGate(ctx, it.ID, it.Class, "approved")
		case plan.StatusRejected:
			emitGate(ctx, it.ID, it.Class, "rejected")
		}
	}
}
