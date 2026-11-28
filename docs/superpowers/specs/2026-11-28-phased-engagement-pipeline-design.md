# Phased Engagement Pipeline — Design

**Status:** Proposed (brainstorming output; awaiting approval before planning)
**Date:** 2026-11-28
**Builds on:** the whole existing spine — `cmd/aipentest` (`Run`), `internal/agent` (the tool-calling loop), `internal/recon`, `internal/checks`, `internal/httpengine`, `internal/policy`, `internal/finding`, `internal/report`, `internal/llm`, `internal/netscan`, `internal/toolexec`.
**Project order:** This is **Project 1 of 2**. Project 2 (browser-recon, rod/CDP) plugs into this frame later; its mutating-form approvals are just plan items this pipeline's gate already handles. Project 2 is a separate design doc.

## Intent & Why

Today an engagement is one autonomous pass: `Run` wires policy → engine → `recon.Discover` → `agent.Run` (one loop that discovers *and* fires every check *and* records findings) → `report.Render`, with an in-memory store and a single report written at the end. There is no point at which a human — or a stronger model — inspects what the agent is about to do before it does it, and no way to re-run just part of the work.

That is the wrong shape for two things we now want:

1. **Active/mutating tests under control.** The moment the tool can submit forms or run intrusive checks (Project 2, and already partly true of the injection checks), "just run everything autonomously" collides with the product's non-destructive, point-and-walk-away, client-NDA promise. A mutating action must not fire without an explicit decision.
2. **Credibility against weak drivers.** The live Qwen test showed a cheap 9B driver both misses real issues and records weak ones. A single heroic autonomous pass has no second opinion. We want a *verifier* step that catches the driver's omissions and over-claims.

The answer is to run the engagement as **ordered phases separated by gates**. Within a phase it stays point-and-walk-away (the phase runs to completion on its own). Between phases a **verifier** — a human by default, or a configured big model for full autonomy — inspects the step's result and decides *advance* or *loop back*. The verifier is one pluggable role; swapping a human for a model is a config change, not a code path.

This makes "credibility-first" a property of the pipeline itself rather than of one pass, and it gives mutating actions a natural home: they are plan items that the gate must approve before execution.

## The operating model (decided with the operator)

Two **work phases** and two **gates**, over a persisted engagement workspace:

```
discover ──▶ [approve-plan gate] ──▶ execute ──▶ [verify-results gate] ──▶ report
   ▲                 │                              │
   └─────────────────┴──────────────────────────────┘
        loop back (verify → execute to re-run tests, or → discover;
                   approve-plan → discover)
```

- **discover** (work, always non-destructive): recon (static today; browser later) + all *passive* detection. Produces (a) **passive findings** we are already sure of (exposed secrets, open services, an obvious IDOR observed without mutation) and (b) a **proposed plan** — the intrusive/mutating actions the agent *wants* to run, each tagged `safe` or `mutating`.
- **approve-plan gate:** the verifier reviews the plan and marks items approved/rejected. `safe` (non-mutating) items may be auto-approved by config; `mutating` items are **never** auto-approved — they require an explicit yes (this is the browser-recon form gate, generalized).
- **execute** (work): runs **only approved** plan items, attaches proof to each result.
- **verify-results gate:** the verifier checks the results. Advance → report; or loop back to execute (re-run specific tests) or discover (re-discover).
- **report:** renders the final two-tier report from the verified results plus the passive findings.

"Point and walk away in each step" = each phase is a command that runs to completion and exits. "Human in the loop to verify each step" = a gate between commands. "Config a big model to be fully autonomous" = the same gate with a `ModelVerifier` in the chair, and the phases chained by a `run --auto` wrapper.

## Goals

- Split the engagement into the phases above, each an independently runnable CLI subcommand over a **persisted engagement workspace** (resumable; loop-backs are just re-running a command).
- A **plan artifact**: proposed actions with `{target, class, rationale, mutating, status}`, where `status` moves proposed → approved/rejected → executed.
- A **finding/result lifecycle** distinguishing a *passive finding* (observed in discover, already native-verified) from an *active result* (produced by executing an approved plan item, then marked verified/rejected/needs-rerun at the gate).
- A **`Verifier` interface** with two implementations — `HumanVerifier` (file-based review/approve, walk-away-compatible) and `ModelVerifier` (a configured big model deciding against a rubric) — used identically at both gates.
- **Fail-closed approval:** execute runs an action only if its plan item is `approved`. A mutating item with no explicit approval is never run. This is enforced like scope: a hard gate the driver model cannot talk past.
- Preserve every existing guarantee: scope/budget/redaction/native-verified, deterministic offline tests, operator-visible outcomes (the current "0 findings is not a clean bill of health" warning, out-of-scope block warning, etc.).
- Keep a single-command path (`run`) that drives all phases with the configured verifier. **Default behavior changes to the phased model** (the agreed new default): a bare `-config` invocation maps to `run` with `verifier: human`, which runs discover and then **stops at the approve-plan gate**, printing the next command. Full end-to-end in one shot is `run --auto`. The existing e2e test is **migrated** (not preserved as-is) to drive all phases with a `FakeVerifier` that auto-advances, asserting the same end-state report — the single-pass invocation no longer runs intrusive checks without passing a gate.

## Non-Goals (v1)

- **Browser-recon (Project 2).** No rod/CDP here. discover uses today's `recon.Discover`. The plan/gate model is built so browser-discovered forms slot in later with no rework.
- **The recon HTML-anchor link bug and HTTP path brute / content discovery.** Tracked separately; the link-bug fix is a tiny independent change and can land anytime.
- **A GUI / web UI for approval.** Approval is file-based (edit the plan, or an `approve` subcommand). A richer UI is a later add.
- **A sophisticated `ModelVerifier` rubric / multi-round critic.** v1 ships a minimal, well-specified verifier prompt; deepening it is iterative.
- **Parallel or partial-phase scheduling.** Phases run whole, one at a time.

## Anti-Goals (failure even if it "works")

- A **mutating action firing without an approved plan item.** This is the central safety property.
- A gate a driver model can **bypass** by renaming a class or crafting args.
- An **interactive prompt mid-phase** that breaks point-and-walk-away or headless/CI use. Human approval is a between-phase, file-based gate, not a live stdin prompt.
- Regressing credibility: an *active result* presented as verified without passing the verify gate, or a passive finding losing its native-verified status.
- Secrets written to the workspace in a form the tool would then send to the provider — the `ModelVerifier` is an LLM call and must apply the same redaction as every other provider call.

## Constraints

- **Workspace is the single source of truth.** Every phase reads the workspace, does its work, writes back. No phase depends on in-memory state from a previous phase. A crash between phases loses nothing; a loop-back re-runs a phase against the persisted inputs.
- **Budgets are per-engagement, not per-invocation (resolved during builder check).** `max_requests`/`max_tokens`/`max_duration` bound the *whole* engagement across every phase and every loop-back, not each process start. Consumed counts are persisted in `state.json` and used to seed `httpengine.New` and the agent loop at the start of every phase; exhausting a budget stops with the existing budget outcome. Today's per-process reset would let loop-backs silently blow past the operator's cap — the exact guarantee config validation enforces — so the counters must carry across invocations.
- **Loop-backs are capped (resolved during builder check).** A configurable `max_loopbacks` (default 3), counted in `state.json` across the engagement, bounds how many times a gate may send work back. Exceeding it stops with an operator-visible terminal outcome (`OutcomeLoopCapReached`), never a silent advance — consistent with "verifier absent → stop, never advance by default". This primarily bounds `run --auto`, where a `ModelVerifier` could otherwise loop forever.
- **Fail-closed everywhere a decision is absent:** unknown plan status → not executed; mutating + unapproved → not executed; verifier unreachable → stop with an operator-visible outcome, never "advance by default".
- **Redaction parity:** anything handed to the `ModelVerifier` goes through the existing `llm.Redact` / surface-redaction path. Raw evidence stays local in the workspace exactly as `findings.json` already stores it.
- **Deterministic offline tests:** a `FakeVerifier` (scripted decisions), the existing fake provider, a temp-dir workspace, no network. Both gates, both verifier kinds (fake-human and fake-model), the fail-closed paths, and a full discover→approve→execute→verify→report round all tested offline.
- **Keys from env only; openai-compatible stays fail-closed** (unchanged). The `verifier_model`, if it names a cloud provider, resolves its key the same way `newProvider` already does.
- **No new third-party orchestration dependency** (the standing LangChain decision). The phase runner is plain Go over the existing packages.

## Approaches Considered (orchestration)

**A — Separate subcommands over a persisted engagement workspace (CHOSEN).**
`aipentest discover|plan|execute|report` each run one phase against a `--workspace` dir (`state.json`, `surface.json`, `plan.json`, `results.json`, rendered report). Human gates are "review the artifact, run the next command"; full-auto is a `run --auto` wrapper that chains the commands and calls the `ModelVerifier` at each gate.
- *Why:* walk-away-per-step = a command that finishes and exits; loop-back = re-run a command; resumability and the loops fall out of on-disk phase boundaries; matches the existing file-artifact, fail-closed CLI style (`findings.json`/`report.md` are already on-disk artifacts).
- *Cost:* more CLI surface; an engagement-state schema to design and version.

**B — One long-running `run` that pauses at each gate.** A single process advances through phases, pausing for interactive human approval or a verifier-model call, checkpointing for crash-resume.
- *Rejected:* an interactive pause fights point-and-walk-away and headless/CI; "approve two days later" is awkward; crash-resume is more fragile than A's natural boundaries. Its one advantage — a single live command — is preserved as A's `run --auto` wrapper.

**C — A workflow/state-machine engine** driving phases/subagents.
- *Rejected:* reintroduces the orchestration-framework weight deliberately kept out (the LangChain decision), for no gain at single-engagement scale.

## How It Works (decided)

### Workspace layout
A `--workspace <dir>` (default derivable from the config name) holding:
- `state.json` — current phase, timestamps, loop history (which gate sent work back and why) and the loop-back count, **consumed budget counts (requests/tokens/duration)**, and the config digest the workspace was created against.
- `surface.json` — the `recon.Surface` from discover.
- `plan.json` — the list of `PlanItem`s.
- `results.json` — execution results + the lifecycle state of each (serialized findings, extending today's `finding.ExportJSON`).
- `phase-<name>.transcript.json` — the append-only, already-redacted LLM transcript for each phase, for resume and loop-back continuation (see "Memory & state carried between steps").
- `report.md` / `report.html` / `findings.json` — final rendered output (today's `report.Render` target, pointed at the workspace).

### Data model additions
- `PlanItem{ ID, Class, Target, Rationale string; Mutating bool; Status (proposed|approved|rejected|executed); ResultID string }`. `Mutating` is set by a **deterministic classifier** (method/verb + a conservative keyword table), defaulting to `true` when uncertain (fail-closed). Project 2's form classifier feeds this same field.
- `finding.Finding` gains a lifecycle marker distinguishing **passive** (recorded in discover, `Unverified=false` via the existing native-verified gate) from **active** (produced in execute, carries a `Verification` state set at the verify gate: `verified | rejected | needs_rerun`). Exact shape left to the plan; it must not weaken the current `Unverified` semantics.

### Memory & state carried between steps

There are two kinds of memory, and they are handled deliberately differently.

- **Cross-phase memory is the structured artifacts, not the model's chat history.** A later phase is seeded only from `surface.json` / `plan.json` / `results.json` / `state.json`, never from the previous phase's raw LLM transcript. Execute consumes the *approved plan*, not discover's reasoning. A step's memory is therefore its **decision** — an artifact you can read, diff, and audit — not a stream of thought. This keeps phases decoupled and cheap, and it preserves the existing raw-vs-redacted split: raw evidence lives locally in `results.json` (as `findings.json` does today), and the model only ever re-reads redacted context.
- **Within-phase memory is a persisted, already-redacted transcript, for resume and loop-back.** Each phase keeps an append-only `phase-<name>.transcript.json` in the workspace so a crash mid-phase resumes instead of restarting, and a loop-back (verify → execute) continues instead of re-deriving. It is safe to persist because it is exactly what the provider already saw — redaction happened before the provider, so no raw secret is in it. The per-engagement budget counters in `state.json` carry across it, so a resumed or looped phase keeps counting against the single engagement cap.
- **Loop notes are the memory that steers a re-run.** When a gate loops back, the verifier's `Decision.Notes` plus the loop history are injected into the next phase's seed, so a re-run is pointed ("re-run SQLi on `/api/search`, first result inconclusive") rather than a blank restart. On loop-back, discover also reads `plan.json` back in and **reconciles** (updates/dedups existing items) instead of proposing from scratch; findings reuse the existing dedup.

Net: artifacts are the memory *between* steps; a redacted transcript is the memory *within* a step; loop notes are the memory that *steers* a re-run. The authoritative raw data stays local.

### Phase behavior and the discover/execute split (the main refactor)
Today `agent.Run` discovers and fires intrusive checks in one loop. The pipeline splits that by **phase-scoping the tool set**:
- In **discover**, the agent's intrusive/mutating tools are **disabled**; the model instead calls a `propose_action` tool that appends a `PlanItem` (target, class, rationale, mutating?). Passive/safe detection tools (recon summarization, `enumerate_dns`, `scan_ports`, `scan_frontend_secrets`, `scan_source_secrets`, `run_nuclei` read-only, `compare_access`/`test_unauthenticated_access` where non-mutating) still run and record passive findings directly.
- In **execute**, the agent may call the intrusive/mutating tools, but every such call is **hard-gated against the approved plan set**: a `(class,target)` not present as an `approved` PlanItem is refused exactly like an out-of-scope request (fail-closed), and the refusal is recorded. The model may still choose *how* to execute an approved item (payload crafting, ordering), so adaptivity is kept while approval is enforced. (Decision to record in the doc: approval is per *plan item*, not per raw tool call; the model cannot invent a new target in execute and have it run.)
- **Gate match semantics (resolved during builder check).** A call matches an approved item when `canonClass(call.class) == canonClass(item.Class)` AND the call's target canonicalizes to the item's `Target`, where canonicalization is scheme+host+path with the query string and a trailing slash stripped. For param-based checks (e.g. `test_sqli`, `test_reflected_xss`) the item additionally names the `Param`, and the call must match class+target+param — but the payload *value* is free (that is the retained adaptivity). For multi-URL checks (e.g. `compare_access` with owner/other/url) the item's `Target` is the resource URL under test and the account pairing is part of the item. Anything that does not match an `approved` item is refused and recorded. This matching granularity is the substance of the headline safety property, so it is pinned here rather than left to the schema.

This keeps "the LLM deciding what to attack" — that decision is now the authored plan — and concentrates the expensive judgment in discover, where the verifier can inspect it before anything intrusive happens.

### The gate and the Verifier
- `type Decision struct { Action (advance|loop); To Phase; Notes string }`
- `type Verifier interface { ReviewPlan(ctx, *Workspace) (Decision, error); ReviewResults(ctx, *Workspace) (Decision, error) }` (two methods, or one `Review(ctx, gate, *Workspace)` — plan's choice).
- `HumanVerifier`: non-interactive. At approve-plan it writes/refreshes a human-readable plan review and **reads the operator's edits to `plan.json`** (approved flags) plus an optional decision file; absent an explicit advance it does not proceed. An `aipentest approve --workspace w --item ID…` / `--all-safe` convenience command edits `plan.json`. At verify-results it reads the operator's verdict file. This is walk-away-compatible: run `discover`, come back whenever, approve, run `execute`.
- `ModelVerifier`: calls the configured `verifier_model` (its own `llm.Provider`) with the **redacted** plan/results and a rubric, parses a `Decision`. Used by `run --auto` to chain phases with no human.
- Config: `verifier: human|model` (default `human`), `verifier_model: <provider/model>` (required when `verifier: model`), `auto_approve_safe: bool` (default false; may auto-approve only non-mutating items), `max_loopbacks: int` (default 3).
- `allow_model_approved_mutations: bool` (default false) — when false, the `ModelVerifier` in `--auto` may approve only non-mutating items; when true, the operator opts into the model approving mutating items unattended. See "Decided (operator)" below.

### CLI
- `aipentest discover  -config x.yaml -workspace w/`
- `aipentest approve   -workspace w/ [--item ID… | --all-safe]` (operator convenience for the human gate)
- `aipentest execute   -workspace w/`
- `aipentest report    -workspace w/`
- `aipentest run       -config x.yaml -workspace w/ [--auto]` — chains all phases; `--auto` uses the `ModelVerifier`, otherwise stops at each human gate with a clear "next: run `aipentest approve …` then `aipentest execute`" message.
- `main.go` grows subcommand dispatch; the current `-config`-only invocation maps to `run` for backward compatibility (existing e2e test preserved).

## Decided — ModelVerifier and mutating actions

The tension: the doc promises a mutating action "must not fire without an explicit decision" and is "never auto-approved," yet `run --auto` is meant to be "fully autonomous" with a big model in the chair. Whether the `ModelVerifier`'s yes counts as the required explicit decision for a *mutating* item defines two different products.

**Decided (operator):** **default-safe with an explicit opt-in.** In `--auto` the `ModelVerifier` may approve only non-mutating items; approving mutating items requires a separate, off-by-default config flag `allow_model_approved_mutations` the operator must set per engagement, accepting that destructive actions can then fire with no human. With the flag unset (the default), a mutating item in `--auto` is never executed — the run stops/loops per the gate rather than firing it. This keeps the hard non-destructive guarantee as the default while still allowing true full autonomy for operators who deliberately opt in. The gate-enforcement logic checks this flag before an unapproved-by-human mutating item can be marked approved by the model.

## What's Left to the Builder

- Exact `state.json` / `plan.json` / `results.json` schemas and their versioning field.
- The precise `finding.Finding` lifecycle extension (passive vs active + `Verification`) that preserves `Unverified` semantics and the current report rendering.
- The deterministic **mutating classifier**'s keyword/verb table (conservative starter; defaults to mutating when unsure).
- The `propose_action` tool schema and which existing tools are tagged passive vs intrusive/mutating per phase.
- The `ModelVerifier` rubric/prompt text and its `Decision` parse format.
- The exact `Verifier` method split and the human gate's decision-file format.
- How `report.Render` is pointed at the workspace and how it presents passive vs active-verified findings and any `needs_rerun`/loop history.

## Rollout

A project of ~6–8 tasks, executed via subagent-driven-development after the plan on a feature branch:
1. Workspace + `state.json` load/save/resume + CLI subcommand dispatch skeleton.
2. `PlanItem` model + plan persistence + the deterministic mutating classifier.
3. Phase-scoped tool sets + `propose_action`; split `agent.Run` into discover-mode (propose, passive-record) and execute-mode (approved-gated intrusive).
4. Finding lifecycle (passive vs active + `Verification`) + results persistence.
5. `Verifier` interface + `HumanVerifier` (file-based) + `approve` command + fail-closed gate enforcement.
6. `ModelVerifier` (redacted inputs, rubric, Decision parse) + `run`/`run --auto` chaining.
7. `report` phase pointed at the workspace (passive + active-verified + loop history).
8. Hardening/whole-branch pass (fail-closed audit, redaction-to-verifier audit, resume/loop edge cases).
