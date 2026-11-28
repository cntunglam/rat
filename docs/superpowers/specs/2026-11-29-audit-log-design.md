# SQLite Correlated Action Log — Design

**Status:** draft for review
**Date:** 2026-11-29

## Intent & why

Engagement flow has grown complicated (static recon, browser recon, an LLM
agent loop, deterministic native-check sweeps, gated execute, verify). When a run
does something surprising, the record today is scattered across per-phase
transcripts, `state.json`, `results.json`, and stderr warnings — hard to
reconstruct *what happened in what order and why*. This feature adds a single,
**persistent, queryable SQLite audit log** of every operational action, so any
run can be traced after the fact: which LLM decision led to which requests, which
produced which finding, and what the budget/scope did at each step.

## Decisions (settled in brainstorming)

- **Scope A — full operational audit trail** (not target-facing-only): phase
  transitions, every HTTP request, every LLM tool call + result, every finding,
  every gate decision, and warnings/errors.
- **Additive:** a new `audit.db` in the engagement workspace. The existing JSON
  artifacts and transcripts are unchanged; SQLite is **not** the system of record.
- **Correlated:** events carry a span tree (`span_id`/`parent_id`) so the viewer
  can render a causal grouping (a tool call and the requests + finding it caused),
  not just a flat stream.

## Goals

- One append-only `events` table in `<workspace>/audit.db`, written at the
  existing choke points.
- A read-only viewer subcommand `aipentest log` with flat and tree rendering and
  filters.
- Secret-safe: every stored field passes through the existing redaction
  (`llm.Redact` / `redactURL`) — no API keys, no raw cookie/bearer values, no
  response bodies.
- Best-effort: an audit-write failure logs a warning and is swallowed — logging
  never breaks the engagement.

## Non-goals (v1)

- Replacing the JSON artifacts / transcripts (they stay).
- A cross-engagement / global database (v1 is per-workspace).
- Shipping the log anywhere, a live TUI, or provider-bound audit data.
- Logging full LLM chat prompts/completions (noisy; the transcript already holds
  them) — v1 logs the *tool calls*, not the raw chat turns.

## Anti-goals

- Never store a secret value (API key, raw `Cookie`/`Authorization`/`Set-Cookie`
  value, response body) — the log is a trace, not an evidence dump.
- Never let an audit error change engagement behavior or control flow.

## Constraints

- Reuse **`modernc.org/sqlite` v1.59.0** (already a dependency, pure-Go/cgo-free,
  used by `internal/kb`) via `database/sql`. Go **1.25**; no new dependencies.
- `audit.db` lives in the workspace dir; created on first event.
- The `audit` package is a **leaf**: it must not import `httpengine`/`agent`/
  `cmd` (would cycle). Each instrumented package holds an `audit.Sink` interface
  value (nil ⇒ no-op) and calls it with primitives.

## Approaches considered

- **A vs B (scope):** full operational trail vs. target-facing only — **A**, since
  the point is tracing a complicated flow, which needs the LLM-decision / phase /
  budget context.
- **Flat vs correlated:** **correlated** — a span tree is the difference between a
  list and a trail you can follow.
- **Additive vs system-of-record:** **additive** — lowest risk, no migration of
  existing storage.
- **Correlation threading — ctx vs ambient (the main implementation fork):**
  carry the current span in `context.Context`. This requires the HTTP engine to
  see ctx, but `Engine.Do`/`DoAnonymous` currently take no ctx.
  - **Chosen: thread `ctx`.** Add `ctx context.Context` as the first parameter of
    `Engine.Do`/`DoAnonymous`; callers (checks, agent `http_request`, recon)
    already have a ctx in scope and pass it. The engine reads the span from ctx
    and logs each request under it. This also closes the whole-branch-review
    residual "ctx discarded (I)". Cost: a wide but mechanical signature change
    across all `eng.Do*` call sites.
  - **Rejected: ambient span** (a mutable `currentSpan` on the engine set by
    callers) — lighter but fragile under nesting/concurrency; wrong for a trace
    whose value is correctness.

## Schema (v1)

```sql
CREATE TABLE events (
  seq        INTEGER PRIMARY KEY AUTOINCREMENT,
  ts         TEXT    NOT NULL,   -- RFC3339 UTC
  phase      TEXT    NOT NULL,   -- discover | execute | verify | approve | report
  kind       TEXT    NOT NULL,   -- phase | http | tool_call | tool_result | finding | gate | warning | error
  span_id    TEXT    NOT NULL,   -- this event's span (grouping key)
  parent_id  TEXT,               -- parent span; NULL for a phase root span
  target     TEXT,               -- redacted URL / host / endpoint
  summary    TEXT    NOT NULL,   -- redacted one-line description
  detail     TEXT,               -- redacted JSON (method, status, params, class, …)
  outcome    TEXT,               -- ok | blocked | error | hit | miss | approved | rejected | …
  reqs_used  INTEGER             -- shared request-budget counter after this event
);
CREATE INDEX idx_events_phase ON events(phase);
CREATE INDEX idx_events_span  ON events(span_id);
```

## Event kinds & where emitted (choke points)

| kind | emitted at | detail captured (redacted) |
|------|------------|----------------------------|
| `phase` | the phase runners (`cmd/aipentest/phases.go`) — start/complete; opens a **root span** per phase | phase name, outcome, reqs_used |
| `http` | `httpengine.Engine.Do`/`DoAnonymous` | method, redacted URL, status, scope decision (allowed/blocked), bytes, reqs_used |
| `tool_call` / `tool_result` | `agent.dispatch` — opens a **child span** per tool call so its HTTP requests nest under it | tool name, redacted args; result summary, outcome |
| `finding` | `finding.Store.Add` (via a Sink hook) | class, severity, redacted endpoint, unverified/active |
| `gate` | plan approve/reject (`approve` phase + `verifier.ReviewPlan`) | item id, class, decision |
| `warning` / `error` | the existing redacted `WARNING:` sites | message |

Deterministic sweeps (posture/stack) open a child span per check run so their
requests + findings nest under the check.

## Correlation model

- `audit.WithSpan(ctx, spanID)` stores the current span on the context;
  `audit.SpanFrom(ctx)` reads it.
- A phase runner opens a root span (`parent_id = NULL`), puts it on ctx.
- `agent.dispatch` opens a child span per tool call (parent = phase span) and runs
  the tool with that ctx; HTTP requests the tool makes log under the tool span.
- A native-check sweep opens a child span per check (parent = phase span).
- The viewer groups by `span_id`/`parent_id` to render the tree, or orders by
  `seq` for the flat timeline.

## The viewer

New subcommand: `aipentest log -workspace <dir>` (read-only on `audit.db`).
- `--flat` (default): chronological `seq` timeline.
- `--tree`: grouped by span (phase ▸ tool_call ▸ http/finding).
- Filters: `--phase`, `--kind`, `--since <ts>`, `--grep <substr>`.
- `--json`: raw rows for scripting.

Flat example:
```
12:03:03 execute tool_call run_sqli(/rest/user/login)
12:03:04 execute http     POST /rest/user/login 200 (budget 182 left)
12:03:05 execute finding  sqli High /rest/user/login  ✓ native-verified
```
Tree example:
```
execute
└─ tool_call run_sqli(/rest/user/login)
   ├─ http POST /rest/user/login 200
   └─ finding sqli (High) ✓
```

## Redaction

Every `target`/`summary`/`detail` value is passed through the existing
provider-path redaction (`llm.Redact`, and `redactURL` for URLs) before insert.
The `http` detail records method/status/sizes — never request/response bodies or
`Authorization`/`Cookie`/`Set-Cookie` values.

## Lifecycle & wiring

- `audit.Open(path) (*Log, error)` opens/creates `audit.db` (mirrors
  `kb.Open`). `Log` implements the `Sink` interfaces the choke-point packages
  declare. A nil `Sink` is a no-op, so the log is strictly optional.
- The `Log` is opened in the run/phase entrypoint (like the workspace), injected
  into the engine, the agent, and the check runners, and closed on exit.
- Config: `audit_log: true|false` (default **true**; off reverts to today's
  behavior with no `audit.db`).

## Builder-review resolutions (settled calls)

A builder reviewed this doc; these resolve its questions (one — ctx cancellation
— is for the author/user, flagged below).

- **RA1 — ctx threading is ONE mechanical task.** Add `ctx` to `Engine.Do`/
  `DoAnonymous` and thread it through every check signature that lacks it
  (`CompareAccess`, `CheckUnauthenticatedAccess`, `CheckSQLi`,
  `CheckReflectedXSS`, `CheckTakeover`, `fetch`, `soft404`, `postureProbe`,
  recon's `probe`/`probeHost`), and use the already-present `_ context.Context` on
  the posture/stack `Run` funcs. The build stays green; a half-threaded ctx (some
  `http` events under a missing/wrong span) is not acceptable.
- **RA2 — span + phase travel together on ctx.** ctx carries
  `audit.Span{ID, ParentID, Phase}`; the engine reads it for `http` events. Phase
  is thus known at the engine without a separate lookup. `reqs_used` is filled from
  `eng.RequestsUsed()` on `http` events and is best-effort (NULL) on
  `tool_call`/`finding`/`gate` events.
- **RA3 — redaction + ALLOWLIST, not redact-after.** Promote a `RedactURL`
  (strip query/fragment/userinfo, then `llm.Redact`) into `internal/llm` (a leaf)
  so `audit` and others can share it. The log **allowlists** what it stores: `http`
  = method + `RedactURL(url)` + status + byte sizes (never headers or body);
  `tool_call` = tool name + a per-tool allowlisted key param (e.g. target/param),
  never the raw args map (which can hold headers/body). `llm.Redact` alone does
  NOT strip unkeyed query tokens, which is why URLs go through `RedactURL`.
- **RA4 — failure is inert.** The Sink serializes writes (`SetMaxOpenConns(1)` +
  a mutex), and every write is wrapped so a returned error OR a panic is
  swallowed-with-warning — never propagated. `audit.Open` is **eager** (creates
  `audit.db` + schema at run start); on open failure the run continues with a
  **nil Sink** and a warning. (Drop the "created on first event" phrasing.)
- **RA5 — findings via one Store hook; v1 warning/error coverage is bounded.**
  `finding.Store` gains an optional Sink hook (the `audit.Sink` interface, declared
  in the leaf `audit` package; `finding` imports `audit`, never the reverse) so all
  6 `store.Add` callers log uniformly from
  one place. `gate` events come from the approve phase + `verifier.ReviewPlan`.
  `warning`/`error` in v1 cover the phase-runner-level `WARNING:` sites only; a
  full sweep of every `log.Printf` is deferred to v1.1.
- **RA6 — spans.** Span IDs are short random hex. `agent.dispatch` opens a fresh
  child span per tool call (never reused across calls); each native-check sweep
  opens a child span per check run. Concurrency is handled by ctx (no ambient
  state). Static recon and browser recon run under `phase = "discover"`.
- **RA7 — config + viewer.** `audit_log bool` (default **true**, reversible to
  today's behavior). A resumed/separate phase (e.g. `approve`) reopens the same
  `audit.db` in append mode. `aipentest log -workspace <dir>` opens `audit.db`
  **read-only** (works against a still-running engagement).

### RA-cancellation — DECIDED: span-only

The engine does **NOT** honor ctx cancellation in v1. `ctx` carries the span only;
request construction is unchanged, so this feature is purely observational (no
runtime-behavior change). Honoring cancellation (`http.NewRequestWithContext`,
closing residual "ctx discarded (I)") is a separate v1.1 follow-up.

## What's left to the builder

- Span-id scheme (short random hex vs. `seq`-derived).
- Whether `finding.Store` takes the Sink directly or the phase runner logs
  findings after `store.Add` (avoid a store→audit import edge; prefer the runner).
- WAL vs. default journal (single writer; default is fine).
- Exact viewer column widths / tree glyphs.
- The precise `Sink` interface split per package (one small interface each,
  satisfied by `*audit.Log`).
