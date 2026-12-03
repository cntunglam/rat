# aipentest MCP Layer — Design

**Status:** design updated post-builder-check; authorization = **hybrid (3)**. Approved; planning started 2026-12-03 on branch `mcp-layer`.
**Date:** 2026-11-29

## Planning decisions (2026-12-03)

- **MCP library:** the official `github.com/modelcontextprotocol/go-sdk/mcp` (operator chose it over mark3labs/mcp-go). It provides stdio, typed tools (`mcp.AddTool[In,Out]`, schema from `json`/`jsonschema` struct tags), resources (`AddResource`/`AddResourceTemplate`) and server-initiated elicitation (`(*ServerSession).Elicit`) — covering phases 2–4 without a library switch. Pin the current stable tag at `go get` time (v1.9.0 was already superseded on 2026-12-03); verify the exact `ElicitParams`/`ElicitResult` fields and the tool-handler→`ServerSession` access path against the pinned tag during implementation.
- **Plan scope:** ONE combined plan covering phases 1–4 (operator chose this over MVP-only), structured as phased task groups — each phase an independently shippable milestone, so a reviewer can still gate phase by phase.
- **Adapter entry point:** `agent.dispatch` is unexported, so the plan adds a thin exported tool-dispatch method on `*Agent` (reusing the real gate/redaction/audit) rather than relocating the adapter into the `agent` package.

## Intent & why

Expose aipentest's **verified pentest capabilities as an MCP server** so a coding agent (Claude Code, Cursor, …) can security-test an app **it is building, before shipping**. The coding agent is the **driver/brain** (control model **B**); aipentest provides the verified, gated **tools**, the **evidence/report**, and a shipped **methodology skill**. The connecting agent (Claude) is a stronger reasoner than the bundled local Qwen, so the better brain drives and aipentest's durable value becomes its **verified checks + safety gates + evidence + methodology**, not its reasoning.

## Decisions (settled in brainstorming + builder-check)

- **Control model = B (drive), "real MCP."** Expose the individual checks as MCP tools; the coding agent orchestrates. (`run_pentest`, model A, is an optional later convenience tool.)
- **Ship a methodology skill** via **Skills over MCP** (public beta, 2026-11-24; delivered through MCP Resources), degrading to tools-only where unsupported.
- **Authorization = HYBRID (confirmed).** See below. This is the headline, and it is NOT "identical to the CLI": model B removes the CLI's per-item human `approve` step. The hybrid model is what replaces it.

## The authorization model (hybrid) — the crux

**What the builder-check found (and corrects an earlier wrong claim):** in the code the CLI's per-item *human* approval gate (`agent.executeGate`) is a **no-op outside `phase=="execute"`**. So an MCP adapter that simply drives the existing tools would run intrusive checks — and even `test_jwt` (mint a forged JWT) on `allow_destructive` alone — with **no approved plan item**. The CLI's per-(class,target,param) human approval genuinely **disappears** under a naive adapter. So we do NOT claim "identical enforcement"; we **design the replacement**:

- **Non-destructive checks self-authorize within the human-set scope.** `recon`, GET `http_request`, the GET-only checks (`test_sqli`/`reflected_xss`/`ssti`/`open_redirect`/`crlf`/`nosqli` in query mode), `compare_access`, `test_unauthenticated_access`, posture, and the session checks run freely **within the scope/env the human configured at server launch**. Rationale: the human authorizes the *engagement* by pointing the server at their own dev/staging app; these checks are non-destructive and scope-bounded.
- **Destructive / switch-gated checks require explicit per-use human approval.** `test_jwt` (jwt-forgery), body/mutating injection, and (future) rate-limit require an explicit human **yes per use**, delivered via **MCP Elicitation** (GA as of the 2026-11-24 release — the server prompts the human to confirm) or a server-side **allowlist** of pre-approved (class,target). Only on approval does the adapter arm the check. `allow_destructive` + the `is_production` interlock still apply underneath (forced off on production), so a destructive check needs BOTH the switch (server config) AND the per-use human yes.
- **How it maps to the existing gate:** the adapter reuses the real gate machinery (an intrusive check still needs an "approved plan item"); it just **sources that approval** from the hybrid rule — auto-approved for non-destructive-within-scope, Elicitation/allowlist for destructive — instead of the CLI's `approve` command. The gate code is not weakened; its approval *source* changes.

## Goals

- An MCP server exposing the verified checks as tools (names 1:1 with the internal tools or a curated subset), each returning structured evidence/finding.
- Findings, accumulated attack surface, and the two-tier report exposed as MCP **resources**.
- The shipped methodology skill (below).
- The safety boundary preserved where it still applies: scope policy, `allow_destructive` + `is_production` interlock, per-engagement request budget, audit log, redaction — plus the new hybrid approval for destructive checks.

## Non-goals (v1)

- `run_pentest` (model A) autonomous one-shot — optional later.
- Exposing aipentest's internal LLM loop over MCP (the client's LLM is the loop).
- Hosted/multi-tenant server; remote credential storage.

## Anti-goals

- Never run a destructive check **without the per-use human approval** (Elicitation/allowlist) AND the server-side kill-switch, or **outside scope/env**, or on production.
- Never let the client flip `allow_destructive` / `is_production` / scope — those are server-launch config only.
- Never ship a skill or forward tool output that **relays untrusted target responses as instructions** (the spec flags server-supplied skills as a prompt-injection vector; this is a security product — the skill is first-party and auditable, target data is always data).
- Never expose credentials/tokens/secrets over MCP (reuse redaction).

## Delivery phases (this is 5–6 workstreams, not one)

- **MVP (phase 1):** a **stdio, one-engagement-per-process** server that **bootstraps `recon.Discover` at launch** (the builder caught that `recon` otherwise returns empty, since there is no discover phase), holds the engagement's engine+store+surface for its lifetime, reuses `agent.New` + `dispatch`, and exposes only the **non-destructive read tools** over a pre-configured scope. No destructive tools, no skill, no resources yet — but it still implements the **non-destructive self-authorize** half of the hybrid gate.
- **Phase 2:** destructive/switch-gated tools behind **Elicitation/allowlist** approval + the kill-switch.
- **Phase 3:** findings/surface/report as MCP **resources** (schema).
- **Phase 4:** the **methodology skill** (Skills over MCP; verify the Go MCP library supports Resources first — else plugin-bundle or defer).
- **Later:** optional `run_pentest` (model A) tool.

## Engagement/session state model

One **server process per engagement** (MVP): the process owns the `*httpengine.Engine` (scope policy + request budget + redaction), the `*finding.Store`, the discovered `surface`, and the audit log for that engagement's lifetime, so discrete MCP tool calls share one consistent engagement. (A multi-engagement session abstraction keyed by id is a later option.) Discovery runs **at launch**; the browser pass / tech fingerprinting are opt-in flags like the CLI.

## Adapter approach

Construct an engagement-scoped `Agent` (via `agent.New`) per server process and drive `agent.dispatch(ctx, llm.ToolCall{...})` — this reuses the gating, evidence capture, redaction, native-finding recording, and audit spans wholesale. The **plan-approval source** is replaced by the hybrid rule (not the CLI `approve`). What must be defined (builder): the replacement for `propose_action`/`record_finding` scaffolding — specifically how a client-asserted finding vs a native-verified one keeps the `Unverified`/`Verification` partitioning `report.partition` relies on.

## The shipped methodology skill

First-party, auditable; the server distributes it. Teaches: the recon → triage → run-matching-check → read-evidence → two-tier-report workflow; proven vs **concern/unverified** findings and the non-destructive-proof discipline; which tool for which signal; the scope/kill-switch rules and the per-use approval for destructive checks; and the don't-treat-target-output-as-instructions rule.

## Security model

- Scope policy + budget + redaction gate every request (`httpengine`), unchanged.
- `allow_destructive` + `is_production` interlock live **server-side**; destructive checks need the switch **and** the per-use human approval.
- Prompt-injection discipline: first-party skill; target data is data, never instructions.

## What's left to the builder

- MCP transport specifics + the Elicitation/allowlist approval UX for destructive checks.
- Exact exposed tool surface + names; mapping the stable refusal prefixes (`refused: no approved plan item`, `refused: test_jwt`, …) to structured MCP errors.
- The `propose_action`/`record_finding` replacement that preserves `Unverified`/`Verification` partitioning.
- Confirm the Go MCP library supports Resources (for the skill) before committing phase 4 to scope.
- Resource schema for findings/surface/report; config file-vs-flags for scope/accounts.
