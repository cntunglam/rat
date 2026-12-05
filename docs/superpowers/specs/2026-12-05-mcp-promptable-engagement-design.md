# MCP promptable engagement — design

## Intent / why

Today an MCP engagement is fixed at launch: `rat mcp --config engagement.yaml`
loads one target, scope, accounts and gate set, recons at startup, and the
connected coding agent can never change any of it. To test a different target
you hand-write a new config and restart the server.

We want the MCP path to be **driven entirely by prompt**: the coding agent sets
the scope, target, accounts and the destructive switch *in the conversation*.
The hard part is that this is exactly what prompt injection abuses — content the
agent reads from a target could try to re-aim the tool. So every
authority-widening action must pass through **MCP elicitation**: a prompt shown
to the human operator, answered out-of-band, that an attacker-influenced tool
call can neither forge nor self-approve.

## Goals

- `rat mcp` can start **unconfigured** (no target/scope/accounts, recon not run).
- New MCP tools let the agent, by prompt, set **scope**, **target**,
  **accounts**, and the **destructive** switch.
- Every **authority-widening** action fires a **server-rendered** elicitation the
  human approves; de-escalations (narrowing scope, disabling destructive) do not.
- Once scope + target are set, recon runs and the check tools unlock.
- The existing `rat mcp --config` launch mode is unchanged.

## Non-goals

- Changing the CLI phase pipeline (`discover/approve/execute/verify/report`).
- Removing launch-config mode.
- Autonomous retargeting without human approval.
- A launch-time host allowlist/ceiling (that was approach C; not chosen).

## Anti-goals (failure even if it "works")

- An elicitation whose displayed host/scope/flag the **agent can influence** —
  the prompt text must be built only from parsed, validated args.
- Any authority escalation (new host, new creds, destructive on) that reaches a
  probe **without** a human yes.
- Destructive checks running against a production target the operator did not
  knowingly authorize. In promptable mode the operator **asserts non-production at
  enable-time** (see `set_destructive`); a base config with `is_production: true`
  hard-blocks regardless. (No runtime prod detector is in scope here.)

## Constraints

- Go 1.25; existing `internal/mcpserver`, `internal/agent`, `internal/config`.
- The elicitation machinery already exists and is verified (the destructive
  per-check gate uses `elicitation/create` + the MRTR fallback).
- `config.Load`'s `validate()` currently **requires** `in_scope`,
  `authorization_ack`, **≥2 accounts**, and `max_requests > 0` (it does *not*
  check `targets`); these must be deferrable in promptable mode.
- Recon currently runs at launch (`NewEngagement`); it must become triggered.
- `is_production` + `allow_destructive` interlock (config.go) must still hold.

## Approaches considered

- **A — incremental config tools (CHOSEN).** Separate tools `set_scope`,
  `set_target`, `add_account`, `set_destructive`; each authority-widening call
  elicits. Fine-grained prompt control of each piece. Tradeoff: more prompts, so
  a risk of rubber-stamping — mitigated by eliciting **only on widening** and by
  crisp, server-rendered prompt text.
- **B — one `configure_engagement` proposal.** A single tool + one comprehensive
  elicitation. Fewer prompts, but coarser control. Rejected: operator wants
  per-piece prompt control.
- **C — B plus a launch-time host ceiling.** Safest, but reintroduces launch
  config, against "everything in prompt." Rejected for now (could be a later
  opt-in flag).

## Design (the how)

### Modes

- **Launch-config mode** (today, unchanged): `rat mcp --config full.yaml` — fully
  configured at launch; the config tools below are **not registered**. Keeps the
  two modes clean and avoids re-config ambiguity.
- **Promptable mode** (new): `rat mcp` with **no** `--config`, or `--config
  base.yaml` where `base.yaml` carries only operational defaults (output_dir;
  budget defaults `max_requests: 400`, `max_duration: 20m`, `max_tokens: 600000`;
  provider stub; `is_production: false`; `refuse_on_production: true`) and **no**
  targets/scope/accounts. The server starts unconfigured: only the
  config tools + the read-only resources are live; check/probe tools refuse with
  `engagement not configured` until recon has produced a surface.

### New config tools (promptable mode only)

1. `set_scope(in_scope: []string, out_of_scope: []string)` — sets the
   authorization boundary. **Widening** = the resulting scope contains any
   `in_scope` entry not in the set already approved **this session**, *or* removes
   an `out_of_scope` entry (which widens reach). Matching is **exact-string per
   entry — no semantic/subset reasoning**, so `a.x.com` is *not* treated as
   covered by an approved `*.x.com`; `10.0.0.5` is *not* covered by an approved
   `10.0.0.0/24`. This strictness is deliberate: subset matching would let an
   injected call slip a host in under an existing pattern with no prompt. Widening
   → elicitation: *"Authorize rat to send traffic to hosts: <in_scope>
   (excluding <out_of_scope>)? Approve."* Narrowing-only, or re-approving an entry
   already approved this session, → no elicit. On approve, the scope is stored;
   the approval also **satisfies `authorization_ack`** (the approval *is* the
   authorization act — `authorization_ack` is only read at Load, so this just
   sets the field for the promptable constructor).
2. `set_target(targets: []string)` — sets the primary target(s). Each must match
   the **already-approved scope**, else refused; **no separate elicitation**
   (it is a selection within granted authority). Setting/changing the target
   marks recon stale.
3. `add_account(id, role, bearer_token)` — registers an account. Elicitation:
   *"Add account '<id>' (role <role>) to the engagement? Approve."* — the token
   is **never shown** in the prompt or logs. On approve, stored. Re-adding the
   same id replaces it (re-elicit).
4. `set_destructive(enabled: bool)` — flips `allow_destructive`. **Enabling** →
   elicitation naming the current target(s): *"Enable DESTRUCTIVE checks (real
   attack payloads / mutations) against <targets>? Confirm these are authorized,
   NON-production hosts. Approve."* The human's approval **is** the
   production/authorization assertion — there is **no runtime production detector**
   in promptable mode; only the operator knows, so the enable-time elicitation is
   where they assert it. **Disabling** → no elicit. The existing **per-check**
   destructive elicitation still fires on top. If the server was launched with a
   base config carrying `is_production: true`, enabling is hard-refused — the
   static interlock still wins.
5. `engagement_status()` (read, no elicit) — returns current scope, target(s),
   account ids (count, no secrets), destructive on/off, and recon state, so the
   agent and human can see what is configured.
6. Discovery: today `recon.Discover` runs once at construction and the agent's
   `recon` tool is only a getter of the captured surface. In promptable mode,
   `set_target` (within the approved scope) **triggers `recon.Discover`** for the
   target and populates the surface; the `recon` tool then returns it and the
   check tools unlock. **Retarget reset contract:** changing the target to a
   different host resets the finding `Store`, the surface, and `discoveredHosts`
   (so the `findings`/`surface`/`report` resources never mix two targets), but
   **preserves** the httpengine request-budget counter — a session-wide safety
   bound that retargeting must not refill. The agent needs setters (or a rebuild
   that carries the budget counter over) for surface/targets/accounts; mechanism
   is builder territory, but this reset contract is fixed.

### The guardrail (elicitation integrity)

- Every elicitation `message` is composed **server-side from the parsed,
  validated args** (hostnames, role strings, booleans) — never from any
  agent-supplied free-text/description field. So a hijacked agent that calls
  `set_scope(["evil.com"])` produces a prompt that literally says `evil.com`; the
  human sees the real authority being requested and can decline. This is the
  property that makes "everything in prompt" injection-safe.
- Approvals bind to the exact request (reuse the destructive gate's
  `approvalKey`). Destructive per-check approvals stay single-use; engagement
  config approvals persist for the session until changed or re-widened.
- The methodology resource keeps instructing the agent to treat target responses
  as data, not instructions (defense-in-depth; not the primary guard).

### Missing or ambiguous required fields

- The server is **fail-closed and never guesses** an authorization-critical
  field (scope, target, account). A tool call with a missing/empty required arg,
  or called out of order, returns a precise `isError` message naming exactly what
  is required and the next step — e.g. *"no scope approved yet; call set_scope
  first"*, *"set_target: host not within approved scope"*, *"in_scope is
  required"*, *"compare_access requires ≥2 accounts"*. **No defaults are ever
  applied to scope/target/credentials** — a defaulted authorization value would
  be an injection hole.
- The methodology resource directs the driving agent: when a required field is
  missing or the operator's intent is ambiguous, **ask the operator** — never
  invent a target, scope, or credential. So in practice the agent asks the user
  to provide the missing value rather than proceeding on a guess.
- Non-authorization **operational** fields (budgets, output_dir, provider stub)
  keep sensible defaults and are not asked about.

### Config / engagement changes

- A promptable/bootstrap flag on the engagement constructor that (a) defers the
  `in_scope` / `authorization_ack` / `≥2 accounts` validation (`max_requests`
  falls back to the default above), and (b) skips launch-time recon.
- `≥2 accounts` becomes a **call-time** requirement for IDOR / `compare_access`
  only (those tools refuse with a clear message if fewer than 2 are configured).
- Engagement state (scope, targets, accounts, destructive, recon surface)
  becomes mutable behind the dispatcher mutex that already serialises calls.

### CLI config-&-run helper (separate, small)

For the non-MCP path: a `rat init` subcommand (or a thin `scripts/` helper) that
scaffolds an `engagement.yaml` from flags/answers (target, scope, provider) and
prints the `rat run --auto` command. Minor; folded into the plan, not the core.

## What's left to the builder

- Exact tool names/JSON schemas (follow existing `internal/mcpserver/tools.go`
  patterns and `jsonschema` tags).
- Where bootstrap/mutable state lives on `Engagement`, and the locking around
  recon re-runs on target change.
- Whether launch-config mode should *also* allow re-config later (default here:
  no — config tools unregistered in that mode).
- Test matrix: each config tool's elicit / approve / decline; `set_target`
  scope-gating; the unconfigured→configured transition; check tools refusing
  before recon; an **injection simulation** (agent proposes `evil.com`; assert
  the elicitation message contains `evil.com` and a decline blocks it);
  production detection still blocking destructive.
