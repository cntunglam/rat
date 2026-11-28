# Passive Security-Posture Pack — Design

**Status:** draft for review
**Date:** 2026-11-29
**Related:** builds on the `internal/checks` native-check pattern (stack checks),
the discover→approve→execute→report engagement flow, and the Juice Shop eval
harness (`eval/juiceshop/`). Backlog origin: "Passive security-posture pack
(highest value-per-effort) — A02/A05/A07".

## Intent & why

Add a family of **passive security-posture checks** that evaluate the
configuration hygiene a target already reveals in its HTTP responses — security
headers, cookie flags, and CORS policy — and record them as verified findings
through the normal engagement flow. This is the highest value-per-effort coverage
we can add: the evidence is a byproduct of a single benign GET, there are no
attack payloads, and it fills the visible OWASP **A05 Security Misconfiguration**
gap (plus parts of **A02** transport/crypto and **A07** session), which the Juice
Shop answer key (`/api/Challenges`) counts as its own category.

## Goals

- Detect and report, per in-scope host, with native-verified evidence:
  - **Security headers** — missing/weak `Content-Security-Policy`,
    `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`,
    `Referrer-Policy`, `Permissions-Policy`.
  - **Cookie flags** — session cookies lacking `Secure`, `HttpOnly`, or a safe
    `SameSite`, graded on both the anonymous and an **authenticated** response
    (so post-login session cookies are covered).
  - **CORS** — `Access-Control-Allow-Origin: *`, or reflecting an arbitrary
    `Origin`, especially with `Access-Control-Allow-Credentials: true`.
- Run on the **same rails as every other check**: proposed in discover, gated,
  executed in execute, rendered in the two-tier report.
- **One finding per distinct misconfiguration** (precise class + severity), so
  findings are actionable and score cleanly against individual OWASP items.
- Be **non-destructive** and model-independent.

## Non-goals (v1)

- **TLS-version / cipher inspection** and **HTTP→HTTPS redirect** — deferred
  (need transport-level probing beyond reading one response). *(v1.1.)*
- **Verbose-error / stack-trace disclosure** — deferred (needs deliberately
  triggering an error). *(v1.1.)*
- **Automated scoring against `/api/Challenges`** — a separate eval-harness
  feature, not part of the check family. Tracked as a follow-up.
- Any **remediation**, exploitation, or state change.

## Anti-goals

- No posture check ever sends an attack payload, mutates state, or performs more
  than a benign GET (the CORS check adds only a forged `Origin` **request**
  header). A posture check that needs to change anything to prove its point is
  out of scope by definition.
- No model-asserted posture findings: every finding is produced by the
  deterministic check from a real captured response (`Unverified=false`).

## Constraints

- Reuse the `internal/checks` `StackCheck` registry pattern
  (`{ID, Class, Severity, Run}`), the `plan.Item` proposal shape, and
  `finding.Finding`/`Evidence`. No new subsystem.
- Each check issues **one** non-destructive GET through `httpengine` (so scope,
  budget, and evidence capture all apply); CORS adds a forged `Origin` header.
- Go 1.25; no new dependencies.
- Findings carry real captured request/response evidence, redacted on the
  provider path like all other evidence.

## Approaches considered

1. **Evaluate-in-discover** (grade the already-captured `recon.Signals` and emit
   findings directly). Cheapest, but sits outside the propose→approve→execute
   path every other check uses — inconsistent evidence/report handling.
   **Rejected.**
2. **Gated native checks in execute (chosen).** Proposed deterministically per
   host, approved via `--all-safe` (all non-mutating), executed as native checks,
   recorded as verified findings. One uniform path; the per-host GET is trivially
   cheap. **Chosen** — keeps posture on the same rails as stack/DOM-XSS checks.

**Granularity (decided): hybrid.** Group the *probing* by family (one GET grades
all of a family's controls), but **emit one finding per distinct
misconfiguration** so severity and scoring stay precise. This requires extending
the check contract to return **multiple** findings rather than a single
`(hit, evidence)`.

**Execution model: deterministic (CONFIRMED).** Stack checks today are
*model-invoked* in execute (the agent must call `run_stack_check`), which the
Juice Shop eval showed is driver-fragile (a weak model proposes/executes nothing).
Posture checks are purely mechanical, so v1 **executes every approved posture item
deterministically** at execute time — no dependence on the model calling a tool.
(A model-invoked tool could be added later for parity, but determinism is the
point of a posture sweep.)

**Cookie coverage: anonymous + authenticated (CONFIRMED).** The `cookie-security`
check issues **two** probes: the anonymous response, and an **authenticated**
response using the engagement's primary account (bearer/cookies) or the
browser-captured session. It grades `Set-Cookie` on both so session cookies set
only post-login are covered. With no account/session configured, the
authenticated probe is N/A. **Caveat:** an app that keeps its session in a
non-cookie store (e.g. Juice Shop's JWT in localStorage) sets no session cookie
and so yields no cookie findings even authenticated — the capability targets
cookie-session apps generally, not that specific target.

## The checks (v1)

Grouped by family (CheckID), each a single GET; **bold** = the per-control
findings a run can emit.

| CheckID | Probe | Per-control findings (Class) | Severity |
|---|---|---|---|
| `security-headers` | GET `/`, read response headers | **`missing-csp`**, **`missing-hsts`** (HTTPS only), **`missing-x-frame-options`**, **`missing-x-content-type-options`**, **`missing-referrer-policy`**, **`weak-permissions-policy`** | CSP/XFO/XCTO = Medium; HSTS = Medium; Referrer/Permissions = Low |
| `cookie-security` | GET `/`, read `Set-Cookie` | **`cookie-no-httponly`**, **`cookie-no-secure`** (HTTPS), **`cookie-no-samesite`** — per session-ish cookie | HttpOnly on a session cookie = High; Secure = High (HTTPS); SameSite = Medium |
| `cors` | GET `/` with `Origin: https://evil.example` | **`cors-wildcard`** (`ACAO:*`), **`cors-origin-reflected`** (echoes our Origin) | Wildcard = Medium; reflected = Medium, escalated to High when `ACAC:true` (see resolution R7) |

Severities are starting values to confirm during review.

Notes:
- **HTTPS-only controls** (HSTS, cookie `Secure`) are **N/A over plain HTTP** and
  recorded as not-applicable, not as findings (avoids false positives on local
  HTTP targets like Juice Shop).
- "Session-ish cookie" = a cookie whose name matches a small set
  (`session`, `sid`, `jwt`, `token`, `auth`, `connect.sid`, …) or that the server
  marks; non-session cookies (analytics) don't raise cookie-flag findings in v1.

## Contract extension

`StackCheck.Run` returns a single `(hit bool, ev Evidence, err error)`. Posture
checks need to emit several findings from one probe. Minimal extension:

- Add an optional multi-finding result to the check contract (e.g. a sibling
  `RunMulti(ctx, eng, target) ([]finding.Finding, error)` or have `Run` return a
  slice), without breaking existing single-result stack checks. The builder picks
  the least invasive shape that keeps the stack checks unchanged.

## Flow integration

- **Discover:** `postureCheckProposals(targets, pol)` emits one proposed,
  non-mutating `plan.Item` per CheckID per in-scope host (universal — not
  tech-gated, unlike stack checks). Reuses `checks.ProposedItem`-style
  construction.
- **Approve:** all posture items are `Mutating:false`, so `approve --all-safe`
  (and the default-safe model gate) clear them. The CORS probe's forged `Origin`
  is a **request header on a GET** — non-destructive — so it is correctly
  non-mutating and auto-safe; flagged here for the safety reviewer.
- **Execute:** deterministically run each approved posture item's check; record
  one native-verified finding per detected misconfiguration (`Unverified=false`),
  with the captured request/response as evidence.
- **Report:** posture findings flow into the existing two-tier report unchanged.

## Safety

- Only benign GETs; the single "active" element is a forged `Origin` request
  header (reads the response, changes nothing). No payloads, no writes, no new
  egress beyond the in-scope target the engine already gates.
- Budget: each check is one request, charged through the shared engine counter.
- Evidence redaction uses the existing provider-path redaction.

## Builder-review resolutions (settled calls)

A fresh builder reviewed this doc; these resolve its questions (one — the
execution model — is still **for the author/user to confirm**, flagged below).

- **R1 — item class vs finding class.** The proposed `plan.Item.Class` is the
  **family label** = the CheckID (`security-headers`, `cookie-security`, `cors`).
  The gate matches `(Class, Target, CheckID)` unchanged. Emitted findings carry
  the **fine** classes (`missing-csp`, …). No taxonomy registration is needed:
  report tiering keys off `Active`/`Unverified`/`Verification`, not a fixed class
  list, and posture findings are recorded directly (not via the model
  `record_finding` enum).
- **R2 — store dedupe (`Class|Endpoint`, first-wins).** Header and CORS findings
  already differ by class, so they don't collide. **Per-cookie** findings share a
  class, so the finding's `Endpoint` encodes the cookie name (e.g.
  `/ (cookie: sid)`) to keep the dedupe key unique. **No store change.**
- **R3 — execution wiring.** The deterministic posture sweep runs in
  `runExecute` **after** the agent loop (so budget the agent spent is already
  accounted), iterates the plan's **`StatusApproved` posture items** (re-checking
  status itself — the agent `stackGate` is not in play), issues each check's GET
  through the engine (shared budget; a budget-exhausted or transport failure skips
  that check with a logged note, never a crash), and records findings **directly**
  like `recordStackFinding` — not through the `verifier.Verifier`.
- **R4 — flags.** Posture findings set `Active:true, Unverified:false` → the
  verified/proven report tier. "Passive" describes the technique (no attack
  traffic), not the `Active` flag.
- **R5 — target/redirects/auth.** Each check uses the **anonymous** engine path
  (`DoAnonymous`, as stack checks do), probes the configured target root, follows
  redirects, and grades only a **successful content (2xx) response**; a
  non-2xx/redirect-loop/non-HTML result is **not-applicable** (skipped, R6).
  Cookie checks grade **both** the anonymous and an authenticated response (see
  the execution-model section). **Residual limitation:** an app with a non-cookie
  session (e.g. Juice Shop's JWT in localStorage) still yields no cookie findings —
  there is no session cookie to grade.
- **R6 — "not applicable".** N/A means **omit the finding** (optional debug log);
  there is no N/A finding shape and **no report change**.
- **R7 — CORS.** Drop the standalone `cors-credentials` class. `ACAC:true`
  **escalates the `cors-origin-reflected` finding to High**; it does **not**
  escalate `cors-wildcard` (browsers reject `ACAO:*` + credentials, so it is not
  exploitable).

## What's left to the builder

- The least-invasive contract extension for multi-finding checks (keeping stack
  checks unchanged).
- Exact header-presence/weakness predicates (e.g. what counts as a "weak" CSP in
  v1 — presence vs. `unsafe-inline` analysis; v1 may check **presence only** and
  defer directive analysis).
- The session-cookie name set and the CORS test-origin constant.
- Deterministic-execute wiring in the execute phase next to the existing native
  checks.
