# Injection Breadth (A03) — Design

**Status:** draft for review
**Date:** 2026-11-29
**Related:** extends the existing gated execute-phase native-check pattern
(`internal/checks` `CheckSQLi`/`CheckReflectedXSS`), the `propose_action` →
approve → execute → `record_finding` rails, `finding.Unverified`, and the
two-tier report. Backlog origin: "Injection breadth — A03 (beyond SQLi +
reflected XSS)".

## Intent & why

Broaden OWASP **A03 Injection** coverage. The 6 candidate types sit on a safety
spectrum, so v1 uses **two complementary modes**:

- **Active, native-verified checks** for types we can prove *non-destructively*
  with a benign canary: **SSTI, open-redirect, CRLF, NoSQL**.
- **Passive, AI+signal "injection-risk concerns"** (Unverified, manual-review,
  **no payload ever sent**) for types whose active proof is literal code
  execution / file disclosure: **command injection, XXE**. These are surfaced as
  review candidates, never as confirmed findings.

"Prove what's safe to prove; flag the rest for a human."

## Guardrail: the `allow_destructive` kill-switch (foundational — built first)

A single master guardrail governs every operation that could **destroy/modify
data** or **leak data off-scope (privacy)**.

- **Config:** `allow_destructive bool` (default **false**).
- **OFF (default):** only non-destructive, non-privacy-leaking ops run
  (read-only/idempotent checks, benign GET canaries, passive concerns). Any
  destructive/privacy-affecting op is **refused**, regardless of per-item
  approval or `policy.allow_mutations`.
- **ON:** destructive/privacy-affecting ops are **permitted** — for a
  dev/staging/local environment the operator declares disposable.
- **Production interlock:** `config.Load` rejects `allow_destructive: true`
  together with `is_production: true`. Destruction can never be enabled on prod.
- **Master gate:** it sits ABOVE scope/budget/approval (those still apply) and
  supersedes the finer `policy.allow_mutations` knob (switch OFF ⇒ mutations off
  regardless).

**Governs:** (1) data destruction/modification — any mutating
(POST/PUT/PATCH/DELETE) probe, body/field injection, driving a mutating form;
(2) privacy exposure — ops that can leak data/cookies off-scope.

### Mutating injection (supersedes the earlier "GET-only" framing)

Active injection checks target the endpoint's **real method and injection
location** (query param, form field, or JSON body). A **GET/idempotent** probe
is non-destructive and runs as today (auto-safe). A **non-GET/body** probe is
**destructive-capable and runs only when `allow_destructive` is ON** (else
refused — not merely un-approved). Mutating targets come from what we already
harvest: **browser-recon forms** (action/method/fields) and the **API spec**,
plus model proposals. This is the version that reaches the critical surface
(login/auth SQLi·NoSQL, SSTI in a submitted field), where injection bugs live.
(This supersedes BR4's "GET-only / drop the body variant" wording for the
mutating case; the GET operator-injection NoSQL variant is still the non-
destructive default.)

### Existing-feature remediation (part of the guardrail work)

The audit found no feature that destroys data today, and two to bring under the
switch:
- **Browser-recon WebSocket/preconnect scope-leak** (`KnownScopeLimitation`): a
  rendered in-scope page can open an off-scope connection carrying cookies — a
  privacy residual. Gate it on `allow_destructive` (the residual is acceptable
  only in a disposable env) and point the warning at the switch.
- **Mutating `http_request` path** (model-proposed + approved): consolidate it
  under the master switch — a mutating request requires `allow_destructive` ON in
  addition to its approved mutating plan item.

## Goals

- **Active checks** (each on the `CheckXxx(ctx, eng, url, param)` pattern:
  baseline + canary probe, conservative — a finding only on a clear signal, with
  input un-reflected so an echo is never a hit; GET-only, non-destructive,
  native-verified `Unverified=false`):
  - `CheckSSTI`, `CheckOpenRedirect`, `CheckCRLF`, `CheckNoSQLi`.
  - New classes registered in `propose_action`/`record_finding` and the execute
    gate: `ssti`, `open-redirect`, `crlf`, `nosql-injection`. Non-mutating ⇒
    `approve --all-safe` accepts them (like sqli/xss).
- **Passive concern surfacer:** produces **Unverified** findings
  (class `command-injection`, `xxe`) grounded in **concrete signals** +
  an LLM rationale + a confidence floor; sends **no injection payload**; the
  report presents them in the review tier labeled "candidate — manually verify,
  no active test performed."

## Non-goals (v1)

- **Active** exploitation of command injection or XXE (passive concern only).
- **SSRF** (the passive surfacer is built to extend to it later).
- OOB collaborator / callback infrastructure.
- Deepening the existing SQLi/XSS checks.

## Anti-goals

- No active check sends a destructive or state-changing payload — all are
  non-destructive canaries, GET-only, conservative.
- No concern is ever presented as a confirmed finding: concerns are always
  `Unverified`, grounded in a signal, and marked manual-review.
- **No model-opinion-only concern** — a concern must cite at least one concrete
  signal (param/endpoint/tech). The model writes the rationale, not the trigger.
- The dangerous classes (cmdi/XXE) never receive an active payload in v1.

## Constraints

- Reuse: the `CheckXxx` shape and its conservative un-reflection, `executeGate`
  (class is tool-derived, never a model arg), the `propose_action`/
  `record_finding` class vocabulary, `finding.Unverified`, and the two-tier
  report.
- Active checks are non-mutating (GET-based) and conservative (no finding on a
  noisy/ambiguous signal).
- Go 1.25; no new dependencies.

## Approaches considered

- **Active-prove everything** vs **passive-flag everything** vs **split by
  safety** — **split chosen**: active native checks where a benign canary proves
  it, passive concerns where active proof would mean executing code / reading
  files. This is the whole point of the design.
- **Passive concern producer (flag for the user): signal-gated vs
  model-proposed.** Recommendation: **signal-gated** — a deterministic signal
  extractor emits candidate `(endpoint, param, class, signal)` tuples; the LLM is
  handed those and writes the concern (rationale + confidence). A concern with no
  signal is impossible. This keeps the review tier from filling with model
  opinion (noisier `model-proposed` is rejected). See the handoff question.

## The active checks (canary + detection)

Each: fetch a baseline, inject the canary into `param`, detect the marker,
**un-reflect** the payload before comparing, finding only on a clear signal.

| Check / class | Canary | Hit signal |
|---|---|---|
| `CheckSSTI` / `ssti` | `${a*b}` and `{{a*b}}` with random `a,b` | the **product** `a*b` appears in the response AND the literal `a*b` expression does not (so a reflected payload echo is not a hit) |
| `CheckOpenRedirect` / `open-redirect` | a marker absolute URL (`https://<nonce>.aipentest.example/`) into redirect-ish params (`next,url,redirect,return,dest,to,continue,...`) | a **3xx** whose `Location` host == the marker host (or a meta/JS redirect to it); we never follow it |
| `CheckCRLF` / `crlf` | `%0d%0aX-Aipentest-CRLF: <nonce>` | the injected **response header** `X-Aipentest-CRLF: <nonce>` appears in the response *headers* (true header split — not a body echo) |
| `CheckNoSQLi` / `nosql-injection` | operator injection (`param[$ne]=`/`param[$gt]=`, or a JSON `{"$ne":null}` where the param is JSON) | **differential** like boolean-SQLi: baseline stable, the operator probe yields a stable, un-reflected response change consistent with a bypassed filter (conservative; noisy endpoints ⇒ no finding) |

## The passive concern surfacer

- A deterministic **signal extractor** over the harvested surface (recon +
  browser-recon endpoints/params + tech profiles) emits candidates:
  - **command-injection** signals: param names (`cmd,exec,command,ping,host,ip,
    domain,url,dns,file,path,exec,run,...`) and endpoint shapes (diagnostics,
    network tools, converters, exporters) that smell like they shell out.
  - **XXE** signals: endpoints that accept XML/SOAP (`Content-Type:
    application/xml|text/xml|soap+xml`, `.xml`/`?wsdl`, SOAP actions).
- The candidates (+ context) go to the LLM, which writes a concern per candidate
  with a **rationale** and **confidence**; a concern that cites no signal is
  dropped, and a configurable **confidence floor** drops weak ones.
- Output: `finding.Unverified=true`, class `command-injection`/`xxe`, evidence =
  the signal + rationale, severity tentative, with a report label:
  **"review candidate — no active test performed; manually verify."**
- The surfacer sends **no injection payload**. (It may reuse already-captured
  surface data; a benign `GET`/`OPTIONS` to confirm a content-type is allowed,
  but never an injection string.)
- Runs in **discover** (analysis over the surface), recording Unverified
  concerns like the existing passive observations.

## Report

- Active checks → the **verified** tier (native-verified, non-destructive proof).
- Concerns → the **review/Unverified** tier, each labeled a manual-review
  candidate with its grounding signal and the explicit "no payload sent" note.

## Safety

- Active: benign canaries only; GET-only; conservative detection; no state
  change; the dangerous classes get no active payload.
- Passive: zero injection traffic — analysis + at most a benign content-type
  probe.

## Builder-review resolutions (settled calls)

A builder reviewed this doc; these resolve its questions. All are settled
engineering calls (none need the author); two add scope, noted at the end.

- **BR1 — report tier (real gap, now fixed):** `report.partition` today sends any
  `!Active` finding to the main "reported" list, so a concern would sit next to
  verified findings. Fix: a concern is `Unverified=true, Active=false,
  Verification="concern"` (new sentinel), and `partition` gets a case routing
  `Verification=="concern"` to the **unresolved/review** tier (before the
  `!Active` case). The template labels those entries "review candidate — no
  active test performed; manually verify." The results-verifier skips concerns
  (they are not re-verified). Small report+template change — IN SCOPE.
- **BR2 — producer path:** the surfacer writes the concern `finding.Finding`
  **directly to the store via a deterministic Go path**, NOT the model's
  `record_finding` tool. Code sets class / signal / label / `Verification="concern"`
  / `Unverified=true`; the LLM supplies only the **rationale text** + a confidence
  score (used to gate, not stored). Signal + rationale live in `Evidence.Note`;
  no new `Finding` fields. "No signal ⇒ no concern" and the confidence floor are
  enforced in Go.
- **BR3 — classes / non-mutating:** add `ssti, open-redirect, crlf,
  nosql-injection` to `plan.readClasses` (+ `CanonClass` synonyms:
  `nosqli`→nosql-injection, `template-injection`→ssti, `http-response-splitting`→crlf,
  `open-redirection`→open-redirect), and register them in the `record_finding`/
  `propose_action` vocabulary, the discover/execute prompts, `toolDefsForPhase`,
  and the dispatch allowlist. `command-injection`/`xxe` are **concern-only**:
  NOT in `readClasses`, NOT proposable active tests (no execute tool exists), so
  the model cannot propose them as actions.
- **BR4 — active tools; NoSQL is GET-only:** each active check is its own tool
  (`test_ssti`, `test_open_redirect`, `test_crlf`, `test_nosqli`) with its own
  `executeGate(class, target, param)` (class tool-derived, never a model arg).
  **Drop the JSON-body NoSQL variant** (a POST body is mutating); v1 NoSQL =
  query-string operator injection (`param[$ne]=`, `param[$gt]=`), GET-only.
- **BR5 — open-redirect Location:** NO engine change. An off-scope marker URL
  (`https://<nonce>.aipentest.example/`) trips the engine's existing off-scope
  redirect refusal (`http.ErrUseLastResponse`), returning the 3xx with `Location`
  intact. Hit = the 3xx `Location` host equals the marker host (URL-parse +
  host-equality; resolve relative/protocol-relative against the request URL; a
  marker appearing only in an in-scope `Location`'s query is NOT a hit).
- **BR6 — CRLF:** match the injected response header case-insensitively
  (`X-Aipentest-Crlf: <nonce>`) in the response **headers** (the engine exposes
  the full header map); require it ABSENT from the baseline; a body echo is NOT a
  hit.
- **BR7 — SSTI:** pick random `a,b` so `a*b` is ≥5 digits and unlikely to occur
  naturally; hit = the **product** present in the probe response AND absent from
  the baseline AND the literal `a*b` expression absent (un-reflection); **either**
  `${}` or `{{}}` firing counts.
- **BR8 — NoSQL differential:** reuse `sqli.go`'s boolean-SQLi comparison helpers
  exactly (repeat-fetch stability, un-reflection, whitespace-collapse); a
  status-only change (200→400/500) is NOT a hit; conservative.
- **BR9 — surfacer location/signals:** a new **deterministic Go function** over
  `recon.Surface` + browser-recon endpoints/params + tech profiles, called in the
  discover pipeline **after recon** (not an agent tool). Signals from
  **already-captured data only** (no live probe in v1): param-name/endpoint-shape
  for cmdi; captured response content-type + endpoint shape (`.xml`/`?wsdl`/SOAP)
  for XXE.
- **BR10 — LLM call / floor:** a **separate constrained one-shot `llm.Provider`
  call** (batched over candidates), OUTSIDE the agent loop/budget. On provider
  failure, concerns are **dropped** (never emitted without a rationale). Output
  validation (cites a signal, confidence ≥ floor) in Go; the floor is a config
  value.
- **BR11 — config:** on by default; `injection_concerns bool` (default true) +
  a confidence-floor key; opt-out like `audit_log`.

**Scope added by the resolutions (for the author to note):** (a) a small
`report.partition` + template change for the concern tier (BR1); (b) the passive
surfacer makes its own bounded, batched LLM call in discover (BR2/BR10) — this is
the "AI" in "AI + tools", and it costs some tokens and depends on the provider,
degrading to "no concerns" if the provider is down.

## What's left to the builder

- Exact canary strings / detection regexes per active check (and the redirect-ish
  and NoSQL param sets).
- The command-injection / XXE **signal heuristic lists** and the confidence-floor
  value.
- Whether the surfacer uses a new `record_concern`-style path or reuses
  `record_finding` with `Unverified=true` + a concern marker (prefer the latter
  if it cleanly carries the "no active test" label).
- Exact report label wording for the review tier.
