# Backlog

Deferred ideas and known residuals, captured so they aren't lost. Not yet designed or scheduled.

## Features (ideas, not yet designed)

### Endpoint clustering & prioritization (scaling to large apps)
On a real app with thousands of routes, "crawl and check everything" does not scale (requests × params × accounts × checks explodes; LLM cost explodes). Needed:
- **Pattern collapsing:** templatize instance URLs into patterns (`/api/orders/1001`…`/9999` → `/api/orders/{id}`) and test once per pattern. We already templatize JS literals but NOT crawled instance URLs — a real gap, made more urgent by the anchor-endpoint recon fix (`847c27c`), which surfaces more raw endpoints.
- **Cluster + representative sampling** of look-alike endpoints (same path shape + param set).
- **Risk-based prioritization:** rank endpoints by signal (auth/admin/write-ish/param-bearing/state-changing) and spend the budget top-down; backs the LLM's "what to attack next" with deterministic ranking.
- Budget (`max_requests`/`max_duration`) and the discover→approve gate are the governors.
*(Raised 2026-11-28; user chose to figure out the approach later.)*

### Small page-crawler (non-API) for data collection
User idea: a lightweight crawler that walks all *pages* (HTML content, not API endpoints), collects data/content, and feeds it back into the pentest flow as context. Scope to be clarified (what data, how it feeds discover). *(Raised 2026-11-28.)*

### Browser-recon egress hardening (close the WebSocket/preconnect scope hole)
Browser-recon (Project 2) scope-gates HTTP/fetch/XHR via the CDP Fetch hijack, but **CDP Fetch cannot pause WebSocket (ws/wss) handshakes or `<link rel=preconnect>`**, and no Chrome flag disables them — so a rendered in-scope page could open one to an out-of-scope host (carrying cookies/origin). Shipped v1 as **opt-in with a runtime scope-leak warning** (operator decision), accepting the narrow residual. Proper fixes, in order of robustness:
- **Pinned scope-gating proxy (recommended):** launch Chrome through a small local forward proxy that allow/denies by host for ALL traffic (HTTP, HTTPS CONNECT, ws/wss, preconnect) — host-level gating, no TLS MITM needed; also the authoritative budget counter. This is how Burp/ZAP truly scope-gate a browser.
- **`--host-resolver-rules` DNS allowlist:** lighter launch-flag mitigation (off-scope hosts fail to resolve); blunt for CIDR/wildcard scope, doesn't help budget counting.
*(Raised 2026-11-28; Task 2 of browser-recon.)*

## OWASP coverage gaps (remaining + partial)

Mapped against OWASP Top 10 vs. what exists today, after the surface-driven detection work (2026-12-01):
- **A01** access-control: `compare_access` + the deterministic IDOR/BOLA driver (JWT-derived object URLs), missing-auth, and the unauthenticated-exposure sweep over privileged paths incl. `/ftp`.
- **A03** injection: SQLi (error-based) + login-bypass SQLi driver; reflected XSS + **DOM-XSS incl. the hash-routed fragment sink** (`#/search?q=`); SSTI, open-redirect, CRLF, NoSQL (GET active checks).
- **A05/A06** config/components: nuclei + stack checks + netscan + the exposure sweep.
- **A07** auth: JWT forgery-replay, session fixation/invalidation, and rate-limiting (login/reset/registration).
- **A02/A05** posture: security headers, cookie flags, CORS, **transport-security** (weak TLS version, missing HTTP→HTTPS redirect, cert validity window).
- **A08** integrity: **missing-SRI** (cross-origin `<script>`/`<link>` without Subresource Integrity); subdomain-takeover.
- **CSRF:** active switch-gated cross-origin replay proof on state-changing forms.
- **Secrets:** frontend + source scans.

Prioritised by value-per-effort. (Every deterministic check runs as a surface-driven floor before the agent loop, so the detection floor holds even when the LLM exhausts its request budget.)

### Passive security-posture pack — A02/A05/A07 (mostly shipped)
Shipped as deterministic gated native checks: **security headers** (HSTS/CSP/X-Frame-Options/X-Content-Type-Options/Referrer-Policy), **cookie flags** (`Secure`/`HttpOnly`/`SameSite`, anon + authenticated), **CORS misconfiguration** — with the v1.1 residuals listed under "posture pack" below.
- **TLS/transport (shipped 2026-12-02):** `transport-security` registered posture check — `weak-tls-version` (handshake ≤ TLS 1.1), `tls-cert-expired`/`tls-cert-not-yet-valid` (leaf validity window), and `missing-https-redirect` (is_production-gated). Residuals: cipher-suite grading, hostname/chain validation, OCSP/CRL, preload eligibility, multi-hop redirect chains, non-standard-port discovery. Design `docs/superpowers/specs/2026-12-02-tls-transport-posture-design.md`.

### SSRF — A10 (whole category absent)
Server-Side Request Forgery: a top-10 class with zero coverage. Needs safety care (SSRF probes can reach internal hosts — scope-gate the callback/target hard, use a controlled collaborator/marker, non-destructive proof only). *(Raised 2026-11-28.)*

### Authentication / session / JWT depth — A07 (core shipped; depth remains)
Shipped: JWT forgery-replay (v1a — `alg:none`/weak-HS256/claim-tamper), session fixation + invalidation (v1b), rate-limiting login/reset/registration (v1.1a/b/c), cookie-security (posture pack). **Still open:** JWT depth (RS256→HS256 key-confusion, `kid` injection, `jti`/replay, JWKS spoofing — see the v1.1 bullet under A07 v1a below), predictable / again-valid token analysis, and OTP/MFA-verify rate-limiting (designed, needs a human safety decision — see v1.1c-OTP below). *(Raised 2026-11-28; core shipped 2026-11-29/30.)*

### CSRF — state-changing forms (SHIPPED)
`checks.CheckCSRF` + `csrfProposals` (`cmd/aipentest/phases.go`): one switch-gated, mutating active cross-origin replay proof per discovered form, with deny-by-presence token detection (`internal/checks/csrf.go`, never inspects token values) and a passive `csrfConcerns` surfacer for the browser-ran path (SameSite=None session cookie + no token). On `main`. *(Raised 2026-11-28; shipped — this entry was stale.)*

### Injection breadth — A03 (partially shipped)
Shipped: SSTI, open-redirect, CRLF, NoSQL (GET active checks, 2026-11-29); login-bypass SQLi + DOM-XSS fragment sink (2026-12-01); a passive command-injection/XXE concern surfacer. **Still open:**
- **Command injection — ACTIVE proof:** today only the passive concern surfacer exists; an active out-of-band canary check (needs a collaborator capability — overlaps A08 deserialization below) is the gap.
- **LDAP injection** (no coverage).
- **GraphQL-specific:** introspection enabled, field-suggestion leakage — when targets use GraphQL.
- **Deepen the basic SQLi/XSS:** error-based SQLi → boolean/time-based/UNION; reflected/DOM XSS → more sink/context coverage. *(Raised 2026-11-28; core shipped 2026-11-29/12-01.)*

### Product / operational (not vuln classes)
- **Finding dedup / correlation across sources:** nuclei + native checks + browser could report the same issue three ways; no cross-source merge/correlation today.
- **Consistent severity / CVSS** scoring across the sources.
- **Execute-driver quality:** the recurring ceiling (a weak model stalls). The model-verifier helps; a stronger execute driver — now that it's fed the approved plan (the I1 fix) — is the lever. *(Raised 2026-11-28.)*

## Known residuals (from Project 1 — phased engagement pipeline)

- **`redactURL` path-segment token:** a bare unkeyed token in a URL *path* segment (e.g. `/reset/<tok>`) still reaches the provider; query/fragment/userinfo are stripped. Parity with the agent's existing `redactSurface`, so a consistent pre-existing residual — but NDA-sensitive, worth closing. *(Whole-branch review, deferred.)*
- **First-wins dedupe drops a verified finding:** if a discover-phase model records a *passive-unverified* finding at the same `class+endpoint` that execute later *natively proves*, `Store.Add`'s first-wins dedupe keeps the unverified one and drops the verified evidence. Narrow trigger, under-claim direction, but it can silently drop a true positive. *(Whole-branch review, deferred.)*

## Known residuals (from tech-stack fingerprinting)

- **History bodies for `exposed-config`/`exposed-vcs` not markered:** `history.evidenceText` replaces `exposed-secret`/`exposed-secret-source` bodies with a marker, but `/actuator/env` (`exposed-config`) and `.git/config` (`exposed-vcs`) bodies are only `llm.Redact`-masked — a secrets-bearing actuator/env body with unusually-keyed values could persist partially. Keyed values (`password=`/`secret=`/…) are caught. *(Whole-branch review, deferred; bounded.)*
- **`llm.Redact` bare `Basic`/`Token` gap (pre-existing):** the agent evidence path masks a bare `Authorization: Basic xxx` value only via the key-aware header masker; a header value with no recognized key could reach the provider. Pre-existing, not widened by this work; relates to the `redactURL` path-token item above. *(Whole-branch review, noted, not widened.)*
- **`kb.OpenMemory` not on-disk `patterns.db`:** the pipeline builds the knowledge base in-memory from the embedded seed; there is no operator-updatable `patterns.db` file (no config KB-path yet). v1 choice; add a config path + `kb.Open(path)` wiring if operator-tunable patterns become a requirement.
- **Minor polish (M2–M5 from the whole-branch review):** exclusion model doesn't treat a framework as implying its language (php+spring edge); `profileForTarget` host/port fallback nondeterminism if a profile map held both `h` and `h:port` (recon keying avoids it today); stack-check proposals have no confidence floor (a conf-40 match still proposes, noise not risk); spurious "nuclei enrichment failed" warning on tech-less targets. *(Cosmetic, deferred.)*

## Known residuals (from posture pack — A02/A05/A07 passive checks)

v1 ships security-headers, cookie-security (anon + authenticated), and CORS as deterministic gated native checks. Deferred to v1.1 (whole-branch review D–J, 2026-11-29):
- **Non-HTML 2xx collects header findings (D):** a JSON API root (`Content-Type: application/json`) still accrues `missing-csp`/`missing-x-frame-options`/`missing-permissions-policy`, which don't apply to a non-document response. Gate the security-header checks on an HTML content-type.
- **XFO vs CSP frame-ancestors (E):** `missing-x-frame-options` fires even when CSP carries `frame-ancestors` (equivalent clickjacking defense). Suppress XFO when CSP frame-ancestors is present.
- **HSTS/Secure keyed on target scheme, not final URL (F):** an `http://` target that redirects to `https://` never gets HSTS/cookie-Secure grading. Key on the graded response's scheme.
- **record_finding has no class enum (G):** a model finding using a posture class at the same root could pre-empt the sweep's native-verified one via Store first-wins dedupe (leaving Active+Unverified). Low probability; add a cheap guard or class-ownership note.
- **Comma-in-cookie-value mis-split (H):** `parseSetCookie` can mis-split a cookie whose value contains a comma; blast radius is a possible false-positive High (Unverified:false). Use a stricter split.
- **ctx discarded (I):** posture `Run`/engine ignore ctx, so a cancelled execute still issues sweep GETs (bounded by the engine's client timeout). Add a ctx.Err() guard atop the sweep loop.
- **Per-target not per-host proposals (J):** two targets on one host probe the same root twice (findings dedupe, but budget is spent twice). Collapse to per-host.
- **cookie-no-samesite wording:** title/consequence say "missing SameSite"; imprecise for `SameSite=None` (present but unsafe). Cosmetic.

## Known residuals (from the SQLite audit log — v1)

v1 ships a correlated, best-effort, secret-safe `audit.db` (events table + span tree) with an `aipentest log` viewer, default-on (`audit_log` opt-out). Deferred to v1.1 (whole-branch review, 2026-11-29):
- **Results-gate decision not logged in `run` mode:** `runPipeline` handles ReviewResults inline (never calls `runVerify`), so an autonomous `run` records no `verify` phase event or results-gate event (the plan-approve gate IS logged). Emit a results-gate event there.
- **Deterministic posture sweep has no per-check child span (RA6 deviation):** `runPostureChecks` passes the phase ctx straight through, so posture findings/http sit flat under the phase instead of a per-check span (stack/DOM checks via `dispatch` do get child spans). Open a child span per posture check.
- **`http` event omits byte sizes and the explicit block reason:** stores only the status/blocked token + outcome; add `d.Reason` and byte counts to `detail`.
- **`recover()` in `audit.Log` not exercised by a real panic:** both failure tests force a `sql` error (modernc returns an error, not a panic); add a test that forces an actual panic in the write path.
- **Viewer prints stored text raw:** control characters in a stored summary reach the terminal; sanitize in the viewer.
- **Existing `audit.db` not re-chmod'd:** only newly created files get `0o600`; an older `0o644` db keeps its mode.
- **Test gaps:** finding dedupe-no-event, `SpanFrom` `!ok` fallback, viewer parent-cycle drop.
- **Honoring ctx cancellation in the engine** (RA-cancellation) remains the separate deferred item — would close the pre-existing "ctx discarded" residual.

## Known residuals (from injection breadth + allow_destructive — A03, 2026-11-29)

v1 ships the `allow_destructive` kill-switch (master gate for destructive/privacy ops, default off, forced off on production), four conservative GET active checks (SSTI, open-redirect, CRLF, NoSQL), switch-gated body/mutating injection (SSTI/NoSQL/SQLi into POST bodies), a report "review candidate" tier, and a passive command-injection/XXE concern surfacer. Deferred (whole-branch review):
- **Login-path injection is silently blind (the headline body-injection surface):** the engine's `looksLikeAuthFailure` returns `ErrAuthFailed` on 401/403 or a redirect to `/login|/signin`, so body SQLi/NoSQLi bail at the baseline — the exact "login/auth SQLi·NoSQL" case body injection exists for is largely untestable. v1 makes it VISIBLE (a redacted WARNING: "body injection: <url> auth-gated … injection NOT tested") so a clean run is not misread. **Follow-up:** a login-path baseline strategy (don't treat the login response as auth-failure for the differential) + **multi-field form submission** (submit all form fields, inject one) so a 2-field login produces a usable baseline.
- **NoSQLi body vs login reality:** body injection submits a single field; real login forms need all fields present. Tied to the multi-field follow-up above.
- **Passive surfacer tuning:** candidate cap (`cands[:40]`) is alphabetically biased — prefer class/severity-weighted truncation; the fallback match can fan one model reply onto multiple same-prompt candidates (duplicate-ish concerns); common cmdi param names (`url`/`file`/`path`/`host`) are noisy (LLM + floor are the only filter).
- **OPTIONS classify/gate mismatch (harmless):** `plan.Classify(class,"OPTIONS")` is mutating (needs approval) but `injectionGate` treats OPTIONS as idempotent (GET query probe, no body) — conservative, no action needed.
- **Empty-`Param` approval is a wildcard:** an approved injection item with `Param==""` authorizes injection into any field on that class+target (pre-existing plan semantics); bounded for the body path by the switch + Mutating approval, but worth an operator note since body injection raises the stakes.
- **JSON request bodies** (vs form-encoded) out of scope for v1 body injection.

## A07 — Identification & Authentication Failures (2026-11-29)

v1a ships **JWT forgery-replay**: a hand-rolled JWT codec (alg:none / weak-HS256-resign / claim-tamper-keep-signature), an oracle-validated `CheckJWTForgory` replay (finding only when a forged token reproduces the authenticated body-shape on an endpoint that rejects both unauth and junk tokens — SPA-shell-safe), the switch-gated `test_jwt` tool (refuses with 0 requests when `allow_destructive` is off; armable only by explicit operator `approve --item`, never model/auto-approved), and direct-store routing so a weak-secret **concern** reaches the report's review tier while a proven forgery reaches the proven tier. Branch `a07-jwt-forgery`. Deferred:

- **v1a residual — token reflected in a stored response body.** Evidence stores the response body verbatim (as every check does, since the body IS the proof); a target that reflects the submitted `Authorization`/token in its body could surface the real/forged token there. v1.1: scrub the known real/forged token values from stored bodies for the JWT path.
- **v1a limitation — only the first JWT account is tested.** Discover proposes ONE `jwt-forgery` item and `actingJWT` replays the first JWT account's credential; multiple JWT accounts aren't each tested. v1.1 if multi-identity JWT coverage is wanted.
- **v1a micro — double URL parse** in `jwtForgeryTarget`/`resolveEndpoint` (negligible; discover-phase only).
- **v1.1 — JWT depth:** RS256→HS256 key-confusion (needs the RSA public key), `kid` injection, `jti`/replay, JWKS spoofing; replay a JWT carried in a cookie as well as the header where both are in use.

### A07 v1b — Session-lifecycle (own spec, next)
Session **fixation** + **invalidation** on a new browser **login-replay primitive** (reuse `browserrecon.Login`; add pre-login capture + logout). Gated as ordinary execute tools needing an approved plan item but **NOT** `allow_destructive`; allowed on production (benign authorized login with the engagement's own creds). Session-cookie flags stay posture's job (identify the session cookie via anonymous set-diff). Design: `docs/superpowers/specs/2026-11-29-a07-auth-design.md`.

### A07 v1.1a — Login rate-limiting (shipped 2026-11-30)
Proves the absence of login rate-limiting non-destructively. A browser primitive captures the real login request (body+headers) at the CDP interceptor (`browserrecon.LoginWithCapture` + `selectLoginRequest`, matched by the submitted-username marker, `LoginRequest.SubmittedUser` carries the value); `checks.CheckRateLimit` runs a **reach-the-auth-check guard** (bad-creds probe must be body-shape-distinct from a malformed probe, else concern) then replays the login N times (default 12) with a shape-preserving nonexistent username, watching for throttle signals (429 / Retry-After / 423 / lockout phrase / 3× latency climb); switch-gated `test_rate_limit` tool (`missing-rate-limit` class) drives capture→check→record; discover `rateLimitProposals` proposes (Target = `BrowserLogin.URL` = the gate key), execute runs it. **Conservative:** a Medium finding fires ONLY on N clean attempts past the guard; every ambiguity (ErrBlocked/ErrBudget/transport/guard-fail/insufficient-budget/empty-SubmittedUser) → a concern, never a finding. Switch-gated (`allow_destructive`) + browser-gated ⇒ **dev/staging/local only**. Design: `docs/superpowers/specs/2026-11-29-a07-v1.1-rate-limit-design.md`. Branch `a07-rate-limit`. Deferred residuals:
- **200-on-failed-login always → concern, never a finding:** the `isSuccess(bad-creds)` guard treats a 2xx bad-login (common on SPA/JSON APIs that signal auth failure with 200 + error body) as inconclusive. Conservative by design (no false positive), but caps real-world sensitivity on those stacks. v1.1b+: an oracle that distinguishes 200-success from 200-failure by body shape.
- **Rate-limit proof evidence has no dedicated timing field:** per-attempt elapsed lives in the evidence `Note` string (`finding.Evidence` has no timing field); fine for the report, but a structured timing field would let tooling audit the latency-climb decision.
- **`rewriteBody` substring over-replace:** `strings.ReplaceAll` of a short plain username could rewrite an identical substring elsewhere in the body; safe-degrades (stays a failing login → guard/concern), rare (usernames are usually distinctive/emails).
- **Guard probes aren't throttle-checked:** an app that throttles from request 1 yields bad≈malformed → concern rather than "brake present"; safe (no false finding), slightly imprecise.
- **`selectLoginRequest` edges:** first credential-bearing non-GET POST wins (multi-POST submit windows); `UserField` JSON detection is whitespace-sensitive (convenience field only; the match + `SubmittedUser` use the username value, so a wrong `UserField` doesn't break the check).
- **`rateLimitProposals` out-of-scope-login branch** returns nil silently and is untested (matches sibling proposals).

### A07 v1.1b — Password-reset rate-limiting (shipped 2026-11-30)
Extends the rate-limit machinery to the password-reset endpoint, **fully non-destructively**. New generalized `browserrecon.CaptureFormRequest`/`FormFlowSpec` (drive+capture any configured form, no password field required); the v1.1a replay loop extracted into a shared endpoint-agnostic `rateLimitReplay` core; `checks.CheckResetRateLimit` (varies the email field, drops it for the malformed guard probe); config `password_reset_flow` (URL + email/submit selectors); switch-gated `test_reset_rate_limit` tool; discover proposal + execute wiring. The probe email is an RFC-2606 `.invalid` address at capture AND replay, so **zero** password-reset emails ever reach a real user. Reset uses its OWN class **`missing-rate-limit-reset`** (NOT the login `missing-rate-limit` class) — because `plan.CanonTarget` strips the URL fragment/query, so on hash-routed SPAs (Juice Shop) the login `/#/login` and reset `/#/forgot-password` page URLs collide; a shared class would drop the reset proposal and cross-arm the tools. Branch `a07-ratelimit-reset-reg`. Deferred residuals:
- **`.invalid` sensitivity cap:** a reset endpoint that rejects `.invalid` at email-format validation makes the bad-vs-malformed guard look equivalent ⇒ **concern** (conservative; no false finding). Likewise a 2xx-with-body reset (common anti-enumeration shape) always degrades to concern. An operator-tunable probe-email domain (or an oracle that distinguishes 2xx-success from 2xx-failure) would raise yield; findings realistically come from existence-leaking (404) or empty-2xx reset endpoints.
- **Same `.invalid` email replayed N times:** `rateLimitReplay` takes one `badBody`, so all N replays use one nonexistent email (like v1.1a login). A per-email limiter trips (⇒ correctly reports a brake); the gap is only that a per-IP-only absence behind a per-email limiter is under-reported. Varying the identity per attempt (a body-generator in the core) would apply to both login and reset.
- **Shared-API-path finding dedup (narrow):** `finding.Store` dedups on class+endpoint using the captured API URL; if a login and a reset flow ever POST to the SAME API path (e.g. a shared `/graphql`), the two findings could collapse. Unrealistic for distinct auth flows; the distinct classes mostly avoid it.
- Cosmetics: silent scope-reject NOTE omission in `resetRateLimitProposals`; shadowed builtin `cap` param (inherited from v1.1a); comment typo.
- **Merge note:** prefer a squash/rebase merge — the intermediate commit `ceba1da` is not green in isolation (branch tip is).

### A07 v1.1c — Registration rate-limiting (shipped 2026-11-30)
Extends the rate-limit machinery to the registration/sign-up endpoint, **non-destructively to third parties**. Strategy (user-approved 2026-11-30, overrides the design's original invalid-input bullet): replay a **DUPLICATE of the operator's OWN login identity** (`BrowserLogin.Username`, expanded from `${VAR}`) — a correct app rejects every attempt with a uniqueness error (4xx bounce, counted as a clean no-throttle attempt; N clean + guard pass ⇒ finding). New `checks.CheckRegistrationRateLimit` (no body rewrite — the captured body already carries the duplicate identity; malformed guard probe via `dropIdentityField`), config `registration_flow` (URL + identity-field selector + a map of the other required sign-up fields + submit selector; the identity VALUE is forced to `BrowserLogin.Username`, never operator/model-supplied, to bound the blast radius), exported `browserrecon.ExpandEnv`, switch-gated `test_registration_rate_limit` tool, discover proposal + execute wiring. Own class **`missing-rate-limit-registration`** (same CanonTarget-SPA-collision reason as reset). **Safety core:** the shared `rateLimitReplay` aborts to a concern on the FIRST success (a new per-kind `abortOnAnySuccess` flag, registration-only; login/reset byte-identical), where "success" = any 2xx OR terminal 3xx — so on an app that does NOT enforce uniqueness the burst aborts immediately. **Creation bound: ≤2** (the browser capture submit + the guard probe, both duplicating the operator's OWN identity on a dev/staging target), **0 on any app that enforces uniqueness**. Switch-gated + browser-gated ⇒ dev/staging/local only, never production. Branch `a07-ratelimit-registration` (9 commits). Deferred residuals:
- **Creation bound is ≤2, not ≤1:** the browser capture submit is an uncontrolled POST (creation #1 on a no-uniqueness app) before the check's guard probe (#2) aborts. Inherent to capture-and-replay (the capture submit's response isn't surfaced to the handler). Both are the operator's own identity; realistically 0. Reducing to ≤1 would need the capture to return its response status so the handler can skip the guard probe on a 2xx/3xx capture.
- **Duplicate strategy depends on the app enforcing uniqueness:** an app with NO uniqueness returns 2xx/3xx on the first duplicate ⇒ safe concern (≤2 self-duplicates created, then abort), never a finding. A redirect-based registration flow that 302s after BOTH success and a duplicate-rejection now degrades to a concern (conservative; SPA/JSON 2xx/4xx flows unaffected).
- **Identity echoed in evidence is scrubbed registration-locally** (raw + percent-encoded `SubmittedUser` → `[identity]`); a `SubmittedUser != ""` guard on that scrub would harden a currently-unreachable empty-identity edge (the check returns a concern before replaying when the identity is empty).
- **Pre-existing (NOT v1.1c):** the login/reset latency tests (`TestCheckRateLimit_NoThrottle_Finding`, `_NonEmailUsername_ShapePreserved`) flake under parallel load — `LatencyFactor 3.0` vs sub-millisecond httptest baselines trips the latency-climb throttle signal. Reproducible at clean pre-v1.1c HEAD and on main; worth a separate fix (inject a clock, or raise the floor / disable the latency signal in tests).

### A07 v1.1c-OTP — OTP/MFA-verify rate-limiting (designed, NOT built — needs a human safety decision)
Reuses the v1.1b/c foundation (`CaptureFormRequest` + `rateLimitReplay`), but has a **destructive edge that must NOT be decided autonomously**: reaching the OTP step needs a working first-factor, and wrong-OTP replays can **LOCK that account** — so it needs a **dedicated disposable probe account** the operator designates (may get locked; a mid-run lockout is itself a "throttle present" signal ⇒ no finding). Decision needed: that probe-account config + how to reach the OTP-entry step. Own distinct class (`missing-rate-limit-otp`) to avoid the CanonTarget collision. Build after the operator provides the OTP probe-account shape.

## MCP layer — expose aipentest as an MCP server (brainstormed 2026-11-29)

Turn aipentest into an MCP server so a coding agent (Claude Code, etc.) can pentest an app it's building **before shipping** — control model **B** (the coding agent drives the verified, gated tools; aipentest's internal LLM becomes optional). Design: `docs/superpowers/specs/2026-11-29-mcp-layer-design.md` (brainstormed + builder-checked; authorization model confirmed HYBRID). Ready to plan as its own project **after A07**.

Key decisions already made:
- **Hybrid authorization:** non-destructive checks self-authorize within the human-set launch scope; destructive/switch-gated checks (jwt-forgery, body injection, rate-limit) need an explicit **per-use human approval** via MCP **Elicitation** (or allowlist) **plus** the server-side `allow_destructive` kill-switch (forced off on production). The adapter reuses the real gate; only the approval *source* changes (so the gate isn't weakened). NB: this does NOT replicate the CLI's per-item human approval — that's the deliberate tradeoff.
- **Ship a methodology skill** via Skills-over-MCP (public beta 2026-11-24), degrading to tools-only where unsupported.
- **Phased build:** MVP = stdio, one-engagement-per-process, bootstrap `recon.Discover` at launch, non-destructive read tools only → then destructive tools (Elicitation-gated) → resources → skill → optional `run_pentest` (model A).
- **State/adapter:** one server process per engagement owning the engine/store/surface; construct an engagement-scoped `Agent` and drive `dispatch` to reuse gating/redaction/audit.

Open for the plan: MCP transport + Elicitation UX; the `propose_action`/`record_finding` replacement that preserves `Unverified`/`Verification` partitioning; confirm the Go MCP library supports Resources before committing the skill to scope.

## A04 Insecure Design — design-review / threat-model skill (coding-agent-driven)

Design flaws (no rate limit on reset/OTP, server trusts a client-sent `price`, missing tenant/authz checks, skippable workflow steps, recoverable credentials) are the source of many of the worst breaches — and are mostly **NOT findable by black-box runtime scanning** (the code works as designed; the design is wrong). They need threat modeling + abuse cases + a design review: design context + human-grade reasoning, not a bug pattern.

The **MCP / coding-agent direction (model B) is the natural home:** a coding agent that is *building* the app has the code/intent/data-model a black-box tool never sees. Ship a **threat-model / design-review skill** (via Skills-over-MCP) the coding agent runs over the design + diff: STRIDE-style trust-boundary/data-flow reasoning, abuse-case generation, and ASVS-requirement checks — flagging design flaws for **human triage** (review-tier, not auto-findings). Additive to the runtime Top-10 checks; depends on the MCP layer. *(Raised 2026-11-29.)*

## A08 Integrity Failures — deserialization + supply-chain (thin today: subdomain-takeover only)

### Deserialization test — kill-switch-gated (the established `allow_destructive` pattern)
Insecure deserialization of attacker-controlled data is a common, high-impact, often **pre-auth RCE** (Python `pickle`, PHP `unserialize`/POP chains, Java `ObjectInputStream`/gadgets, .NET `BinaryFormatter`/ViewState, Ruby `Marshal`, `node-serialize`).
- **Switch OFF (default) → passive concern only:** recognize serialized blobs in cookies/params/bodies by format signature (Java `rO0`/`AC ED`, PHP `O:`/`a:`, .NET `__VIEWSTATE`, Python pickle opcodes, Ruby Marshal) and surface as **review-tier concerns** — no payload sent.
- **Switch ON (dev/staging/local; forced off on production) → active proof:** send a crafted deserialization payload carrying a **benign out-of-band canary** (collaborator DNS/HTTP callback, or a timing marker) to PROVE code execution **non-destructively** — never a real destructive/exfil gadget. Gated behind `allow_destructive` because deserializing a gadget chain is code-execution-capable and can crash the app. Same conservative, benign-marker, proof-based discipline as the other active checks. Needs an out-of-band collaborator capability (new infra) for the active path.

### Supply-chain / integrity — passive checks (non-destructive)
- **Missing Subresource Integrity (SRI) — SHIPPED 2026-12-03.** Deterministic `missing-sri` floor (`internal/checks/sri.go` + `recon.Subresource` capture): a cross-origin `<script src>` or `<link rel=stylesheet>` served without a non-empty `integrity` attribute → medium finding, graded from already-captured recon markup (no requests), recorded in the discover floor. Residuals: `integrity`-without-`crossorigin`, `<link rel=preload/modulepreload>`, full-origin (scheme+host+port) compare vs host-string compare, rendered-DOM subresources, weak-hash-algorithm grading. Design `docs/superpowers/specs/2026-12-03-sri-subresource-integrity-design.md`.
- **Vulnerable component versions** (overlaps nuclei + tech fingerprinting).
- **Exposed CI/build config / `.git`** (overlaps source-secret scan).
True build-pipeline / dependency integrity (SBOM, signatures, provenance) stays a **source-side SAST/SCA** concern, out of a black-box runtime agent's reach. *(Raised 2026-11-29.)*

### A07 v1b — Session fixation + invalidation (shipped 2026-11-29)

Ships the browser **login-replay primitive** (pre-submit baseline + discovered-anchor logout), **session fixation** (session id unchanged across a login that otherwise succeeded, with an auth-replay proof), and **session invalidation** (captured cookies still authenticate after a *confirmed* logout), as `test_session` with two non-mutating / auto-approvable classes. Branch `a07-session-lifecycle`.

**Important gating correction (reversed the earlier "run on production" decision):** session checks need the execute-phase browser, which is gated behind `allow_destructive` for an **independent** safety reason — the known scope-leak residual (CDP Fetch can't gate WebSocket/preconnect, so a rendered page could reach off-scope). So session checks run **dev/staging/local only, never production** — ungating the browser would re-expose that leak on prod. **Path to production session-checks (if wanted):** first close the scope leak via the *pinned scope-gating proxy* backlog item (host-level gating for ws/preconnect), THEN the browser can run on production and session checks with it. Not before.

Deferred residuals:
- **Logout-confirm cookie-path edge (narrow false-High vector):** the post-logout confirmation uses `page.Cookies([logoutURL])`, so a session cookie `Path`-scoped to NOT cover the logout endpoint is omitted → the confirm passes vacuously → a false "broken invalidation" High could survive. Unusual cookie config, test-unreachable without real CDP. Strictly better than the pre-fix (no confirm at all). **Track with a rod-level integration test.**
- **Fixation purest case:** the browser login treats "nothing changes at login" as a *failed* login, so the purest "nothing observable changes" fixation case can't be observed live (common case — session cookie unchanged while login sets something else — works). Robust fix = oracle-based login-success (verify via protected endpoint, tolerate no-change).
- **`authenticateExecuteBrowser` reinjects without a liveness check** (pre-existing): if logout killed all of the user's sessions server-side, the re-injected session is dead → a later `run_dom_xss` runs unauthenticated. Monotonic (no worse than before); add a liveness re-check.
- **Minors:** `sessionProbe` can collapse onto `probe(ctx,eng,target,cookieHeader(cookies))`; a no-weakness run returns `{"recorded":[]}` with no "nothing found" text (vs `run_dom_xss`); logout href keyword set misses hyphen/underscore variants (`/sign-out`,`/log-out`,`/sign_out`,`/log-off`,`logoff`) — **widen only together with the logout-confirm fix** (broader matching raises the wrong-anchor false-positive risk); `browserRan` means "pass attempted" not "browser launched" (fails safe to no-op).
