# A07 — Identification & Authentication Failures — Design

**Status:** approved — building **v1a (JWT forgery-replay)** first; session (v1b) and rate-limit (v1.1) sequenced after
**Date:** 2026-11-29
**OWASP:** A07:2021 — Identification and Authentication Failures
**Branch:** `a07-jwt-forgery` (stacked on `injection-breadth`, which carries `allow_destructive`)

## Delivery sequence (confirmed 2026-11-29)

The builder-check showed A07 is really three features of very different size and
risk. Confirmed split — both halves still ship, in risk order:

- **v1a — JWT forgery-replay (BUILD NOW).** Self-contained, **no browser**, fits
  the existing `allow_destructive` gate cleanly. This design's JWT sections are
  the v1a spec.
- **v1b — session fixation + invalidation (own spec, next).** Needs new browser
  methods (logout, pre-login capture) and the session gating below. Deferred to
  its own design doc.
- **v1.1 — login rate-limiting + RS256/HS256 confusion + cookie-flags reuse.**
  Rate-limit needs an HTTP login shape `LoginSpec` does not provide, trips the
  policy + approval gates, and has N-threshold / per-IP-lockout traps — not worth
  forcing into v1.

The session and rate-limit sections below are retained as the design of record
for v1b/v1.1; only the JWT sections are in scope for the current build.

## Intent & why

The agent covers injection (A03), access control (A01, via `CompareAccess`),
and security posture (A05). It has no depth on **authentication and session
management** — the flaws that let an attacker *become* another user: forgeable
tokens, sessions that never rotate or never die, and login endpoints with no
brake on guessing. This feature adds that depth, with the project's standing
rules: authorized engagements only, **non-destructive proof for every finding**,
AI + deterministic tools, conservative (a missed finding beats a false one).

The defining constraint, surfaced in brainstorming: **the authentication
mechanism is a property of the target, not a choice we make.** A bearer/JWT API
(Juice Shop) and a session-cookie app (WordPress) fail in different ways and
share almost no test surface. A JWT pack run against WordPress returns nothing;
a session-lifecycle pack is the *only* thing that fires there. So A07 must
**detect the auth style per target and run the relevant half** — both halves are
first-class.

## Decisions (settled in brainstorming)

- **Both halves, auth-style-aware.** Detect JWT/bearer vs session-cookie per
  target; run the JWT checks on bearer targets, the session-lifecycle checks on
  cookie targets. A target that uses both gets both.
- **JWT = active forgery-replay, behind the `allow_destructive` kill-switch.**
  Not passive inspection: forge tampered tokens and **replay them against a
  protected endpoint to prove acceptance** — a real auth-bypass finding.
- **Session-lifecycle rests on a login-replay primitive** (re-authenticate on
  demand, capture the resulting session). Brainstorming chose the
  **browser-driven** mechanism: reuse the existing `browserrecon.Login` (robust
  on WordPress/SPA/CSRF, already proven on Juice Shop), rather than a new
  HTTP-level login.
- **Kill-switch map (confirmed):**

  | Check | Login-replay | `allow_destructive`? | Rationale |
  |---|---|---|---|
  | Session-cookie flags (HttpOnly/Secure/SameSite) | no | **no** | passive; covered by the posture pack |
  | Session fixation (anon → login → rotated?) | yes | **no** | logs in with the engagement's *own* account — authorized, non-destructive |
  | Session invalidation (login → logout → old cookie dead?) | yes | **no** | own account; logout is benign/reversible |
  | JWT forgery-replay (tamper + replay to bypass) | no | **yes** | active auth-bypass attempt |
  | Login rate-limiting | light | **yes** | active; lockout risk |

- **Benign browser login is ungated from `allow_destructive`.** Today the
  browser subsystem is fully switch-gated (discover pass + `run_dom_xss`). A07
  adds a *benign* browser use — logging in with provided credentials for session
  checks — allowed when the **browser is enabled** but **without** the switch.
  The *attack* browser action (`run_dom_xss`) stays behind the switch. "Browser
  enabled" gates session checks; `allow_destructive` does not.
- **Rate-limit is lockout-safe by construction:** probe with a **nonexistent
  username** + wrong passwords, bounded to a small N, watching for throttling
  (429 / `Retry-After` / growing delay / lockout envelope). Zero risk to the
  engagement's real accounts.

## Goals

- Detect auth style per in-scope target (JWT/bearer, session-cookie, or both),
  deterministically, from held credentials and a login response.
- **JWT forgery-replay** (switch-gated): prove a forged token is accepted where a
  junk token is rejected. Forgeries in v1: `alg:none` family, weak **HS256**
  secret (bundled wordlist → re-sign), and **claim-tamper-keep-signature**
  (catches servers that decode but never verify).
- **Session fixation** (browser, no switch): the session identifier does not
  change across the anonymous→authenticated boundary.
- **Session invalidation** (browser, no switch): a session captured before
  logout still authenticates after logout (or after password change — v1.1).
- **Login rate-limiting** (switch-gated, lockout-safe): no brake on repeated
  failed logins.
- Every finding carries non-destructive proof (forged token accepted; reused
  cookie still works; N attempts with no throttle). Conservative: a finding only
  on a clear, attributable signal.

## Non-goals (v1)

- **Session-cookie flags as a new check** — the posture pack already grades
  cookie security (anonymous + authenticated). A07 does **not** duplicate it; it
  ensures the authenticated *session* cookie is among those posture grades, and
  references posture's finding. No new flags check.
- RS256→HS256 key-confusion forgery (needs the RSA public key, usually
  unavailable) — v1.1.
- `kid` SQL/path injection, JWT replay/`jti` reuse, JWKS spoofing — v1.1.
- Password-change session invalidation, "remember me" token analysis,
  multi-device session enumeration — v1.1.
- Rate-limit detection for apps that throttle only *valid* usernames (our
  nonexistent-username probe won't see it) — v1.1.
- MFA, OAuth/OIDC flow analysis, SAML — out of scope.
- A new HTTP-level login-replay mechanism (brainstorming chose browser) — v1.1
  fallback at most.

## Anti-goals

- **Never lock out or disrupt the engagement's own accounts.** Rate-limit
  probing uses a nonexistent username and a bounded attempt count; it never
  hammers a real identity.
- **Never treat a forged-token finding as proven without a replay.** Decoding a
  weak JWT is a *concern*, not a finding; only an accepted replay against a
  protected endpoint is a finding.
- **Never send a forged token, or run rate-limit probes, with the kill-switch
  off** — enforced at the gate (point of use), like injection.
- Never store or print credentials; reuse the existing `LoginSpec` redaction.

## Constraints

- Go **1.25**; no new dependencies for the core. JWT encode/decode is a few
  lines over `encoding/base64` + `encoding/json` + `crypto/hmac` — **hand-rolled,
  no JWT library** (we only need HS256 / none, and must craft deliberately
  invalid tokens a library would refuse to emit).
- Reuse **`browserrecon.Login(ctx, b, spec) (Session, error)`** as the
  login-replay primitive; `Session` already carries `Cookies`, `BearerToken`,
  `LocalStorage`.
- Reuse the engine: forged-JWT and rate-limit probes go through
  `engine.DoAnonymous(ctx, Request{Headers: {"Authorization": "Bearer …"}})` /
  a form/JSON `Body` — policy, scope, budget, and redaction already apply.
- Follow the established **native-check + gated agent-tool** pattern (as
  posture/injection): `CheckXxx(ctx, …) (finding.Finding, error)` + a `test_<x>`
  model tool, class tool-derived (never from model args), hard-gated via the
  existing `executeGate` / `injectionGate` machinery; classes registered in
  `plan.readClasses` / `CanonClass`.
- The `allow_destructive` + `is_production` interlock already exists and binds:
  JWT-forgery and rate-limit tools refuse with the switch off.

## Approaches considered

- **JWT: passive inspection vs active forgery-replay (A/B/C).** Passive (decode,
  offline weak-secret crack, no network) is safe-anywhere but weak — it cannot
  *prove* a bypass. **Chosen: B, active forgery-replay behind the kill-switch** —
  the finding is the accepted replay, which is proof. The switch + production
  interlock is exactly the guard this needs.
- **Login-replay: HTTP-level vs browser-driven vs hybrid.** HTTP-level (POST
  credentials, capture `Set-Cookie`) is fast and deterministic but blind to
  JS/CSRF-heavy logins. **Chosen: browser-driven**, reusing `browserrecon.Login`
  — robust on WordPress/SPA, already proven, and the cost (repeated headless
  logins) is bounded because session checks log in only a handful of times.
  HTTP-level is a v1.1 fallback (→ hybrid).
- **Session-cookie flags: new check vs reuse posture.** **Chosen: reuse** — the
  posture pack grades cookies already; a second grader is duplication. A07's
  contribution is identifying *which* cookie is the session cookie (from the
  login response) so posture's grade is read against it.
- **Rate-limit probe: real account vs nonexistent username.** A real account
  risks a lockout that breaks the engagement. **Chosen: nonexistent username**,
  bounded N — lockout-safe by construction; the valid-username blind spot is
  noted for v1.1.
- **Rate-limit transport: full browser login ×N vs light HTTP POST ×N.**
  Rate-limit needs only to hit the login endpoint repeatedly and watch for
  throttling — no session capture — so **my call: a light HTTP POST probe** to
  the login endpoint (form or JSON, shaped from the `LoginSpec`), not N full
  browser logins. This is the one place A07 does *not* use the browser
  primitive, because there is nothing to capture and browser×N is wasteful.
  Flagged for approval — the alternative is to reuse browser login-replay for
  consistency at a real speed cost.

## The design (decided)

### Auth-style detection (discover phase, cheap, deterministic)
A small `authstyle` classifier decides, per in-scope target, which halves run:
- **JWT/bearer** if a configured `Account.BearerToken` — or a `Session.BearerToken`
  from a login-replay — parses as a JWT (three base64url segments; header decodes
  to JSON with an `alg`).
- **Session-cookie** if authenticated requests carry a session cookie (a cookie
  set by the login response / present on authenticated accounts).
- Both → both halves. Neither detected → A07 no-ops for that target (logged).
Detection reports the **session-cookie name** (for fixation/invalidation, v1b)
and selects the JWT replay **oracle endpoint**. The codebase keeps no
with-auth/without-auth traffic log, so oracle selection is an **explicit probing
step**, not a lookup: take candidate authenticated GET endpoints (from recon /
the discovered surface), and for each, probe **authenticated**, **unauthenticated**,
and **junk-token**. Keep an endpoint as the oracle only when the authenticated
response is **distinct in body/JSON-shape** from both the unauth and junk
responses (status alone is not enough — SPAs 200 everything). This costs a few
requests against the shared budget; pick the first qualifying endpoint. For v1a,
auth-style detection is **config-first**: a JWT-shaped `Account.BearerToken` (or
JWT-shaped cookie value) marks a JWT target; no browser login is required.

### Login-replay primitive (browser, no switch)
A thin `authprobe` capability over `browserrecon.Login`:
- `Authenticate(ctx, account) (Session, error)` — one login via the account's
  `BrowserLogin` spec; returns the captured `Session`.
- `AnonymousSession(ctx, loginURL) (Session, error)` — visit the app *without*
  logging in and capture the pre-login cookies (for fixation).
- `Logout(ctx, session) error` — navigate to a configured **logout action** and
  return (for invalidation).
Requires the **browser to be enabled** and the account to have a `BrowserLogin`
spec; **not** gated on `allow_destructive`.

### Checks

1. **JWT forgery-replay** — `CheckJWTForgery` + `test_jwt` (execute,
   **switch-gated** via the injection/destructive gate). The oracle (see below)
   is an endpoint that returns a **distinct authenticated body/JSON-shape** with
   the real token and a **rejection** (401/403, or a login/empty/denial body)
   both to an **unauthenticated** request and to a **junk** token. Forgery
   variants, each replayed via `DoAnonymous` with the forged token in the **same
   location the real token uses** (header `Authorization: Bearer …` and/or the
   JWT cookie):
   - `alg:none`/`None`/`NONE` with an **empty signature segment** (trailing dot
     retained);
   - HS256 **re-signed** with a weak secret cracked against a bundled `go:embed`
     wordlist — verify the crack against the *original* `header.payload` bytes,
     then sign over the **original header bytes** (never a re-marshalled header —
     `encoding/json` reorders keys and changes the signing input);
   - **claim-tamper-keep-signature**: decode the payload JSON, change a claim that
     *matters* (`role`/`sub`/`id`), re-encode, keep the original signature
     (catches servers that decode but never verify) — never a raw byte-flip,
     which can yield invalid JSON rejected for the wrong reason.
   All segments are **unpadded base64url**. **Replays are GET-only** — a forged
   privilege claim against a state-changing endpoint would make the replay itself
   destructive. **Finding only** when a forged token reproduces the authenticated
   body/shape where the unauth and junk requests were rejected (status alone is
   insufficient — SPAs return `200 + HTML shell` for everything). Severity
   Critical/High. Native-verified (proof = the accepted response). A *decodable*
   weak token whose replay is **not** accepted is at most a review-tier
   **concern**, never a finding. (Replay is contamination-free: the engine's HTTP
   client has **no cookie jar** — verified.)

2. **Session fixation** — `CheckSessionFixation` (execute, browser, **no
   switch**). Capture the anonymous session cookie, `Authenticate`, compare the
   session-cookie value across the boundary. **Finding** when the session
   identifier is unchanged after authentication (the pre-auth value still
   identifies the authenticated session). Severity High. Proof = the two cookie
   values + an authenticated request succeeding under the pre-login value.

3. **Session invalidation** — `CheckSessionInvalidation` (execute, browser, **no
   switch**). `Authenticate` → capture cookies → confirm a protected request
   succeeds → `Logout` → **replay the same protected request with the captured
   cookies** via the engine. **Finding** when the post-logout replay still
   authenticates (2xx-equivalent). Severity High. Proof = the post-logout
   success.

4. **Login rate-limiting** — `CheckLoginRateLimit` + `test_rate_limit` (execute,
   **switch-gated**, lockout-safe). POST a **nonexistent username** + wrong
   password to the login endpoint N times (small bound, e.g. 8), watching for
   throttling: 429, `Retry-After`, a lockout envelope, or a clear latency climb.
   **Finding** (Medium/Low) when **no** brake appears across N attempts. Proof =
   the N responses. Never touches a real account.

5. **Session-cookie flags** — **no new check.** Detection names the session
   cookie; the posture pack's existing cookie-security grade is read against it.
   If posture already flagged it, A07 cross-references; it does not re-report.

### Config additions
- Reuse `Account.BrowserLogin` (`LoginSpec`) for session checks.
- **New:** a logout action for invalidation — add `LogoutURL string` to
  `LoginSpec` (or a `logout` sub-spec if a form/button is needed; builder's
  call). Absent → session-invalidation no-ops with a logged note.
- **New (JWT):** a bundled `go:embed` weak-HS256-secret wordlist (small, curated:
  `secret`, `password`, `changeme`, `jwt`, app-name, common framework defaults).
- **No new master enable flag:** each check self-activates on available inputs
  (JWT present → JWT checks; `BrowserLogin` present + browser enabled → session
  checks). JWT-forgery and rate-limit additionally require `allow_destructive`.
  (Builder-check may argue for an explicit `auth_checks:` opt-out, default true,
  matching `audit_log`.)

### Report integration
- JWT-forgery, fixation, invalidation findings are **native-verified**
  (`Unverified:false`) with concrete proof in Evidence.
- A decodable-but-not-accepted weak JWT, and an ambiguous rate-limit result, are
  **concerns** (`Verification:"concern"`) → routed to the report's review tier by
  the existing `partition`, never counted as proven.
- Severities: JWT bypass Critical/High; fixation/invalidation High; missing
  rate-limit Medium/Low.

### Phase placement
- **Discover:** auth-style detection + session-cookie-name + oracle-endpoint
  selection (cheap; browser login-replay only if the browser is enabled and a
  session check will need it).
- **Execute:** the five check families as native checks + gated tools, following
  the posture/injection wiring (classes in `plan.readClasses`/`CanonClass`;
  JWT-forgery and rate-limit through the destructive gate).

## What's left to the builder

- Session-cookie identification heuristic (which cookie is "the session" — the
  one set at login, or the one whose presence flips auth state).
- The logout action shape (`LogoutURL` GET vs a form/button submit) and its
  config field(s).
- JWT HS256 crack bound (wordlist size; time cap) and the exact wordlist
  contents.
- Oracle-endpoint selection (how to pick the protected endpoint that returns
  2xx-with-auth / 401-without from observed traffic).
- Rate-limit N, the latency-climb threshold, and the throttle-signal set.
- Whether rate-limit uses the light HTTP POST (recommended) or browser
  login-replay (pending approval).
- Whether to add an `auth_checks:` opt-out flag (pending builder-check).
- Fixation's pre-login capture: a second anonymous browser visit vs extending
  `Login` to also report the pre-login cookie.
```
