# A07 v1b — Session Fixation & Invalidation — Design

**Status:** approved-pending — builder-check incorporated; ready for plan
**Date:** 2026-11-29
**OWASP:** A07:2021 — Identification and Authentication Failures (session management)
**Parent design:** docs/superpowers/specs/2026-11-29-a07-auth-design.md (this is the v1b carve-out)
**Branch:** `a07-session-lifecycle` (off `main`, which carries v1a JWT forgery)

## Intent & why

v1a covered token auth (JWT forgery). v1b covers **session-cookie** auth — the WordPress/classic-app case with no token to forge, where the weakness is in the session *lifecycle*: a session id that does not rotate on authentication (**fixation**), and a session that still works after logout (**broken invalidation**). Both are proven non-destructively by driving the engagement's **own** login in a real browser and observing cookies.

## Settled decisions (parent design + user, 2026-11-29)

- **Browser login-replay primitive**, reusing `browserrecon.Login`.
- **Approval tier = ordinary (option B):** `session-fixation` and `session-invalidation` are **non-mutating** classes, **auto-approvable** under the `--all-safe` sweep when the browser is enabled. No new plan machinery. The *checks themselves* are non-destructive (login/logout with the engagement's own creds). **CORRECTION (whole-branch review, 2026-11-29):** they nonetheless run **dev/staging/local only, never on production**, because they require the execute browser, and the execute browser is forced off unless `allow_destructive` is set. That browser gate is an **independent** safety requirement: the CDP Fetch interceptor cannot gate WebSocket/preconnect traffic (the known scope-leak residual, `KnownScopeLimitation`), so the browser — and therefore `test_session` — is dev/staging-only. The class being "non-mutating / auto-approvable" governs plan approval, not whether the browser launches; do NOT read it as "runs on production".
- **Fixation scope = server-rotation variant** (does the server issue a new session id when you authenticate?). The attacker-plants-an-id variant is **out of scope** — `browserrecon.Login` calls `resetIdentity()` which wipes any pre-planted id, so that variant cannot be driven through this primitive.

## Browser-primitive changes (the foundation)

The builder-check corrected two premises against the real code:

1. **Expose the pre-submit baseline from the login flow (fixation's core input).**
   `Login` → `RenderLive` → `resetIdentity()` wipes the jar before the login page, so an external "anonymous visit" cookie belongs to a session that login destroys — comparing it to the authed cookie never matches. The methodologically correct pair is **pre-submit** (the anon id actually carried *into* authentication) vs **post-login**. `SubmitForm` already computes the pre-submit cookies (rod_auth.go) and discards them. **Change:** `Login`/`SubmitForm` return the pre-submit cookies alongside the post-login `Session` (e.g. a `LoginResult{PreAuth Session, Session Session}` or an added field). No separate `AnonymousVisit` is needed.

2. **Logout = discover the logout anchor (not a static URL).**
   `Render` (unlike `RenderLive`) does **not** reset identity, so after `Login` the jar is authenticated. A GET logout is then achievable with existing methods: `Render` an authenticated page, read `Links()`, find the "log out / sign out" href — **which carries WordPress's per-session `_wpnonce`** — and `Render` that href. A statically configured `LogoutURL` **cannot** carry a per-session nonce, so **discovery is primary**, with an optional configured path as an override/hint. **Must use `Render`, never `RenderLive`** (the latter resets identity). A JS/button/POST logout is **deferred** (needs a new browser click primitive `livePage` does not expose today).

3. **Cookie replay** (invalidation): build an explicit multi-cookie `Cookie: n1=v1; n2=v2` header on a `DoAnonymous` GET. The engine has no cookie jar (verified in v1a), so replay is contamination-free.

## Session-cookie identification (shared helper)
Among the cookies the login sets/changes, pick *the session cookie*, preferring names in the posture pack's `sessionCookieNames` set — extended with **prefix matching** for `wordpress_logged_in_*` (dynamic hash suffix; an exact map entry won't match) and bearer-ish `token`. Conservative: fixation fires only when a session-identifying cookie's value is unchanged across authentication.

## The checks

### Session fixation — `CheckSessionFixation` (execute; browser; non-mutating / auto-approvable)
From one continuous `Login`, compare the session cookie's **pre-submit** value vs its **post-login** value. **Finding** when the value is **unchanged** (the server did not rotate the session id on authentication). Proof: the two cookie values + an authenticated request succeeding under the pre-submit value. Severity High. Native-verified.

### Session invalidation — `CheckSessionInvalidation` (execute; browser; non-mutating / auto-approvable)
`Login` → capture post-login session cookies → validate a **protected endpoint** as an oracle (reuse v1a's `bodyShapeEquivalent`/`isSuccess`: a **2-probe** check — authed-with-cookies is success-shaped AND distinct from the no-cookie response) → **Logout** (discovered anchor) → replay the protected GET with the captured cookies via the engine. **Finding** when the post-logout replay still authenticates (success-shaped, equivalent to the pre-logout authed response). Proof: the post-logout success. Severity High. Native-verified. No-ops (logged note) when no clean protected endpoint exists or no logout anchor is found.

## Out of v1b scope
- **Session-cookie flag grading** — dropped from v1b. Posture grades `Set-Cookie` from HTTP probes and never sees a browser-login-only `HttpOnly` cookie, so cross-referencing is an impedance mismatch; flag-grading stays a posture/v1.1 concern.
- Attacker-plants-id fixation; JS/POST logout; password-change invalidation; "remember me"; concurrent-session enumeration; session-id entropy — later.
- Rate-limiting (A07 v1.1).

## Config
- Reuse `Account.BrowserLogin` (`LoginSpec`) for the authenticated session.
- **New (optional):** a logout path hint on `LoginSpec` (override for the discovery heuristic). Absent → rely on anchor discovery; neither available → invalidation no-ops with a note.

## Report & phases
- Findings native-verified (`Unverified:false`), High.
- **Discover:** detect session-cookie auth (a session-cookie set by the login / present on authenticated traffic) and propose `session-fixation` / `session-invalidation` items when the browser is enabled and a `BrowserLogin` is configured. Items are ordinary non-mutating (auto-approvable).
- **Execute:** run approved items when the execute browser exists and the item is approved. The execute browser exists only under `allow_destructive` (the scope-leak residual above), so in practice `test_session` runs **dev/staging/local only**; with `allow_destructive` off the browser is not launched and the operator sees a NOTE explaining that `run_dom_xss` and `test_session` are unavailable. The classes stay non-mutating/auto-approvable at the plan layer; that is independent of the browser gate.

## What's left to the builder
- The exact shape of the `Login`/`SubmitForm` pre-auth exposure (new return struct vs added field) and updating existing call sites (phases.go:474,538).
- The logout-anchor heuristic (link text / href substrings: "logout", "log out", "sign out", "signout") and the optional config override field name.
- Session-cookie identification tie-breaks when several cookies change at login; the `wordpress_logged_in_*` prefix-match.
- Whether `session-fixation`/`session-invalidation` are one execute tool or two.
