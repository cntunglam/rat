# CSRF detection — design

**Status:** design (awaiting approval). **Date:** 2026-12-01. **Class:** `csrf` (A01/A05, OWASP cross-site request forgery).

## Intent & why

CSRF is a Top-10 class with zero coverage today. The hook already exists: browser-recon discovers native `<form>`s (`browserrecon.Form` carries the method and every field name, including hidden inputs), the post-login `Session` carries the session cookies with their `SameSite` attribute, and the posture pack already parses `Set-Cookie`. This fills a visible gap cheaply, while preserving the project's zero-false-positive record.

The guiding decision (operator, 2026-12-01): **tight / exploitable-only**, not a broad "hygiene" signal. A finding must correspond to a genuinely forgeable, state-changing request — not merely a missing defense-in-depth layer.

## Goals

- Detect CSRF on an authenticated, state-changing **native `<form>` POST** when it is genuinely exploitable.
- Non-destructive **floor** (a review-tier *concern*) by default; a switch-gated **active proof** that promotes a concern to a *proven* finding.
- Zero false positives on the observable conditions: the check stays silent on bearer/custom-header-authed requests, `SameSite=Lax/Strict` session cookies, preflight-protected (JSON) requests, and token-bearing forms.

## Non-goals

- **General XHR/fetch CSRF sweep.** The generic intercepted `Request` (`Method, URL, ResourceType`) does not retain request headers or body, so arbitrary XHR cannot be inspected for auth type / CSRF header without extending the CDP interceptor (a separate, larger change with its own cookie/token-redaction surface). Deferred — and in practice SPA XHR is bearer-authed, which is not CSRF-able anyway, so the miss is small.
- **GET-based state changes.** Out of scope for v1 (can't distinguish a state-changing GET from a read without app knowledge).
- **Proving a database/state mutation.** The oracle proves the server *accepted* a forged, token-less, cross-origin request it should have rejected — that is the CSRF defect. We do not assert what the state change did.

## Anti-goals (would make this a failure even if it "works")

- A finding on a request that is not actually forgeable (bearer auth, `SameSite=Lax` cookie, JSON/preflight, token present) — that destroys the zero-FP record.
- An active proof that mutates state on a **protected** target. (It won't: a protected server rejects the forged request, so no mutation occurs — see the oracle.)
- Any active request on production or without `allow_destructive` + explicit approval.

## Constraints (the 2026 false-positive landscape)

"No anti-CSRF token ⇒ vulnerable" is false today. A request is only forgeable if **all** of these hold; each condition prunes a class of false positive:

1. **State-changing method** — POST/PUT/PATCH/DELETE (a native form means POST).
2. **Simple request, no CORS preflight** — body is `application/x-www-form-urlencoded`, `multipart/form-data`, or `text/plain`. (A native form is always one of these. A JSON body triggers preflight → the browser blocks it cross-origin → not CSRF-able.)
3. **Ambient-cookie auth, not bearer/custom-header** — the request is authenticated by a cookie the browser auto-attaches cross-site; a `Authorization: Bearer …` request is never CSRF-able (the browser does not attach it cross-origin). This is why the check is correctly silent on Juice Shop.
4. **Session cookie is `SameSite=None`** — Lax (the modern default when the attribute is absent) blocks the cookie on a cross-site POST, and Strict blocks it entirely. Only an explicit `SameSite=None` session cookie is sent cross-site. **Absent ≠ vulnerable** (treat absent as Lax).
5. **No anti-CSRF token** — no token-named form field and (for the captured-request path) no `X-CSRF-Token`/`X-XSRF-TOKEN`/custom header.

Even with 1–5, **passive inspection cannot see server-side `Origin`/`Referer` validation**, which also defeats CSRF. So passive tops out at a *concern*; only the active cross-origin replay rules it out and reaches *proven*.

## Approaches considered

- **A — Passive concern only (non-destructive).** Deterministic inspection of discovered state-changing forms → a review-tier concern when 1–5 hold. Cheapest, no new gating. *Tops out at a concern (can't rule out Origin validation); never proven.*
- **B — Active proof only (switch-gated, destructive).** Replay the form POST with spoofed `Origin`/`Referer` and token stripped; accepted (2xx) vs. a control → proven. *Strongest, but destructive and no cheap floor.*
- **C — Passive concern + switch-gated active proof (chosen).** Ship A as the non-destructive floor and B as the gated promotion. Mirrors every other class here (passive concern default-safe + active proof behind `allow_destructive`: injection-breadth, cmdi, jwt-forgery). The only path to a proven, exploitable-only CSRF finding that keeps the non-destructive default.

**Chosen: C.**

## The how (decided)

### Class and tiers
- One new class **`csrf`**. `Verification="concern"` + `Unverified=true` = the passive review-tier candidate; `Verification=""` + `Unverified=false` = the active-proven finding (same routing as jwt-forgery's concern-vs-proven split). Severity: concern **medium**, proven **high**.

### Surface
- **Native `<form>` POST**, from the existing `browserrecon.Form` / `FormItems` discovery (already wired into the discover browser pass). `Form` gives the method and field names; a hidden token field appears in `Fields`.
- Anti-CSRF token detection: a field whose name matches a case-insensitive set — exact names (`csrf_token`, `authenticity_token`, `__requestverificationtoken`, `csrfmiddlewaretoken`, `_csrf`, `xsrf_token`, `_token`) plus substrings (`csrf`, `xsrf`, `authenticity`, `requestverification`). Builder finalizes the list; it is deny-by-presence (a match ⇒ "token present" ⇒ not a candidate), so over-inclusion only *suppresses* findings (fails safe toward no-FP).

### Session cookie / auth (the FP-safety gate)
- From the post-login `Session.Cookies` (available in discover when `browserRan` + a `browser_login` is configured). Reuse `checks.parseSetCookie` / `sessionCookieNames` and `http.Cookie.SameSite`.
- The passive concern fires only when: a **session cookie exists** (ambient auth present) **and** its `SameSite == None` (explicit). No session cookie, or Lax/Strict/absent ⇒ no concern. (An unauthenticated form has no ambient credential to forge ⇒ correctly no finding.)

### Passive concern (the floor) — deterministic, discover-phase
- A new deterministic emitter (mirrors `InjectionConcernCandidates` in shape, but **no LLM** — every input is an observable fact): for each discovered mutating native form, if conditions 1–5 hold, emit a `csrf` concern finding (`Unverified=true`, `Verification="concern"`, severity medium, deterministic rationale naming the form action, the `SameSite=None` session cookie, and the absent token). Makes **no** new request.
- Runs in discover alongside the other passive surfacing; needs no plan item and no budget.

### Active proof (the promotion) — switch-gated, execute-phase
- Add `"csrf"` to `plan.switchGatedClasses` (never auto-approved; runs only on an explicitly approved item with `allow_destructive`), matching jwt-forgery / rate-limit.
- Discover proposes ONE `csrf` plan item per candidate form **only when** `browserRan && AllowDestructive` and a passive candidate exists (mirrors `loginSQLiProposals` gating). Target = the form's resolved action URL.
- Execute (armed = approved `csrf` item + browser + `allow_destructive`): drive the form via a `CaptureFormRequest`-style capture to get the real POST (body+headers), then **replay it twice through the shared engine**:
  - **Control:** the request as captured (token + same-origin) → must be **accepted** (2xx). If it is *not* accepted, the oracle is unclean → concern, no proven finding.
  - **Forged:** the same request with `Origin`/`Referer` set to an off-target attacker origin **and the token field stripped** → if it is **accepted** (2xx, same success shape as the control), CSRF is **proven**; if **rejected** (403 / CSRF error / redirect to login) → protected → no finding.
  - **Destructiveness note:** the state change happens exactly once, and **only on a truly-vulnerable target** (a protected server rejects the forged request, so no mutation). It is the operator-approved form, on dev/staging, under `allow_destructive`. Bound: ≤2 submissions (control + forged).
- A proven hit records via a direct-store path (like `recordJWTFinding`) so it reaches the proven tier; it must **supersede** the passive concern at the same `class+endpoint` (see risk below).

### Gating summary
- Passive concern: no gate (deterministic discover emission, no request) — always available.
- Active proof: `csrf` is switch-gated ⇒ excluded from `--all-safe` and the model-verifier; armed only by explicit `approve --item` + `allow_destructive`. Browser-gated ⇒ dev/staging/local only, never production.

### Redaction
- Deterministic path ⇒ no provider exposure of form/cookie values. Evidence stores the form action, the session-cookie name + `SameSite=None` (never the cookie value), the stripped token field name (never its value), and the forged `Origin`. Reuse the existing redaction helpers for any stored URL.

## Risks / open items for the builder

1. **Concern → proven supersession vs. the first-wins dedup.** `finding.Store`'s first-wins dedup (BACKLOG known residual) could keep the discover-phase concern and drop the execute-phase proven finding at the same `class+endpoint`. The builder must ensure the proven finding supersedes (e.g., the active path updates/replaces the concern, or the concern is withheld when a `csrf` active item is armed for that form). State the chosen mechanism in the implementation.
2. **Capturing an auto-discovered form's POST.** The active proof needs the real submitted request (values + headers). `CaptureFormRequest` today drives a *configured* `FormFlowSpec` (selectors). The builder decides: extend capture to drive a discovered form by its `document.forms` index (preferred — zero-config, matches `SubmitFormByIndex`), or require a `csrf_flow` config for the active tier. The passive concern needs neither (names suffice).
3. **Token deny-list finalization** (names/substrings above) — fail-safe toward suppression.
4. **Success-shape equivalence** for the control-vs-forged comparison: reuse the login-SQLi / `equivalent`-style body/status comparison rather than a bare 2xx check, so a generic error page returned with 200 isn't read as "accepted."
5. **Test fixtures:** a vulnerable fixture (cookie-auth, `SameSite=None`, token-less POST form, no Origin check) and the negative controls (bearer auth; `SameSite=Lax`; token present; Origin-validated server that 403s the forged request) — unit + a `browser_integration` live case, matching the DOM-XSS / login-SQLi test style.

## What this does NOT change

The `allow_destructive` kill-switch, the gating model, the no-FP ethos, and the surface-driven-floor pattern are all reused as-is. CSRF adds one class, one deterministic passive emitter, and one switch-gated active driver.
