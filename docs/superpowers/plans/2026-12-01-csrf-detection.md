# CSRF Detection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Detect genuinely-exploitable CSRF on authenticated state-changing native `<form>` POSTs — an auto-emitted review-tier *concern* plus a switch-gated active cross-origin *proof* — with zero false positives.

**Architecture:** A deterministic passive emitter flags a discovered mutating form when all tight conditions hold (ambient cookie auth + session cookie `SameSite=None` + no anti-CSRF token). A switch-gated active driver reads the form's field values from the DOM (no submit), then replays the request twice through the shared engine with the session cookie attached — control (token, real origin) vs. forged (token stripped, spoofed `Origin`/`Referer`) — and promotes the concern to a proven finding only when the forged request is accepted. Both tiers run under the execute browser (dev/staging only).

**Tech Stack:** Go; `go-rod` (CDP browser); the existing `checks` / `browserrecon` / `httpengine` / `plan` / `finding` packages. Tests: standard `testing` + `testify`; live browser cases behind the `browser_integration` build tag.

**Spec:** `docs/superpowers/specs/2026-12-01-csrf-design.md`

## Global Constraints

- **Class name:** exactly `csrf` (both tiers). Concern = `Unverified=true`, `Verification="concern"`, severity `medium`. Proof = `Unverified=false`, `Verification=""`, severity `high`.
- **Dev/staging only:** both tiers require the execute/discover browser, which runs only under `allow_destructive`. Never production.
- **Active proof bound:** ≤2 state-changing requests per form (control + forged). The DOM value-read submits nothing.
- **Zero-FP conditions (all required to flag):** state-changing method; simple request (native form POST ⇒ form-encoded/multipart ⇒ always true here); ambient **session cookie** present; that session cookie `SameSite=None` (explicit); **no** anti-CSRF token field.
- **Token deny-list (fail-safe toward suppression):** case-insensitive — field name equals one of `csrf_token`, `authenticity_token`, `__requestverificationtoken`, `csrfmiddlewaretoken`, `_csrf`, `xsrf_token`, `_token`, OR contains a substring of `csrf`, `xsrf`, `authenticity`, `requestverification`.
- **Never** log/print/store a cookie value or a token value; evidence carries names and `SameSite=None` only. Reuse existing redaction helpers for any stored URL.
- Follow the existing driver patterns: `checks.RunUnauthExposure` / `CheckLoginSQLiBypass` (deterministic checks), `browserrecon.DOMXSSProber` (optional browser extension via type assertion), `loginSQLiProposals` / `runLoginSQLiCheck` (switch-gated proposal + execute driver).

## Review Focus

- **`SameSite=None` on a non-session cookie** (e.g. analytics) must NOT flag — only a cookie whose name is in `sessionCookieNames` counts. (Task 3 test.)
- **Multiple session cookies, only one `SameSite=None`** must still flag — the cross-site-sendable one is enough. (Task 3 test.)
- **Off-scope form action** must never be probed by the active proof, and should not emit a concern — scope-gate via `pol.Check`. (Task 4 + Task 7 tests.)
- **Forged replay returns 2xx with a denied/error body** must NOT be read as "accepted" — use success-shape equivalence against the control, not a bare 2xx. (Task 6 test.)
- **Empty/whitespace token field value** is treated as token-present (suppress the finding) — the passive tier sees names only, so presence of the field name suffices; the active tier strips the field regardless of value. (Task 3 test.)

---

### Task 1: Capture cookie `SameSite` from CDP (infra fix, spec Issue 2)

**Files:**
- Modify: `internal/browserrecon/rod_browser.go:278` (cookie build in the render snapshot)
- Modify: `internal/browserrecon/rod_auth.go:328` (cookie build in the auth snapshot)
- Create: `internal/browserrecon/cookies.go` (the mapping helper)
- Test: `internal/browserrecon/cookies_test.go`

**Interfaces:**
- Produces: `func cdpSameSite(s proto.NetworkCookieSameSite) http.SameSite` — maps CDP `"Strict"`/`"Lax"`/`"None"`/`""` to `http.SameSiteStrictMode`/`http.SameSiteLaxMode`/`http.SameSiteNoneMode`/`http.SameSiteDefaultMode`. Both cookie-build sites set `SameSite: cdpSameSite(c.SameSite)` on the `http.Cookie` they already construct.

- [ ] **Step 1: Write the failing test** `TestCDPSameSite_Mapping` in `cookies_test.go`: table of the four CDP values → the four `http.SameSite` constants (`"None"` → `http.SameSiteNoneMode`, `""` → `http.SameSiteDefaultMode`).
- [ ] **Step 2: Run it, verify it fails** — Run: `go test ./internal/browserrecon/ -run TestCDPSameSite_Mapping` → FAIL (`cdpSameSite` undefined).
- [ ] **Step 3: Implement `cdpSameSite` in `cookies.go`** — a `switch` on the CDP value. (`proto.NetworkCookieSameSite` constants are `proto.NetworkCookieSameSiteStrict/Lax/None`.)
- [ ] **Step 4: Add `SameSite: cdpSameSite(c.SameSite)` to the `http.Cookie` literal at both build sites** (rod_browser.go, rod_auth.go).
- [ ] **Step 5: Run it, verify it passes** — Run: `go test ./internal/browserrecon/ -run TestCDPSameSite_Mapping` → PASS. Also `go build ./...` → clean.
- [ ] **Step 6: Commit** — `feat(browserrecon): carry cookie SameSite from CDP into captured http.Cookie`

---

### Task 2: Register the `csrf` switch-gated class

**Files:**
- Modify: `internal/plan/plan.go` (`switchGatedClasses` map)
- Test: `internal/plan/plan_test.go`

**Interfaces:**
- Produces: `plan.IsSwitchGated("csrf") == true`; `plan.AutoApprovable(Item{Class:"csrf"}) == false`. The passive concern is a direct `store.Add` (no plan item), so no `readClasses` entry is needed.

- [ ] **Step 1: Write the failing test** `TestCSRF_SwitchGated`: assert `IsSwitchGated("csrf")` and `!AutoApprovable(plan.Item{Class:"csrf"})`.
- [ ] **Step 2: Run it, verify it fails** — Run: `go test ./internal/plan/ -run TestCSRF_SwitchGated` → FAIL.
- [ ] **Step 3: Add `"csrf": true` to `switchGatedClasses`** with a comment (active CSRF proof performs a state-changing cross-origin replay; gated like jwt-forgery/rate-limit).
- [ ] **Step 4: Run it, verify it passes** — Run: `go test ./internal/plan/` → PASS.
- [ ] **Step 5: Commit** — `feat(plan): register switch-gated csrf class`

---

### Task 3: CSRF token detection + passive concern core (deterministic)

**Files:**
- Create: `internal/checks/csrf.go`
- Test: `internal/checks/csrf_test.go`

**Interfaces:**
- Consumes: `browserrecon.Form` (fields `Action, Method string`, `Fields []string`, `Index int`); `sessionCookieNames` (posture.go); `http.Cookie` with `SameSite` (Task 1).
- Produces:
  - `const CSRFCheckID = "csrf"`
  - `func hasCSRFToken(fields []string) bool`
  - `func sessionCookieSameSiteNone(cookies []*http.Cookie) (name string, ok bool)` — returns the first session-named cookie whose `SameSite == http.SameSiteNoneMode`.
  - `func CSRFConcern(form browserrecon.Form, cookies []*http.Cookie) (finding.Finding, bool)` — returns a concern finding + true when: `form` method is non-GET, `hasCSRFToken(form.Fields)` is false, and `sessionCookieSameSiteNone` returns ok. Endpoint = resolved form action (caller passes the already-resolved absolute action, or this resolves against a page URL — pass the resolved action in `form.Action`). Finding: class `csrf`, severity `medium`, `Unverified=true`, `Verification="concern"`, deterministic evidence note naming the action, the `SameSite=None` session-cookie *name*, and "no anti-CSRF token field present — manually verify origin/referer validation".

- [ ] **Step 1: Write the failing tests** `TestCSRFConcern` (table): (a) POST form, no token, one session cookie `SameSite=None` → concern, class `csrf`, `Verification=="concern"`; (b) token field present (`_csrf`) → no concern; (c) session cookie `SameSite=Lax` → no concern; (d) `SameSite=None` on a non-session cookie name only → no concern; (e) no session cookie → no concern; (f) GET form → no concern; (g) two session cookies, one Lax one None → concern. Plus `TestHasCSRFToken` (exact names + substrings + a benign field like `email` → false) and `TestSessionCookieSameSiteNone` (empty-value token field still counts as present is a Task-3 concern-level case: assert a field *named* `csrf_token` suppresses regardless of value — names only).
- [ ] **Step 2: Run them, verify they fail** — Run: `go test ./internal/checks/ -run 'TestCSRFConcern|TestHasCSRFToken|TestSessionCookieSameSiteNone'` → FAIL (undefined).
- [ ] **Step 3: Implement `hasCSRFToken`, `sessionCookieSameSiteNone`, `CSRFConcern`, `CSRFCheckID` in `csrf.go`** — `hasCSRFToken` lower-cases each field and checks the exact set then the substring set; `sessionCookieSameSiteNone` filters by `sessionCookieNames` then `SameSite == http.SameSiteNoneMode`.
- [ ] **Step 4: Run them, verify they pass** — Run: same command → PASS.
- [ ] **Step 5: Commit** — `feat(checks): deterministic CSRF concern core (token + SameSite=None gate)`

---

### Task 4: Emit the passive concern in discover (browser-gated)

**Files:**
- Modify: `cmd/aipentest/phases.go` (discover: after the browser pass, alongside the other passive surfacing near the `SurfaceInjectionConcerns` call ~line 1239)
- Test: `cmd/aipentest/phases_test.go`

**Interfaces:**
- Consumes: the discovered forms from the browser pass (the same forms fed to `browserrecon.FormItems` / `browserForms`), the login `Session.Cookies`, `checks.CSRFConcern`, `pol` (scope), `store.Add`.
- Produces: `func csrfConcerns(forms []browserrecon.Form, cookies []*http.Cookie, pol *policy.Engine) []finding.Finding` in phases.go — maps each form through `checks.CSRFConcern`, dropping any whose resolved action is out of scope (`pol.Check("GET", action)`). Discover calls it only when `browserRan`, adding each via `store.Add`.

- [ ] **Step 1: Write the failing test** `TestCSRFConcerns_SkipsOffScope`: given a vulnerable in-scope form and a `SameSite=None` session cookie it returns one concern; an off-scope-action form returns none.
- [ ] **Step 2: Run it, verify it fails** — Run: `go test ./cmd/aipentest/ -run TestCSRFConcerns_SkipsOffScope` → FAIL.
- [ ] **Step 3: Implement `csrfConcerns` and call it in discover** under the existing `if browserRan` path, after the browser forms + session are available; `store.Add` each finding.
- [ ] **Step 4: Run it, verify it passes** — Run: `go test ./cmd/aipentest/ -run TestCSRFConcerns_SkipsOffScope` → PASS. Also `go build ./...`.
- [ ] **Step 5: Commit** — `feat(cmd): emit CSRF concern from discovered forms in discover`

---

### Task 5: `FormReader` browser primitive — read form values without submitting

**Files:**
- Modify: `internal/browserrecon/forms.go` (the `FormReader` optional interface + JS)
- Modify: `internal/browserrecon/rod_browser.go` (rod implementation on `*rodPage`/page)
- Modify: `internal/browserrecon/fake_browser.go` (fake implementation for unit tests)
- Test: `internal/browserrecon/forms_integration_test.go` (live) + `forms_test.go` (fake)

**Interfaces:**
- Produces:
  - `type FormReader interface { ReadFormValues(ctx context.Context, index int) (FormValues, error) }`
  - `type FormValues struct { Action, Method string; Fields map[string]string }` — every named field's current value (hidden inputs included), by `document.forms` index. Reads only; submits nothing.
  - Rod impl evaluates JS over `document.forms[index].elements` collecting `name → value`. Fake impl returns a scripted `FormValues` from a `FormValuesByIndex map[int]FormValues` field (add it to `FakeBrowser`).

- [ ] **Step 1: Write the failing tests** — fake: `TestReadFormValues_Fake` (scripted values returned by index). Live (`//go:build browser_integration`): `TestReadFormValues_Live` renders an HTML form with a hidden `_csrf=abc` + `email` input and asserts `ReadFormValues` returns both name→value pairs and submits nothing (no new request recorded).
- [ ] **Step 2: Run them, verify they fail** — Run: `go test ./internal/browserrecon/ -run TestReadFormValues_Fake` → FAIL (undefined).
- [ ] **Step 3: Implement the interface, the JS, and both impls.**
- [ ] **Step 4: Run them, verify they pass** — Run: fake test → PASS; `go test -tags browser_integration ./internal/browserrecon/ -run TestReadFormValues_Live` → PASS.
- [ ] **Step 5: Commit** — `feat(browserrecon): FormReader primitive to read form values without submitting`

---

### Task 6: CSRF active check (the proof)

**Files:**
- Modify: `internal/checks/csrf.go`
- Test: `internal/checks/csrf_test.go`

**Interfaces:**
- Consumes: `httpengine.Engine.DoAnonymous(ctx, httpengine.Request{Method,URL,Headers,Body})`; `browserrecon.FormValues` (Task 5); `http.Cookie` session cookies; the success-shape comparison used by the other checks (reuse `equivalent`/`isSuccess` from `accesscontrol.go`, or the login-SQLi `loginSucceeded`-style status+body check — pick the body-aware one so a 200 error page is not "accepted"); `rewriteBody`-style field removal.
- Produces: `func CheckCSRF(ctx context.Context, eng *httpengine.Engine, fv browserrecon.FormValues, cookies []*http.Cookie, forgedOrigin string) (finding.Finding, error)`:
  1. Build a form-encoded body from `fv.Fields`; identify the token field via `hasCSRFToken`-style name match (return zero finding if the form has no token field AND... no — the concern already required no token; here the proof targets forms WITH a token to strip, OR a token-less form where the oracle is origin-validation only. Pin: strip any token field if present; the forged body is the non-token fields).
  2. Build a `Cookie:` header string from `cookies` (`name=value; …`).
  3. **Control:** `DoAnonymous` with method `fv.Method`, url `fv.Action`, headers `{Cookie, Origin=<same-origin>, Content-Type: application/x-www-form-urlencoded}`, full body → must be a success (status 2xx AND not a login/error shape). If not → return zero finding (unclean oracle).
  4. **Forged:** same request but `Origin`/`Referer` set to `forgedOrigin` and the token field removed from the body → if success AND success-shape-equivalent to the control → return a proven `csrf` finding (severity `high`, `Unverified=false`, evidence = the forged `Origin`, the stripped token field name, and the matching success); else zero finding.

- [ ] **Step 1: Write the failing tests** `TestCheckCSRF` with `httptest` fixtures: (a) server that accepts any origin, no token check → **proven**; (b) server that 403s when `Origin != self` → **no finding**; (c) server whose forged response is 200 with a "CSRF denied" body (not equivalent to the control's success) → **no finding**; (d) control itself returns 401/redirect → **no finding** (unclean oracle).
- [ ] **Step 2: Run them, verify they fail** — Run: `go test ./internal/checks/ -run TestCheckCSRF` → FAIL (undefined).
- [ ] **Step 3: Implement `CheckCSRF`** — reuse the chosen success-shape comparator; build the Cookie header; one control + one forged `DoAnonymous`.
- [ ] **Step 4: Run them, verify they pass** — Run: `go test ./internal/checks/ -run TestCheckCSRF` → PASS.
- [ ] **Step 5: Commit** — `feat(checks): active CSRF proof via cross-origin token-stripped replay`

---

### Task 7: Propose + wire the active proof, with concern→proven supersession

**Files:**
- Modify: `internal/finding/store.go` (add `Supersede`)
- Modify: `cmd/aipentest/phases.go` (`csrfProposals` in discover; `runCSRFChecks` in execute, before the agent loop)
- Test: `internal/finding/store_test.go`, `cmd/aipentest/phases_test.go`

**Interfaces:**
- Consumes: `checks.CheckCSRF` (Task 6), `browserrecon.FormReader` (Task 5), the approved plan, the execute browser, the login `Session.Cookies`, `pol`.
- Produces:
  - `func (s *Store) Supersede(ctx context.Context, f Finding) string` — replaces an existing finding with the same `Class|Endpoint` (else adds); used so a proven `csrf` finding overrides the discover-phase concern. Also: when `CheckCSRF` proves the app is **protected** (forged rejected), the driver removes the stale concern (supersede with no finding → add a `Store.Remove(class, endpoint)` or have `runCSRFChecks` call a delete; pin `Remove(class, endpoint string) bool`).
  - `func csrfProposals(forms []browserrecon.Form, cookies []*http.Cookie, cfg *config.Engagement, pol *policy.Engine, browserRan bool) []plan.Item` — one switch-gated `csrf` item (Class `csrf`, Target = resolved form action, carries the form `Index` in `Param`) per concern-qualifying form, only when `browserRan && cfg.AllowDestructive`; scope-checked; `plan.Merge`-dedup'd. Mirrors `loginSQLiProposals`.
  - `func runCSRFChecks(ctx context.Context, approved []plan.Item, b browserrecon.Browser, eng *httpengine.Engine, cookies []*http.Cookie, store *finding.Store)` — for each approved `csrf` item: `FormReader.ReadFormValues(index)` → `CheckCSRF(...)` → on proven, `store.Supersede`; on clean-protected, `store.Remove`; errors logged (redacted) and skipped. Runs **before** `ag.Run` (alongside `runLoginSQLiCheck`).

- [ ] **Step 1: Write the failing tests** — `TestStore_Supersede` (adds when absent; replaces the same class+endpoint; `TestStore_Remove` deletes it). `TestCSRFProposals_Gated` (no item unless `browserRan && AllowDestructive`; off-scope action dropped; item is `csrf`/switch-gated/not auto-approvable).
- [ ] **Step 2: Run them, verify they fail** — Run: `go test ./internal/finding/ ./cmd/aipentest/ -run 'TestStore_Supersede|TestStore_Remove|TestCSRFProposals_Gated'` → FAIL.
- [ ] **Step 3: Implement `Store.Supersede`/`Store.Remove`, `csrfProposals`, `runCSRFChecks`;** wire `csrfProposals` into the discover `plan.Merge` block and `runCSRFChecks(...)` into execute before `ag.Run` (next to `runLoginSQLiCheck`). Gate discover's passive `csrfConcerns` (Task 4) to still emit; the active driver supersedes/removes as resolved.
- [ ] **Step 4: Run them, verify they pass** — Run: same command → PASS. Then the whole suite serial: `go test ./... -p 1` → PASS (the ratelimit parallel flake is pre-existing; serial is green).
- [ ] **Step 5: Commit** — `feat(cmd,finding): switch-gated active CSRF proof with concern supersession`

---

## Self-Review

**1. Spec coverage** — Class/tiers (Tasks 2,3,6); tight oracle 1–5 (Task 3 conditions + Task 6 preflight-note); surface = native form (Tasks 3–5); SameSite capture Issue 2 (Task 1); authenticated replay Issue 3 (Task 6 Cookie header; decision 1a browser-gating across Tasks 4,7); supersession risk #1 (Task 7); capture-by-index risk #2 (Task 5 `ReadFormValues`); token deny-list risk #3 (Task 3); success-shape risk #4 (Task 6 test c); fixtures risk #5 (Tasks 3,6 + live 5). All covered.

**2. Step scan** — Each code step carries a signature + file; bodies are omitted except where the test fixes behavior. No "handle edge cases" lines.

**3. Type consistency** — `FormValues{Action,Method,Fields}` defined in Task 5, consumed in Task 6/7; `CSRFCheckID`, `hasCSRFToken`, `sessionCookieSameSiteNone`, `CSRFConcern` defined Task 3, used Tasks 4,7; `CheckCSRF` signature identical in Tasks 6 and 7; `Store.Supersede`/`Remove` defined and used in Task 7.

**4. Review Focus** — Five items listed; each pinned to a task test (non-session None cookie → T3; multi-cookie → T3; off-scope → T4/T7; 200-denied body → T6c; empty token value → T3).

**5. Proportion** — Seven tasks across infra, detection core, browser primitive, two wiring points, gating, active proof; bodies replaced by signatures + test names. In proportion to a dense one-page spec touching six packages.
