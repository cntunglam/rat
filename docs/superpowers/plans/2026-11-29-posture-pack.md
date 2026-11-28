# Passive Security-Posture Pack Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add passive security-posture checks (security headers, cookie flags, CORS) as deterministic, gated native checks that produce verified findings on the normal discover→approve→execute→report rails.

**Architecture:** A new `internal/checks` posture family mirrors the `StackCheck` pattern but returns *multiple* findings per probe. Posture items are proposed deterministically per in-scope host in discover (non-mutating → cleared by `--all-safe`), and executed by a **deterministic sweep** in `runExecute` (after the agent loop) — no dependence on the model calling a tool. Findings flow into the existing store/report unchanged.

**Tech Stack:** Go 1.25; `internal/httpengine` (GET with custom headers, anonymous + per-account), `internal/finding`, `internal/plan`. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-29-posture-pack-design.md` (read it; this plan argues from it, including resolutions R1–R7).

## Global Constraints

- **Go 1.25; no new dependencies.**
- **Non-destructive only:** every probe is a GET. The CORS check adds only an `Origin` *request* header. No writes, no payloads, no state change.
- **Native-verified:** posture findings set `Unverified: false`. `Active` is NOT set by the check — `runExecute`'s existing `store.MarkActiveExcept(preRun)` marks findings produced this phase (R4).
- **Reuse, don't modify:** reuse `rootURL` (checks pkg) and the `StackCheck`/`ProposedItem` shapes. Do **not** change existing stack checks or the `StackCheck` struct.
- **Item class = family (R1):** a posture `plan.Item.Class` is the CheckID family (`security-headers`/`cookie-security`/`cors`); the *findings* carry the fine classes (`missing-csp`, …). Items are `Mutating: false`.
- **Dedupe (R2):** `finding.Store.Add` keys on `Class|Endpoint` (first-wins). Header and CORS findings differ by class; **per-cookie** findings share a class, so their `Endpoint` must encode the cookie name.
- **2xx-only / N/A (R5,R6):** grade only a successful (2xx) content response; a non-2xx/redirect-final response yields no findings (N/A = omit; no error).
- **HTTPS-only controls:** HSTS and cookie `Secure` are N/A (skipped) when the target scheme is `http`.

## Review Focus

- **Soft-404 / SPA-shell / non-2xx responses** must never produce a posture finding — a header/cookie/CORS verdict is only drawn from a real 2xx response. (Task 1 `TestSecurityHeaders_Non2xxIsNA`; Task 3 `TestCORS_NonReflectingIsClean`.)
- **Multiple cookies colliding on `Class|Endpoint`** — two session cookies both missing `HttpOnly` must yield two findings, not one. (Task 2 `TestCookieSecurity_TwoCookiesBothReported`.)
- **HTTP vs HTTPS** — over plain `http`, HSTS and cookie `Secure` must be N/A, not findings (no false positives on local http targets like Juice Shop). (Task 1 `TestSecurityHeaders_HSTSNAOverHTTP`; Task 2 `TestCookieSecurity_SecureNAOverHTTP`.)
- **Flattened `Set-Cookie`** — the engine flattens response headers, so multiple `Set-Cookie` values arrive joined in one header string; parsing must still isolate each cookie. (Task 2 `TestCookieSecurity_ParsesFlattenedMultiCookie`.)
- **No account/session configured** — the authenticated cookie probe must be skipped cleanly (no crash, no spurious finding). (Task 2 `TestCookieSecurity_NoAccountSkipsAuthProbe`; Task 5 `TestPostureSweep_NoAccounts`.)
- **CORS `ACAO:*` + credentials is not exploitable** (browsers reject it) — do not escalate wildcard; only *reflected-origin* + `ACAC:true` escalates to High. (Task 3 `TestCORS_WildcardNotEscalatedByCredentials`, `TestCORS_ReflectedWithCredentialsIsHigh`.)

---

### Task 1: Posture contract, registry, proposals, and the `security-headers` check

**Files:**
- Create: `internal/checks/posture.go`
- Test: `internal/checks/posture_test.go`

**Interfaces:**
- Consumes: `httpengine.Engine` (`DoAnonymous`), `finding.Finding`/`Evidence`, `plan.Item`/`plan.NewID`/`plan.StatusProposed`, `rootURL` (same package).
- Produces (relied on by Tasks 2–5):
  - `type PostureCheck struct { ID string; Run func(ctx context.Context, eng *httpengine.Engine, target, accountID string) ([]finding.Finding, error) }` — `Run` returns one finding per distinct misconfiguration (empty slice = clean/N/A); a non-nil error is an engine/transport failure only.
  - `var PostureRegistry = map[string]PostureCheck{...}` with key `"security-headers"` (Tasks 2–3 add `"cookie-security"`, `"cors"`).
  - `func PostureCheckIDs() []string` — the registry keys **sorted**, for deterministic proposal order.
  - `func PostureProposedItem(checkID, target string) (plan.Item, bool)` — `{ID: plan.NewID(), Class: checkID, Target: target, CheckID: checkID, Mutating: false, Status: plan.StatusProposed}`; false for an unknown checkID.
  - `func isHTTPS(target string) bool` — scheme is `https` (helper for HTTPS-only controls).

- [ ] **Step 1: Write failing tests** (httptest servers)

```go
func TestPostureProposedItem_NonMutatingProposed(t *testing.T) // known checkID -> Mutating==false, Status==Proposed, Class==CheckID==checkID; unknown -> ok==false.
func TestSecurityHeaders_FlagsMissing(t *testing.T)   // response missing CSP, X-Content-Type-Options, Referrer-Policy -> findings include classes missing-csp, missing-x-content-type-options, missing-referrer-policy; each Unverified==false, Endpoint==rootURL, Evidence non-empty.
func TestSecurityHeaders_PresentHeadersNoFinding(t *testing.T) // all headers present/strong -> no finding for them.
func TestSecurityHeaders_HSTSNAOverHTTP(t *testing.T)  // http target missing HSTS -> NO missing-hsts finding; https target missing HSTS -> missing-hsts present.
func TestSecurityHeaders_Non2xxIsNA(t *testing.T)      // server returns 404 -> empty slice, nil error (no finding from a non-2xx response).
```

- [ ] **Step 2: Run tests, verify they fail** (`go test ./internal/checks/ -run TestSecurityHeaders`), then implement.

- [ ] **Step 3: Implement `posture.go`.** `security-headers` Run: `GET rootURL(target)` via `eng.DoAnonymous`; if `ev.Response.Status` is not 2xx, return `(nil, nil)`. Grade (case-insensitive header lookup over `ev.Response.Headers`), emitting one finding per gap with the class/severity below; attach `ev` as evidence, `Unverified:false`.

| Class | Condition | Severity |
|---|---|---|
| `missing-csp` | no `Content-Security-Policy` | medium |
| `missing-hsts` | no `Strict-Transport-Security` (HTTPS target only) | medium |
| `missing-x-frame-options` | no `X-Frame-Options` | medium |
| `missing-x-content-type-options` | `X-Content-Type-Options` != `nosniff` | medium |
| `missing-referrer-policy` | no `Referrer-Policy` | low |
| `missing-permissions-policy` | no `Permissions-Policy` | low |

  Give each finding a clear `Title`/`Consequence`/`Remediation` (a small per-class metadata table, mirroring `stackFindingMeta`). `accountID` is unused here.

- [ ] **Step 4: Run tests, verify pass.**
- [ ] **Step 5: Commit** `feat: posture-check contract, registry, and security-headers check`.

---

### Task 2: `cookie-security` check (anonymous + authenticated)

**Files:**
- Modify: `internal/checks/posture.go`, `internal/checks/posture_test.go`

**Interfaces:**
- Consumes: `eng.DoAnonymous` and `eng.Do(accountID, req)` (authenticated), the Task-1 contract.
- Produces: registers `"cookie-security"` in `PostureRegistry`.
  - Grades `Set-Cookie` on BOTH the anonymous response and, when `accountID != ""`, an authenticated `GET rootURL(target)` via `eng.Do(accountID, ...)`.
  - Only **session-ish** cookies are graded: name (case-insensitive) in `{session, sess, sid, sessionid, jwt, token, auth, connect.sid, phpsessid, jsessionid, asp.net_sessionid}`.
  - Per session cookie, emit findings for missing flags: `cookie-no-httponly` (high), `cookie-no-secure` (high; HTTPS target only), `cookie-no-samesite` (medium). **Endpoint = `rootURL(target) + " (cookie: " + name + ")"`** so per-cookie findings never collide on the dedupe key (R2).

- [ ] **Step 1: Write failing tests**

```go
func TestCookieSecurity_FlagsMissingOnSessionCookie(t *testing.T) // Set-Cookie: sid=x (no flags) -> cookie-no-httponly + cookie-no-samesite (http: no secure); endpoints contain "(cookie: sid)".
func TestCookieSecurity_FullyFlaggedCookieClean(t *testing.T)     // Set-Cookie: sid=x; HttpOnly; Secure; SameSite=Lax over https -> no finding.
func TestCookieSecurity_NonSessionCookieIgnored(t *testing.T)     // Set-Cookie: _ga=x (no flags) -> no finding (not session-ish).
func TestCookieSecurity_TwoCookiesBothReported(t *testing.T)      // two session cookies both missing HttpOnly -> two cookie-no-httponly findings (distinct endpoints).
func TestCookieSecurity_ParsesFlattenedMultiCookie(t *testing.T)  // two Set-Cookie headers arriving flattened into one value are both parsed.
func TestCookieSecurity_SecureNAOverHTTP(t *testing.T)            // http target, session cookie without Secure -> NO cookie-no-secure finding.
func TestCookieSecurity_AuthProbeGradesPostLoginCookie(t *testing.T) // anonymous "/" sets no cookie; authenticated "/" (via a test account) sets an unflagged session cookie -> finding present (auth probe ran).
func TestCookieSecurity_NoAccountSkipsAuthProbe(t *testing.T)     // accountID=="" -> only the anonymous probe runs, no crash.
```

- [ ] **Step 2–5:** fail → implement (a `parseSetCookie` helper that isolates each cookie from the flattened header and reads its flags) → `go test ./internal/checks/` → commit `feat: cookie-security posture check (anonymous + authenticated)`.

---

### Task 3: `cors` check

**Files:**
- Modify: `internal/checks/posture.go`, `internal/checks/posture_test.go`

**Interfaces:**
- Consumes: `eng.DoAnonymous` with a custom `Origin` header (`httpengine.Request{Method:"GET", URL: rootURL(target), Headers: map[string]string{"Origin": corsTestOrigin}}`).
- Produces: registers `"cors"`; `const corsTestOrigin = "https://aipentest-cors-probe.example"`.
  - Read `ACAO = Response.Headers["Access-Control-Allow-Origin"]`, `ACAC = Response.Headers["Access-Control-Allow-Credentials"]` (case-insensitive).
  - `ACAO == "*"` → `cors-wildcard` (medium). **Not** escalated by credentials (R7).
  - `ACAO == corsTestOrigin` (reflected) → `cors-origin-reflected` (medium; **high** when `ACAC == "true"`).
  - Endpoint = `rootURL(target)`.

- [ ] **Step 1: Write failing tests**

```go
func TestCORS_WildcardReported(t *testing.T)                    // ACAO:* -> cors-wildcard, severity medium.
func TestCORS_ReflectedOriginReported(t *testing.T)             // ACAO echoes corsTestOrigin -> cors-origin-reflected, medium.
func TestCORS_ReflectedWithCredentialsIsHigh(t *testing.T)      // reflected + ACAC:true -> cors-origin-reflected, severity high.
func TestCORS_WildcardNotEscalatedByCredentials(t *testing.T)   // ACAO:* + ACAC:true -> cors-wildcard stays medium (browsers reject *+creds).
func TestCORS_NonReflectingIsClean(t *testing.T)                // no ACAO, or ACAO a fixed unrelated origin -> no finding.
```

- [ ] **Step 2–5:** fail → implement → `go test ./internal/checks/` → commit `feat: CORS posture check`.

---

### Task 4: Deterministic per-host proposals in discover

**Files:**
- Modify: `cmd/aipentest/phases.go`, `cmd/aipentest/phases_test.go`

**Interfaces:**
- Produces: `func postureCheckProposals(targets []string, pol *policy.Engine) []plan.Item` — for each in-scope target (same `pol.Check("GET", t).Allowed` gate as `stackCheckProposals`), one `checks.PostureProposedItem` per `checks.PostureCheckIDs()`.
- Call it in `runDiscover` and merge the result into the proposed plan exactly as `stackCheckProposals` output is merged (via `plan.Merge`), so posture items appear as proposed, non-mutating plan items.

- [ ] **Step 1: Write failing tests**

```go
func TestPostureProposals_OnePerCheckPerInScopeHost(t *testing.T) // 1 in-scope target -> len == len(PostureCheckIDs()); all Mutating==false, Status==Proposed.
func TestPostureProposals_SkipsOutOfScope(t *testing.T)           // out-of-scope target -> no posture items.
func TestDiscover_ProposesPostureItems(t *testing.T)             // runDiscover (browser off, fake provider) -> the saved plan contains the posture family items.
```

- [ ] **Step 2–5:** fail → implement → `go test ./cmd/aipentest/` → commit `feat: propose posture checks per in-scope host in discover`.

---

### Task 5: Deterministic posture sweep in execute

**Files:**
- Modify: `cmd/aipentest/phases.go`, `cmd/aipentest/phases_test.go`

**Interfaces:**
- Produces: `func runPostureChecks(ctx context.Context, approved []plan.Item, eng *httpengine.Engine, accountID string, store *finding.Store)` — for each approved item whose `CheckID` is in `checks.PostureRegistry`, run the check and `store.Add` each returned finding; a check error is logged (redacted) and skipped, never fatal.
- Wire into `runExecute`: after `ag.Run(ctx)` and **before** `store.MarkActiveExcept(preRun)` (so posture findings are marked `Active`), call `runPostureChecks(ctx, approved, eng, primaryAccountID, store)` where `primaryAccountID` is `cfg.Accounts[0].ID` when present, else `""`.

- [ ] **Step 1: Write failing tests** (fake engine/httptest target; the agent loop can be a no-op provider)

```go
func TestPostureSweep_ApprovedItemRecordsFindings(t *testing.T) // an approved security-headers item against a header-less target -> store gains the posture findings, each Active==true (post MarkActiveExcept) and Unverified==false.
func TestPostureSweep_UnapprovedItemSkipped(t *testing.T)       // a proposed-but-not-approved posture item -> no posture findings recorded.
func TestPostureSweep_NoAccounts(t *testing.T)                  // cfg with no accounts -> sweep runs (accountID==""), no crash.
func TestPostureSweep_CheckErrorNonFatal(t *testing.T)          // an engine error from a check -> logged, execute still completes.
```

- [ ] **Step 2–5:** fail → implement → `go test ./...` (whole suite green) → commit `feat: deterministic posture-check sweep in execute`.

---

## Notes

- **Active flag:** posture findings are added between the `preRun` snapshot and `store.MarkActiveExcept(preRun)` in `runExecute`, so they inherit `Active:true` automatically — do not set it in the checks.
- **Budget:** every posture GET goes through `eng`, charging the shared request budget and scope-gated like all other traffic; a budget-exhausted check returns an engine error → logged and skipped (Task 5).
- **Residual (documented in the spec):** apps with non-cookie sessions (Juice Shop's JWT in localStorage) set no session cookie, so `cookie-security` yields nothing there; and `Set-Cookie` flattening is parsed best-effort (Review Focus).
- **Out of scope (v1):** TLS/redirect checks, verbose-error disclosure, and automated `/api/Challenges` scoring.
