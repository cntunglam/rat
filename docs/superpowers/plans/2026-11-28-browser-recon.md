# Browser-Recon Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a headless-Chrome (CDP) discovery source to the discover phase that renders SPAs, scope-gates every browser request at the interceptor, harvests the real runtime endpoint surface, drives login to capture a session, classifies forms into plan items, and adds a DOM-XSS execute-phase check — all plugging into the Project-1 pipeline and gate.

**Architecture:** A new `internal/browserrecon` package behind an injectable `Browser` interface (go-rod impl + fake). A mandatory, fail-closed hijack handler gates every request through the policy engine and counts it against the per-engagement budget; a locked-down launch closes non-hijackable escape paths. The discover handler runs the browser pass when enabled, merging harvested endpoints into `recon.Surface`, binding a captured session to an `Account`, and proposing form `plan.Item`s; an execute-phase `run_dom_xss` tool is gated like the other intrusive checks.

**Tech Stack:** Go 1.25, stdlib + testify, `github.com/go-rod/rod` v0.116.2 (pure Go, cgo-free; stays on go 1.25). Module `github.com/lamcao/aipentest`.

**Spec:** `docs/superpowers/specs/2026-11-28-browser-recon-design.md` (read it alongside this plan).

## Global Constraints

- **Interception is mandatory and fail-closed.** The browser launches with request hijacking installed BEFORE navigation; the handler aborts any request failing **scope** (`policy.Engine` host-in-scope / `CheckIP`) or `blocked_paths`, continues in-scope ones. If hijacking cannot be installed, the browser pass does NOT run (fall back to static recon) — it never runs ungated.
- **Scope, not full `policy.Check`, at the interceptor.** Page-initiated requests are scope-gated only (an in-scope page's own writes on load go through — accepted property). Tool-initiated mutating form submissions never happen in discover; they are `plan.Item`s run only in execute behind the approved-plan gate. The login submit is exempt auth infrastructure, scope-gated.
- **Lockdown launch (second layer):** service workers disabled, background/telemetry networking disabled, new-target/popup creation blocked — closing the escape paths the CDP Fetch interceptor cannot pause that DO have a disabling Chrome flag. **Residual (not closed):** CDP Fetch cannot gate WebSocket (ws/wss) handshakes or `<link rel=preconnect>`/dns-prefetch — these open a connection with no interceptable request and have no disabling flag, so a rendered in-scope page could open one to an out-of-scope host. The browser pass ships **opt-in** and surfaces this to the operator at runtime via `KnownScopeLimitation`; it is not a guarantee that no WebSocket/preconnect request escapes the gated path.
- **Browser requests count against the per-engagement request budget** (the same counter `httpengine` uses); budget exhaustion stops further browser requests.
- **Session secrets masked before the provider; stored local only** (workspace), never logged raw. A captured session binds to the `Account` whose credentials drove the login (augments its cookies/bearer; no new identity).
- **Chromium required pre-installed; rod's auto-download is DISABLED.** Detection is which-binary; absent ⇒ skip the browser pass (graceful degradation), never a hard failure.
- **Browser pass is opt-in** (config flag, default off). Unit tests use the fake `Browser`; live browser tests are behind `//go:build browser_integration` against a local fixture SPA — never a third-party site, never network.
- No cgo; no new go-directive bump (go-rod is pure Go on go 1.25).

## Review Focus

- **An out-of-scope browser request is not aborted at the interceptor** → scope/NDA breach. → Task 2 test (`TestHijack_AbortsOutOfScope`) + `browser_integration` escape test.
- **A session secret (captured cookie/token) reaches the provider unredacted.** → Task 4 test (`TestSession_MaskedBeforeProvider`).
- **A mutating form is submitted without an approved plan item.** → Task 5 test (`TestForms_MutatingAreProposedNotDriven`) + Task 7 gate test.
- **Browser requests bypass the engagement request budget.** → Task 2 test (`TestHijack_CountsAgainstBudget`).
- **Chrome absent causes a hard failure instead of a graceful skip.** → Task 1 test (`TestChromeAvailable_FalseSkipsGracefully`).

---

## Task 1: `Browser` interface + rod impl + fake + degradation detection

**Files:** Create `internal/browserrecon/browser.go`, `internal/browserrecon/rod_browser.go` (`//go:build browser_integration` for the live-driving parts where practical), `internal/browserrecon/fake_browser.go`, `internal/browserrecon/browser_test.go`; modify `go.mod`/`go.sum`.

**Interfaces:**
- Produces:
  - `type Request struct { Method, URL string; ResourceType string }`
  - `type ScriptBody struct { URL, Body string }`
  - `type Session struct { Cookies []*http.Cookie; LocalStorage map[string]string; BearerToken string }`
  - `type Page interface { InterceptedRequests() []Request; Links() []string; Scripts() []ScriptBody; Session() Session }`
  - `type Browser interface { Render(ctx context.Context, url string) (Page, error); Close() error }`
  - `func ChromeAvailable() bool` — which-binary detection via `rod/lib/launcher.LookPath()` (NOT a download); returns false if no local Chrome/Chromium.
  - `func NewRodBrowser(opts Options) (Browser, error)` — rod-backed; **disables the auto-download** (uses the discovered/ configured binary path only); returns an error (not a download) when no binary. `type FakeBrowser struct { Pages map[string]fakePage }` for unit tests.
- The hijack install + scope gating are Task 2 (Options carries the gate + budget hooks); Task 1 just establishes the abstraction, the fake, and binary detection.

- [ ] **Step 1: Write failing tests** (`browser_test.go`, unit — no real browser)
```go
func TestFakeBrowser_RenderReturnsPage(t *testing.T) // FakeBrowser with a canned page → Render returns its InterceptedRequests/Links/Scripts/Session.
func TestChromeAvailable_FalseSkipsGracefully(t *testing.T) // with the binary lookup stubbed empty, ChromeAvailable()==false and NewRodBrowser returns an error, not a panic/download.
func TestSession_Shape(t *testing.T) // Session round-trips cookies/localStorage/bearer.
```
- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the interfaces, `FakeBrowser`, `ChromeAvailable`, and `NewRodBrowser` with auto-download disabled. `go mod tidy` (confirm go-rod is cgo-free and the go directive stays 1.25; if a transitive dep bumps it, pin as we did for modernc — STOP and report if unavoidable).
- [ ] **Step 4: Run `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: browser abstraction (rod impl, fake, chrome detection)`.

---

## Task 2: Scope-gated interception + lockdown (the core safety task)

**Files:** Modify `internal/browserrecon/rod_browser.go`, `internal/browserrecon/browser.go` (Options), add `internal/browserrecon/hijack.go`, `internal/browserrecon/hijack_test.go`; add `internal/httpengine` external-request counting if not already exposed.

**Interfaces:**
- Consumes: `policy.Engine` (host-in-scope / `CheckIP` + `blocked_paths`), and a budget counter.
- Produces:
  - `type Options struct { Pol *policy.Engine; Budget BudgetCounter; ChromePath string }` where `type BudgetCounter interface { TakeRequest() bool }` (returns false when the engagement budget is exhausted). `httpengine.Engine` satisfies it (add `func (e *Engine) TakeRequest() bool` that increments the shared request counter and reports whether the cap still allows it — reuse the Task-5 `used`/`max` counter).
  - `func gateDecision(pol *policy.Engine, budget BudgetCounter, req Request) (allow bool, reason string)` — unit-testable pure decision: deny if out-of-scope/blocked-path, deny if budget exhausted, else allow; increments the budget on allow. Returns the reason for the abort tally.
  - The rod hijack handler (installed before navigation) calls `gateDecision`; `allow` → `Continue`, else `Abort`. Aborts are tallied (`(Browser).AbortedOutOfScope() int` or returned on the Page).
  - **Lockdown launch flags:** disable service workers, background networking, popups/new-targets (rod `launcher` flags), so non-hijackable traffic cannot escape.

- [ ] **Step 1: Write failing tests**
```go
func TestHijack_AbortsOutOfScope(t *testing.T)   // gateDecision with an off-scope host → allow=false; in-scope → true.
func TestHijack_AbortsBlockedPath(t *testing.T)  // a blocked_paths match → allow=false.
func TestHijack_CountsAgainstBudget(t *testing.T) // a fake BudgetCounter returning false after N → the (N+1)th in-scope request is denied (budget).
func TestEngine_TakeRequestCountsAndCaps(t *testing.T) // httpengine: TakeRequest increments used; returns false at max.
```
- [ ] **Step 2–5:** fail → implement (gateDecision + httpengine.TakeRequest + the rod handler install + lockdown flags) → `go test ./...` → commit `feat: scope-gated browser interception with budget + lockdown`.
- [ ] **Step 6 (integration, behind tag):** a `//go:build browser_integration` test driving real Chrome against a local fixture page that references an out-of-scope host, asserting zero requests reached the off-scope host (the escape test). Run `go test -tags browser_integration ./internal/browserrecon/` when Chrome is present; it is skipped otherwise.

---

## Task 3: Discovery harvest → `recon.Surface`

**Files:** Create `internal/browserrecon/harvest.go`, `internal/browserrecon/harvest_test.go`.

**Interfaces:**
- Consumes: a rendered `Page`, the existing `recon` JS/endpoint/secret harvest helpers (reuse, do not duplicate the regexes).
- Produces:
  - `func Harvest(ctx context.Context, b Browser, startURLs []string, pol *policy.Engine, maxDepth int) (recon.Surface, error)` — render each in-scope start URL; collect intercepted XHR/fetch URLs (the runtime API surface) as endpoints; follow same-origin in-scope DOM links to `maxDepth`; run the loaded `Scripts()` bodies through the recon secret/endpoint harvest. Returns a `recon.Surface` fragment (Endpoints + FrontendSecrets) to be merged with static recon (dedup by the existing `recon` dedup rules).
  - `func MergeSurface(static, browser recon.Surface) recon.Surface` — union + dedup Endpoints and FrontendSecrets.

- [ ] **Step 1: Write failing tests** (FakeBrowser with canned intercepted requests + links + script bodies)
```go
func TestHarvest_SurfacesRuntimeXHREndpoints(t *testing.T) // intercepted fetch("/api/x") → Endpoints contains /api/x even when in no static link.
func TestHarvest_FollowsSameOriginLinksBounded(t *testing.T) // same-origin links within depth harvested; cross-origin / beyond depth not.
func TestHarvest_HarvestsScriptSecrets(t *testing.T) // a script body with an AKIA… → FrontendSecrets.
func TestMergeSurface_Dedups(t *testing.T)
```
- [ ] **Step 2–5:** fail → implement → `go test ./...` → commit `feat: browser discovery harvest merged into recon surface`.

---

## Task 4: Authentication — `Login`/`Session` + inject `Account` + masking

**Files:** Create `internal/browserrecon/auth.go`, `internal/browserrecon/auth_test.go`; modify `internal/config/config.go` (+`config_test.go`) for `LoginSpec`.

**Interfaces:**
- Consumes: `Browser`/`Page`, `config.Account`, `llm.Redact`.
- Produces:
  - `config`: `type LoginSpec struct { URL, Username, Password string; UserField, PassField, SubmitField string `yaml:",omitempty"` }` (selectors optional — empty means heuristic) on `Engagement` (e.g. `BrowserLogin LoginSpec`). Credentials resolved from env where configured (never logged).
  - `func Login(ctx context.Context, b Browser, spec LoginSpec) (Session, error)` — navigate to `spec.URL`; locate the username/password/submit fields by the supplied selectors OR heuristic (name/type/placeholder match for username/email/password); fill + submit; capture the resulting `Session` (cookies/localStorage/bearer).
  - `func (s Session) ToAccount(base config.Account) config.Account` — bind the session to an existing account (augment its `Cookies`/`BearerToken`), no new identity.
  - `func InjectAccount(b Browser, acct config.Account)` — set the account's cookies/bearer into the browser context (the inverse path: authenticated recon without a login flow).
  - `func (s Session) Masked() Session` / a masking helper so any session summary reaching the provider is redacted via `llm.Redact`; the raw session stays local.

- [ ] **Step 1: Write failing tests** (FakeBrowser scripted login)
```go
func TestLogin_HeuristicFieldsCaptureSession(t *testing.T) // a fake login page → Login fills detected fields, returns a Session with the post-login cookie.
func TestLogin_SelectorOverride(t *testing.T) // explicit selectors used when provided.
func TestSession_MaskedBeforeProvider(t *testing.T) // a Session carrying a secret cookie/bearer → the masked form has no raw value (via llm.Redact).
func TestSession_ToAccountBindsNotNewIdentity(t *testing.T) // ToAccount augments the base account's creds, keeps its ID/Role.
```
- [ ] **Step 2–5:** fail → implement → `go test ./...` → commit `feat: browser-driven login, session capture, account binding`.

---

## Task 5: Form discovery + classification → `plan.Item`

**Files:** Create `internal/browserrecon/forms.go`, `internal/browserrecon/forms_test.go`.

**Interfaces:**
- Consumes: a rendered `Page` (forms), `plan.Classify(class, method)`, `plan.Item`.
- Produces:
  - `type Form struct { Action, Method string; Fields []string }` and `func (p Page) Forms() []Form` (add `Forms()` to the `Page` interface + fake).
  - `func FormItems(forms []Form, pageURL string) []plan.Item` — for each form, derive a class (e.g. `"form-submit"`), `Target` = the resolved action URL, `Param` = a representative field, `Mutating = plan.Classify(class, form.Method)` (POST/PUT/PATCH/DELETE ⇒ mutating), `Status = StatusProposed`. **Non-mutating** forms may be driven during discovery; **mutating** forms are only proposed — never submitted in discover.

- [ ] **Step 1: Write failing tests**
```go
func TestFormItems_MutatingMethodProposed(t *testing.T)  // a POST form → plan.Item Mutating==true, Status proposed.
func TestFormItems_GetFormNonMutating(t *testing.T)       // a GET form → Mutating==false.
func TestForms_MutatingAreProposedNotDriven(t *testing.T) // the discover-side driver submits only non-mutating forms; a mutating form is proposed, never submitted (assert no submit request for it).
```
- [ ] **Step 2–5:** fail → implement → `go test ./...` → commit `feat: browser form discovery and plan-item classification`.

---

## Task 6: Pipeline integration — browser pass in discover (opt-in)

**Files:** Modify `cmd/aipentest/phases.go` (`runDiscover`), `cmd/aipentest/phases_test.go`; modify `internal/config/config.go` (browser-enable flag); modify `internal/workspace/workspace.go` (persist the captured session).

**Interfaces:**
- `config.Engagement` gains `BrowserRecon bool `yaml:"browser_recon"`` (default false) and `ChromePath string `yaml:"chrome_path,omitempty"``; plus the `LoginSpec` from Task 4.
- `runDiscover`: when `cfg.BrowserRecon` AND `browserrecon.ChromeAvailable()`: build a `Browser` (scope-gated Options from Task 2, budget = the engine), optionally `Login`/`InjectAccount`, `Harvest` → `MergeSurface` with static recon, append `FormItems` to the proposed plan (`plan.Merge`), persist the captured session (`workspace.SaveSession`, masked for any provider-bound summary). Chrome absent or `BrowserRecon` false ⇒ exactly today's static-only discover (graceful).
- `workspace`: `SaveSession`/`LoadSession` (`session.json`, local only).

- [ ] **Step 1: Write failing tests** (fake `Browser` injected via a test seam, fake provider)
```go
func TestDiscover_BrowserPassMergesRuntimeEndpoints(t *testing.T) // browser_recon on + fake Browser with a runtime XHR endpoint → the discover surface/plan reflects it; form items proposed.
func TestDiscover_BrowserDisabledUnchanged(t *testing.T)          // browser_recon off → identical to static-only discover.
func TestDiscover_ChromeAbsentDegradesGracefully(t *testing.T)    // enabled but ChromeAvailable()==false → discover completes static-only, no crash, clear note.
```
- [ ] **Step 2–5:** fail → implement (inject the Browser behind a test-overridable seam like `openKB`) → `go test ./...` → commit `feat: wire opt-in browser-recon into the discover phase`.

---

## Task 7: DOM-XSS execute-phase gated check

**Files:** Create `internal/browserrecon/domxss.go`, `internal/browserrecon/domxss_test.go`; modify `internal/agent/agent.go`/`tools.go` (the `run_dom_xss` execute tool + gate), `internal/agent/agent_test.go`; thread the session into execute via `cmd/aipentest/phases.go`.

**Interfaces:**
- Consumes: a `Browser` (built in execute when `BrowserRecon` on), the execute gate (`approvedFor`/`plan.Matches`), the persisted session (re-login if expired — exempt auth infrastructure).
- Produces:
  - `func CheckDOMXSS(ctx context.Context, b Browser, target, param string) (hit bool, ev finding.Evidence, err error)` — inject a uniquely-marked payload into `param` and confirm it reaches and executes in a DOM sink (the marker observed executing), non-destructive. Evidence = the browser-captured observation.
  - Agent `run_dom_xss` execute-phase tool (args `{target, param}`): class is the registry/tool-derived `"dom-xss"` (NEVER from model args); hard-gated against an approved `plan.Item` matching `(canonClass("dom-xss"), target, param)` (reuse the execute gate, extended as stack checks did). A hit records a **native-verified** finding (`Unverified=false`). No approved match ⇒ refusal, no browser action.
  - **Proposals:** `dom-xss` plan items are proposed in the discover phase by the model via the existing `propose_action` tool (it sees the browser-harvested endpoints/forms/params) — no new proposal mechanism. Register `dom-xss` in `plan.Classify`'s read-oriented set (or ensure the proposed item is `Mutating:false`) so `approve --all-safe` and the default-safe model gate accept it (a marked-payload DOM read is non-destructive) — test it (`TestDOMXSS_ClassifiedNonMutating`).

- [ ] **Step 1: Write failing tests** (FakeBrowser scripted sink)
```go
func TestDOMXSS_DetectsSinkExecution(t *testing.T)       // fake page where the marked payload executes in a sink → hit + evidence; where it is escaped → no hit.
func TestRunDOMXSS_RefusedWithoutApprovedItem(t *testing.T) // execute, no approved item → refusal string, no browser action, no finding.
func TestRunDOMXSS_FindingNativeVerified(t *testing.T)    // approved item → a hit records Unverified==false.
```
- [ ] **Step 2–5:** fail → implement → `go build ./... && go vet ./... && go test ./...` (whole suite green) → commit `feat: DOM-XSS execute-phase gated native check`.
- [ ] **Hardening/whole-branch pass** (SDD final review): interception fail-closed audit (incl. the `browser_integration` escape test), session-secret redaction audit, graceful degradation when Chrome/login absent, and the mutating-form-never-submitted-without-approval guarantee end to end.

---

## Notes

- **New dependency:** `github.com/go-rod/rod` v0.116.2 (pure Go) — confirm cgo-free and that the go directive stays `1.25` after `go mod tidy`; if a transitive dep forces a bump, pin it (as with modernc) or STOP and report.
- The browser never routes through `httpengine`; the ONLY things keeping it inside the spine are the scope-gated interceptor + the shared budget counter + the lockdown launch. Treat Task 2 as the safety-critical task and review it hardest.
- Unit tests must never require a real browser (use `FakeBrowser`); the live path is exercised only under `//go:build browser_integration` against a local fixture — never a third-party site.
- This builds on Project 1 (gate, `plan.Item`, phases) and reuses patterns from tech-stack (native-verified gated execute check = the stack-check framework; opt-in config + test-overridable seam = `openKB`).
