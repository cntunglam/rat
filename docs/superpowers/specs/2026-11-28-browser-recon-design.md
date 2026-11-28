# Browser-Recon Capability — Design

**Status:** Proposed (brainstorming output; awaiting approval before planning)
**Date:** 2026-11-28
**Project order:** **Project 2 of 2.** Depends on Project 1 (the phased engagement pipeline) being merged — browser-recon is a new *discovery source* in the discover phase, its mutating form submissions are *plan items* the existing gate approves, and DOM-based active tests are *execute-phase gated tools*. It adds no new orchestration; it plugs into the frame Project 1 builds.
**Builds on:** `internal/recon` (the `Surface` it feeds), `internal/httpengine` + `internal/policy` (scope/budget/redaction/evidence), `internal/config` (`Account`), `internal/plan` (`Item`, `Classify` — Project 1), the phased pipeline (Project 1).

## Intent & Why

The current recon does one HTTP GET per URL and regex-scrapes the bytes (`internal/recon/recon.go`). Against a server-rendered page or a raw API that is enough. Against a client-side-rendered app (React/Vue/Angular) the first response is a near-empty shell plus a bundle; the DOM, the links, and above all the **XHR/fetch calls to the backend** exist only after JS runs — so the static crawler is blind to the real surface. The live test made the cost concrete: two real endpoints (`/api/search`, `/api/greet`) were reachable only through HTML anchors the crawler followed but never recorded, and a third (`/api/admin/metrics`) was unlinked entirely.

A headless browser driven over the Chrome DevTools Protocol (CDP) closes this. By **intercepting the page's live network traffic** it harvests the API calls an SPA actually makes — including ones in no static link or JS literal. It can **drive the login form** and capture the resulting session, instead of the operator hand-copying a bearer token into config. And it makes **DOM-based XSS** observable, where a plain HTTP check cannot see a client-side sink fire.

The defining risk is that a headless browser makes its **own** network requests, straight to the OS stack, **outside** `httpengine` — it auto-loads every CDN, tracker, and third-party host a page references. Left unchecked it is a hole in the scope/redaction spine. The capability's core constraint is therefore that **every browser request is gated at the CDP interceptor through the policy engine** — out-of-scope requests are aborted before they leave. Interception is both the power and the safety mechanism.

## Goals

- A **browser-backed discovery source** for the discover phase: render in-scope start URLs in headless Chrome, intercept network traffic, and feed the harvested runtime endpoints + rendered-DOM links + loaded JS into the existing `recon.Surface`. This also fixes the "HTML-anchor links never recorded" class of miss.
- **Scope-gated interception:** every outbound browser request is checked against `policy.Engine` at the interceptor and **aborted** if out of scope; aborts are counted and surfaced like `httpengine`'s out-of-scope blocks. Browser requests also count against the engagement request budget.
- **Browser-driven authentication:** drive a login form from operator-supplied credentials, capture the resulting session (cookies / localStorage / Authorization header), and make it available to the rest of the engagement as (or augmenting) an `Account`. Also inject an existing `Account`'s cookies/bearer into the browser context so authenticated SPA recon works without a login flow.
- **Form discovery + classification:** enumerate forms in the rendered DOM and classify each non-mutating vs mutating via `plan.Classify`, emitting them as `plan.Item`s. Non-mutating forms may be driven during discovery; mutating ones become plan items the Project-1 gate must approve before execution.
- **DOM-XSS as an execute-phase check:** observe an approved payload reaching and executing in a DOM sink, reported with browser-captured proof. Gated by the plan like every other active test.
- **Graceful degradation:** if no Chromium/Chrome binary is available, browser-recon is skipped (clear note), and static recon still runs — never a hard failure. Mirrors the external-tool degradation pattern.
- Offline-deterministic unit tests for all non-browser logic (endpoint harvest/normalization, form classification, the scope-gating decision, session extraction); integration tests that drive a real headless browser live behind a build tag against a local fixture server.

## Non-Goals (v1)

- **Exploitation of any kind** (unchanged product guarantee): no destructive actions, no arbitrary mutating-form submission without approval, no credential brute force, no data exfiltration. DOM-XSS *proves* a sink fires; it does not weaponize it.
- **A full JS crawler / state-space explorer.** v1 renders start URLs, follows same-origin in-scope links a bounded depth, and drives the login form + non-mutating forms; it does not attempt exhaustive SPA state exploration.
- **Cross-browser (Firefox/WebKit).** Chromium via CDP only.
- **Replacing `httpengine`.** The browser is a discovery/observation surface; the existing checks (SQLi, access control, etc.) still execute through `httpengine` against discovered endpoints. DOM-XSS is the one browser-native check.
- **Recorded-flow / multi-step auth scripting** beyond a single login form (e.g. MFA, multi-page wizards). A later add.

## Anti-Goals (failure even if it "works")

- A browser request to an **out-of-scope host** that is not aborted at the interceptor — the capability's central safety property.
- A **session secret** (captured cookie / token) written to an artifact the tool would send to the provider, or logged unredacted.
- A **mutating form submitted without an approved plan item** (the Project-1 guarantee, now reachable from the browser).
- Browser requests that **bypass the engagement budget**, letting a page's auto-loads blow the request cap.
- A hard failure when Chrome is absent (must degrade to static recon).

## Constraints

- **Library: go-rod (`github.com/go-rod/rod`).** Chosen for first-class request interception (`page.HijackRequests`) and clean resource/DOM extraction, pure Go, bundled Chromium fetch. `chromedp` is the fallback if rod proves unsuitable (its `Fetch`/`Network` CDP domains do the same with more plumbing). `playwright-go` rejected: it pulls in a Node driver. The exact pinned rod version is confirmed at implementation time.
- **Interception is mandatory and fail-closed:** the browser launches with request hijacking enabled before navigation; the interceptor aborts any request that fails **scope (`policy.CheckIP`/host-in-scope) or `blocked_paths`** — see "Resolved during builder check" for why the interceptor enforces *scope*, not full `policy.Check`, and how tool-initiated mutations are controlled instead. If hijacking cannot be installed, the browser pass does not run (fall back to static), never runs ungated.
- **Lockdown, not hijack alone (second enforcement layer):** rod's per-page `HijackRequests` is backed by a locked-down launch — service workers disabled, background/Chrome telemetry networking disabled via launch flags, and new-target/popup creation blocked. The `browser_integration` tests assert HTTP/fetch/XHR/redirect requests do not escape to an out-of-scope host. **CORRECTION (found during Task 2):** CDP's Fetch domain CANNOT pause **WebSocket (ws/wss) handshakes** or **`<link rel=preconnect>`**, and no Chrome flag disables them — so the hijack+lockdown does NOT close those two vectors. A rendered in-scope page could open a WebSocket/preconnect to an out-of-scope host. **Operator decision:** ship browser-recon **opt-in with an explicit runtime scope-leak warning** and accept this narrow residual; the robust fix (a pinned scope-gating proxy, or `--host-resolver-rules` DNS allowlist) is backlogged. This is why the browser pass is off by default.
- **Budget + redaction parity:** browser requests increment the same per-engagement request counter (Project 1); any browser-derived evidence or surface sent to the provider goes through the existing redaction, and captured session secrets are masked before the provider exactly like `scan_frontend_secrets`.
- **Injectable browser behind an interface:** a `Browser` interface (launch, render, intercepted-requests, DOM, session) with a rod-backed impl and a fake for unit tests, so no unit test needs a real browser. Live integration tests use a `//go:build browser_integration` tag and a local `httptest`/fixture SPA — never a third-party site, never network.
- **Chromium dependency is opt-in surfaced:** config gates whether the browser pass runs (default off until the operator enables it, given the binary weight); absence degrades gracefully regardless.
- **No secret leakage across the CDP boundary:** credentials used to drive login come from the environment/`Account` (same rules as provider keys — never from logs/errors); the captured session stays local in the engagement workspace.

## Approaches Considered

**Headless-browser engine**
- **go-rod (chosen).** Best interception ergonomics for the scope-gating requirement; pure Go.
- chromedp (fallback): same CDP capability, more plumbing for hijack.
- playwright-go (rejected): Node driver dependency.
- Go-native HTTP only (status quo, rejected): cannot render SPAs or see runtime XHR — the whole gap.

**Authentication**
- **Drive the login form + capture session (chosen).** Matches the operator's "username/password form" intent; handles JS/CSRF/redirect logins a static token cannot.
- Inject existing `Account` cookies/bearer into the browser context (chosen, complementary): zero new config when a token already exists.
- Full recorded-flow scripting (deferred): MFA/multi-page is a later add.

**Where browser-recon sits in the pipeline**
- **A discover-phase source + plan-item producer + one execute-phase check (chosen).** No new orchestration; reuses Project 1's gate for mutating forms and DOM-XSS.
- A standalone parallel subsystem (rejected): would duplicate the gate/approval machinery Project 1 already provides.

## Resolved during builder check

- **The interceptor enforces scope, not full `policy.Check`; tool-initiated mutations are controlled by the plan gate instead.** Applying full `policy.Check` (which denies all non-idempotent methods under `read_only`) at the interceptor would abort the page's own read-POSTs (GraphQL, auto-save, telemetry) and the login submit — breaking discovery and auth on exactly the SPAs this exists for. So the rule splits by origin: (a) **page-initiated** requests (the app's own JS on load, redirects) are scope-gated only — off-scope aborted, in-scope allowed, because rendering a page *is* a real visit and we observe the app, not attack it; (b) **tool-initiated mutating actions** (driving a mutating form) never happen in discover — they are proposed as `plan.Item`s and run only in execute behind the approved-plan gate; (c) the **login submit** is exempt auth infrastructure (operator supplied the credentials = authorization for it), scope-gated like everything else. **Accepted property (operator sign-off):** because a render executes the app as a real browser visit would, an in-scope page that fires its *own* write on load (auto-save, write-telemetry) will have that write go through — we gate *where* a request may go, we do not suppress the in-scope app's own behavior. This is inherent to rendering and is a reason the browser pass is **opt-in**.
- **Hijack is backed by a lockdown layer (see Constraints).** Per-page `HijackRequests` alone may miss WebSocket handshakes, service-worker fetches, popups, and Chrome background traffic; the locked-down launch (service workers off, background networking off, popups blocked) closes popups/SW/background. **It does NOT close WebSocket handshakes or `<link rel=preconnect>`** (CDP Fetch can't pause them; no disabling flag) — accepted as an opt-in residual with a runtime warning (see the Lockdown constraint correction). The robust fix (pinned scope-gating proxy / host-resolver-rules) is backlogged.
- **Session survival across the gate.** A captured `Session` is stored in the workspace (local only, masked before any provider call, never logged raw — same rule as other local evidence) and **binds to the existing `Account` whose credentials drove the login** (it augments/refreshes that account's cookies/bearer; it does not create a new identity, so the ≥2-account authz pairings are unchanged). If the session has expired by the time execute runs (a multi-day human gate), execute **re-logs in to refresh** — that login is exempt auth infrastructure, not a plan-gated action, mirroring the discover-phase login.
- **Chromium is required pre-installed, never auto-downloaded at runtime.** rod's bundled-fetch convenience is deliberately disabled: a ~150MB outbound fetch from a Google endpoint contradicts the tool's hermetic/offline/tight-budget discipline and NDA posture. Detection is which-binary; absent → skip the browser pass (graceful degradation). The pinned Chrome path may be configured.

## How It Works (decided)

New package `internal/browserrecon`, consumed by the discover phase and (for DOM-XSS) an execute-phase tool.

1. **Browser abstraction** — `type Browser interface { Render(ctx, url string) (Page, error); Close() error }` where `Page` exposes the intercepted requests, the rendered DOM/links, loaded scripts, and the current session (cookies/localStorage). Rod-backed impl `rodBrowser`; `fakeBrowser` for unit tests. Launch installs the scope-gating hijack handler before any navigation.
2. **Scope-gated interception** — the hijack handler calls `policy.Engine` for every request; out-of-scope → `Abort`, in-scope → `Continue`, and the request is counted against the engagement budget. Aborts are tallied for operator-visible reporting.
3. **Discovery harvest** — from a rendered page: the intercepted XHR/fetch URLs (the real API surface), same-origin in-scope DOM links (bounded depth), and loaded JS (reuse the existing `recon` secret/endpoint harvest on script bodies). Results merge into `recon.Surface` (deduped against static recon).
4. **Authentication** — `Login(ctx, b Browser, spec LoginSpec) (Session, error)`: navigate to the login URL, fill the credential fields (operator-supplied field hints or best-effort selectors), submit, capture the resulting `Session`. `Session` can be applied to subsequent renders and exported to an `Account`-shaped credential for `httpengine`. Injecting an existing `Account` into the browser context is the inverse path.
5. **Form discovery + classification** — enumerate rendered `<form>`s and their method/fields; `plan.Classify(class, method)` tags each; emit `plan.Item`s (non-mutating may be driven in discover; mutating are proposed for approval).
6. **DOM-XSS check** — an execute-phase tool, gated by the approved plan: for an approved `(target, param)`, inject a marked payload via the browser and confirm it executes in a DOM sink; evidence is the browser-captured observation. Non-destructive (marker only).

## What's Left to the Builder

- The exact pinned rod version and the launch/hijack setup confirmed against it.
- `LoginSpec` shape (login URL + credential field identification: explicit selectors vs. name/heuristic match) and the `Session` representation.
- Bounded-depth and same-origin rules for browser link-following, and the dedup/merge rule against static-recon `Surface` entries.
- The form-field extraction detail and how a form maps to a `plan.Item.Target`/`Param`.
- The DOM-XSS payload marker and sink-detection technique.
- Config fields to enable the browser pass and to carry `LoginSpec`.
- The fixture SPA used by the `browser_integration` tests.

## Decided (operator)

1. **Login specification: heuristic with optional selector override.** We auto-detect username/email/password fields by name/type; the operator may supply explicit CSS selectors to override when auto-detect is wrong. `LoginSpec` carries optional per-field selectors; empty means heuristic.
2. **DOM-XSS ships in v1.** v1 scope is discovery + scope-gated interception + auth + form classification **and** the DOM-XSS execute-phase check. (Rollout task 6 is firm, not conditional.)
3. **Browser pass is off by default, opt-in.** A config flag enables it per engagement; absence of Chrome degrades gracefully to static recon regardless.

## Rollout

A project of ~7 tasks after Project 1 merges, on a feature branch, via subagent-driven-development:
1. `Browser` interface + rod-backed impl + fake + graceful-degradation detection.
2. Scope-gated interception (abort out-of-scope, budget counting, abort tally) — the core safety task.
3. Discovery harvest (intercepted endpoints + DOM links + JS) merged into `Surface`.
4. Authentication (`Login`/`Session`, inject existing `Account`) + secret masking.
5. Form discovery + classification → `plan.Item`s.
6. DOM-XSS execute-phase gated check (in v1).
7. Hardening/whole-branch pass (interception fail-closed audit, session-secret redaction audit, graceful degradation).
