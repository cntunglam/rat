# Reflected XSS Capability Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Add native, non-destructive reflected-XSS detection as an agent tool on the existing spine: a `checks.CheckReflectedXSS` that proves reflection of an un-escaped marker in an HTML-executable context, exposed as `test_reflected_xss`, with offline tests.

**Architecture:** Mirror the SQLi/IDOR capabilities exactly. `internal/checks/xss.go` injects a unique random marker wrapped in HTML-significant characters into one query parameter, fetches through the existing `httpengine`, and flags the parameter only when the marker's dangerous characters come back **un-escaped in an HTML response**. The agent registers one tool (`test_reflected_xss`) routed through the shared `checkResult` (redaction + native-verified gate). No new dependency.

**Tech Stack:** Go 1.25, stdlib + `net/http/httptest`. Module `github.com/lamcao/aipentest`.

**Spec:** the approved design doc's OWASP XSS scope; the established `checks`/agent pattern (see `internal/checks/sqli.go`, `accesscontrol.go`).

## Global Constraints
- **Non-destructive, GET-only** probes; never a mutating request.
- **Credibility first (anti false-positive):** a finding ONLY when a **unique random marker** that the baseline response does NOT contain comes back with its injected HTML-significant characters (`<`, `>`, `"`) **un-escaped**, in a **response whose Content-Type is HTML** (`text/html` or absent). If the response escapes them (`&lt;marker&gt;`), does not reflect the marker, or is a non-HTML content type (e.g. `application/json`), it is NOT a finding.
- All target traffic through `httpengine` (scope/budget/redaction/evidence). The check builds no HTTP client.
- Evidence = the probe request + the reflecting response.
- Offline deterministic tests (httptest); no network.

## Review Focus
- A response that reflects the marker but **HTML-escapes** it (`&lt;…&gt;`) must NOT be flagged. → Task 1 test.
- A **JSON** response (`application/json`) that echoes the marker verbatim must NOT be flagged (not an executable context). → Task 1 test.
- The marker must be **unique/random** so a page that merely contains the word is not a collision false positive, and the baseline must be confirmed marker-free. → Task 1 test (baseline already contains a static string; still nil).
- Probes must be GET-only and never mutate. → Task 1 test asserts method.
- `test_reflected_xss` with bad args must not crash the loop. → Task 2 test.

---

## Task 1: Native reflected-XSS check

**Files:**
- Create: `internal/checks/xss.go`, `internal/checks/xss_test.go` (httptest apps)

**Interfaces:**
- Consumes: `*httpengine.Engine` (`DoAnonymous`), `finding`.
- Produces: `func CheckReflectedXSS(eng *httpengine.Engine, rawURL, param string) (*finding.Finding, error)` —
  - Generate a unique random marker (e.g. `xss<rand>`), build a payload that includes HTML-significant chars around it (e.g. `"><` + marker + `>`), set it as the param value, fetch.
  - **Baseline:** fetch the original value; confirm the marker is absent from it (sanity).
  - **Flag** when the injected marker appears in the probe response with the `<`/`>` (and `"`) characters intact (un-escaped) AND the response Content-Type is HTML-ish (contains `text/html`, or empty). Return a `class:"reflected-xss"`, `severity:"medium"` finding, `Endpoint = rawURL`, filled Consequence/Remediation, Evidence = the probe exchange. Else `nil, nil`. Surface engine errors (ErrBlocked/ErrBudget).

- [ ] **Step 1: Write failing tests**

```go
func TestCheckReflectedXSS_FlagsUnescapedHTMLReflection(t *testing.T) // app writes the param raw into text/html -> finding, class reflected-xss, evidence present
func TestCheckReflectedXSS_NoFindingWhenEscaped(t *testing.T)         // app html.EscapeString's the param -> nil
func TestCheckReflectedXSS_NoFindingForJSONContentType(t *testing.T)  // app echoes raw but Content-Type application/json -> nil
func TestCheckReflectedXSS_NoFindingWhenNotReflected(t *testing.T)    // app ignores the param -> nil
func TestCheckReflectedXSS_UniqueMarkerNoCollision(t *testing.T)      // baseline body contains a static "xss"-like word but not our random marker -> nil
func TestCheckReflectedXSS_UsesGetOnly(t *testing.T)                  // server records method; probe is GET
func TestCheckReflectedXSS_PropagatesEngineError(t *testing.T)        // out-of-scope -> ErrBlocked surfaced
```

- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** `CheckReflectedXSS`: `crypto/rand`-derived marker; URL-param rewrite (parse/set/encode, like sqli.go); the un-escaped-in-HTML check (the literal `<marker>`/`"` sequence present in the body AND Content-Type html-ish); baseline marker-absence sanity. Reuse the existing helpers/idioms where sensible.
- [ ] **Step 4: Run tests, verify they pass; `go vet ./...`.**
- [ ] **Step 5: Commit** — `feat: native reflected XSS check`.

---

## Task 2: Register the `test_reflected_xss` agent tool

**Files:**
- Modify: `internal/agent/tools.go` (toolDefs + dispatch), `internal/agent/agent_test.go`

**Interfaces:**
- Produces: a `test_reflected_xss` `llm.ToolDef` (schema `{url, param}`, both required) and a `dispatch` case that unmarshals `{url, param}`, calls `checks.CheckReflectedXSS(a.eng, url, param)`, and routes through `a.checkResult(f, err)` — identical to `test_sqli`/`compare_access` (redaction + native-verified gate preserved).

- [ ] **Step 1: Write failing tests**

```go
func TestRun_ScriptedXSSThenRecordProducesVerifiedFinding(t *testing.T) // fake scripts test_reflected_xss (vuln httptest app) -> record_finding -> empty; store has 1 finding, class reflected-xss, Unverified==false, evidence present
func TestRun_XSSMalformedArgsDoesNotCrash(t *testing.T)                 // malformed args -> error tool message, loop continues
```

- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the tool def + dispatch case (mirror `test_sqli`). Description: "Test a URL query parameter for reflected XSS (non-destructive, GET-only)."
- [ ] **Step 4: Run tests, verify they pass; `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: expose test_reflected_xss agent tool`.

---

## Notes
- Stored/DOM XSS and context-specific (attribute/JS/URL) payload tuning are deferred; this covers the common reflected-in-HTML-body case deterministically.
