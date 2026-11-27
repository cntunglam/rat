# SQLi Capability Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Add native, non-destructive SQL-injection detection as an agent tool on the existing spine: a `checks.CheckSQLi` that proves injection by differential/error signals, exposed to the LLM as `test_sqli`, with offline tests.

**Architecture:** Mirror the access-control capability. A new `internal/checks/sqli.go` sends safe probes through the existing `httpengine` (so scope/policy/evidence all apply), decides via deterministic heuristics whether a parameter is injectable, and returns a `*finding.Finding` with the probe request/response pairs as evidence. The agent registers one tool (`test_sqli`) that dispatches to it; the model only decides *where* to test. No new dependency.

**Tech Stack:** Go 1.25, stdlib + `net/http/httptest` for tests. Module `github.com/lamcao/aipentest`.

**Spec:** `docs/superpowers/specs/2026-11-27-ai-pentest-agent-foundation-design.md` (OWASP injection scope) and the established `checks`/agent pattern.

## Global Constraints
- **Non-destructive only:** probes are read-only (SELECT-style), parameter-based, GET by default; never payloads that modify/delete data. Mutating methods remain gated by policy.
- All target traffic goes through `httpengine` (scope, budget, redaction, evidence captured there) — the check never builds its own HTTP client.
- **Credibility first (anti false-positive):** a finding is only returned on a clear, reproducible signal — a known SQL **error signature**, OR a stable **boolean differential** (a true-condition response matches the baseline while a false-condition response differs). A single ambiguous response is NOT a finding.
- Evidence = the baseline + the injected probe request/response pair(s).
- Offline deterministic tests (httptest); no network.

## Review Focus
- A non-injectable endpoint whose content varies per request (e.g. a timestamp) must NOT be flagged as a boolean differential. → Task 1 test (noisy-but-safe endpoint → nil).
- An endpoint that reflects the payload verbatim (XSS-style reflection, not SQL) must NOT be read as a SQL error. → Task 1 test (reflects input, no SQL → nil).
- The check must not send a mutating request even if asked to test a POST param it can't do safely. → Task 1: GET-only probes; test asserts method.
- `test_sqli` with bad/empty args must not crash the agent loop. → Task 2 test.
- Evidence attached to a SQLi finding must be the real probe exchange, not unrelated. → Task 1 test asserts evidence contents.

---

## Task 1: Native SQLi detection check

**Files:**
- Create: `internal/checks/sqli.go`, `internal/checks/sqli_test.go` (httptest apps)

**Interfaces:**
- Consumes: `*httpengine.Engine` (`DoAnonymous`/`Do`), `finding`.
- Produces: `func CheckSQLi(eng *httpengine.Engine, rawURL, param string) (*finding.Finding, error)` — tests the named query parameter of `rawURL`:
  - **Baseline:** fetch with the original param value; capture.
  - **Error-based:** fetch with a `'` appended; if the response body contains a known SQL error signature (e.g. `SQL syntax`, `SQLSTATE`, `ORA-`, `psql:`, `mysql_fetch`, `unterminated quoted string`, `sqlite3.OperationalError`, …) that the baseline lacked → injectable.
  - **Boolean-based:** fetch with `' AND '1'='1` (true) and `' AND '1'='2` (false); if the true response is equivalent to the baseline AND the false response differs materially → injectable.
  - On injectable: return a `broken-… ` no — `class: "sql-injection"`, `severity: "high"`, `Endpoint = rawURL`, filled `Consequence`/`Remediation`, with the baseline + triggering probe as `Evidence`. Otherwise `nil, nil`. Propagate engine errors (e.g. `ErrBlocked`, `ErrBudget`) to the caller.

- [ ] **Step 1: Write failing tests**

```go
func TestCheckSQLi_FlagsErrorBasedInjection(t *testing.T)   // app echoes a SQL error on a quote -> finding, class sql-injection, evidence has the quote probe
func TestCheckSQLi_FlagsBooleanBasedInjection(t *testing.T)  // app returns rows for AND 1=1, empty for AND 1=2 -> finding
func TestCheckSQLi_NoFindingOnSafeEndpoint(t *testing.T)     // param is sanitized/echoed, no SQL error, stable -> nil
func TestCheckSQLi_NoFalsePositiveOnNoisyEndpoint(t *testing.T) // body contains a per-request timestamp; not a boolean differential -> nil
func TestCheckSQLi_NoFalsePositiveOnReflectedInput(t *testing.T) // reflects payload verbatim but no SQL error -> nil
func TestCheckSQLi_UsesGetOnly(t *testing.T)                 // server records method; all probes are GET
func TestCheckSQLi_PropagatesEngineError(t *testing.T)       // out-of-scope URL -> ErrBlocked surfaced
```

- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** `CheckSQLi`: URL-param rewriting (parse, set the one param, re-encode), the three probe families with the FP guards above (boolean differential requires true≈baseline and false≠baseline using a normalized-body comparison that tolerates small noise but not row-set changes; reuse a simple normalization — collapse whitespace). Keep the SQL-error signature list in one slice.
- [ ] **Step 4: Run tests, verify they pass; `go vet ./...`.**
- [ ] **Step 5: Commit** — `feat: native non-destructive SQL injection check`.

---

## Task 2: Register the `test_sqli` agent tool

**Files:**
- Modify: `internal/agent/tools.go` (toolDefs + dispatch), `internal/agent/agent_test.go`

**Interfaces:**
- Consumes: `checks.CheckSQLi`, the existing `checkResult` helper (redacts evidence to the provider, retains raw candidate, feeds `rawEvidenceFor`/the verified gate).
- Produces: a new `llm.ToolDef` named `test_sqli` (schema: `{url: string, param: string}`, both required) and a `dispatch` case that unmarshals the args and calls `checks.CheckSQLi`, routed through `checkResult` exactly like `compare_access`/`test_unauthenticated_access` (so a SQLi finding is native-verified evidence, redacted to the provider, raw in the store).

- [ ] **Step 1: Write failing tests**

```go
func TestRun_ScriptedSQLiThenRecordProducesVerifiedFinding(t *testing.T)
//   FakeProvider scripts test_sqli (against an httptest injectable app) -> record_finding -> empty.
//   Assert store has 1 finding, class sql-injection, Unverified==false, evidence present.
func TestRun_SQLiUnknownArgsDoesNotCrash(t *testing.T) // test_sqli with malformed args -> error tool message, loop continues
```

- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the tool def + dispatch case (mirror `compare_access`). Description tells the model: "Test a URL query parameter for SQL injection (non-destructive)."
- [ ] **Step 4: Run tests, verify they pass; `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: expose test_sqli agent tool`.

---

## Notes
- Time-based blind SQLi (inject a DB sleep, measure latency) is deferred — it needs careful thresholds and is flaky in CI; error- + boolean-based cover the common cases deterministically.
- `sqlmap` orchestration for deep confirmation is a later, external-tool plan.
