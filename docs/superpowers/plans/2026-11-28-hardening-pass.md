# Hardening Pass Implementation Plan (final capability)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Make the agent robust with weak/local models and tidy the last safety residuals: detect and stop model flailing (the Qwen "thousands of identical blocked calls" failure), give the model a prompt that actually describes the current toolset + a methodology, broaden provider limit detection, and close two small evidence/redaction gaps.

**Architecture:** Three independent, additive tasks on the existing spine. Task 1 touches the agent loop + system prompt (stall detection + prompt rewrite). Task 2 touches the two LLM providers (limit-detection breadth). Task 3 touches `tools.go` (evidence class-matching + surface URL strip). No new dependency.

**Tech Stack:** Go 1.25, stdlib + testify. Module `github.com/lamcao/aipentest`.

**Spec:** the approved design doc (credibility-first, fail-closed, operator-visible outcomes); carries forward deferred items from capabilities 1-4.

## Global Constraints
- **No false progress:** a stalled run must end with a distinct, operator-visible outcome, never be reported as "completed" and never silently burn the whole iteration cap / budget.
- **Don't kill legitimate work:** stall detection must not trip on a few repeated or idempotent calls — only on sustained unproductive repetition well above normal (thresholds below), and a single productive result resets it.
- **Credibility first:** evidence attached to a finding must come from a check of the SAME class and endpoint; tightening this never fabricates or over-attaches.
- **Secrets never reach the provider:** the surface/evidence redaction already in place stays intact; Task 3 only closes a URL-query gap.
- Offline deterministic tests (fake provider / mock servers); no network.

## Review Focus
- A model that repeats one identical tool call forever (weak-driver flail) must stop with the stall outcome long before the iteration cap. → Task 1 test.
- A model doing varied, productive work must NOT be stopped by the stall detector. → Task 1 test (varied calls + a recorded finding → completes normally).
- A provider rate-limit / overload (429 / "overloaded" / "rate limit") must map to `ErrProviderLimit` so the run ends cleanly, not as a hard provider error. → Task 2 tests (both providers).
- `rawEvidenceFor` must not attach a different-class check's evidence to a finding whose class differs, even at the same endpoint. → Task 3 test.
- A recon `SourceURL` carrying a token in its query string must be stripped before reaching the provider via the `recon`/surface path. → Task 3 test.

---

## Task 1: Weak-driver resilience — stall detection + methodology prompt

**Files:** Modify `internal/agent/agent.go`, `internal/agent/agent_test.go`

**Interfaces:**
- Rewrite `systemPrompt` to (a) name the real capabilities and tools (recon, http_request, compare_access, test_unauthenticated_access, test_sqli, test_reflected_xss, scan_frontend_secrets, run_nuclei, scan_source_secrets, record_finding), (b) give a short methodology (call `recon` first; test endpoints with the specific check tools; only `record_finding` for verified issues; prefer the exact in-scope URLs/hosts that recon returns and do not invent out-of-scope hosts), (c) say absence of a signal is not proof of security. Keep it concise (a short paragraph, not an essay).
- Add stall detection inside `Run`'s loop, with named consts:
  - `stallNudgeThreshold = 10`, `stallStopThreshold = 25`, and a new outcome `OutcomeStalled = "stopped: model stalled (unproductive repetition)"`.
  - Track two counters across tool calls: `dupStreak` (consecutive tool calls whose `name`+`args` equal the immediately preceding call) and `unproductiveStreak` (consecutive tool results that errored/blocked, i.e. `dispatch` returned a non-budget/non-ctx error). A tool call that differs from the previous resets `dupStreak`; a successful (nil-err) dispatch resets `unproductiveStreak`.
  - When either streak first crosses `stallNudgeThreshold`, append ONE steering `tool`/`user` message ("Recent tool calls are repeating or failing without result. Re-check that your URLs match the in-scope hosts from recon and change your approach; stop if there is nothing left to test.") — injected at most once per run.
  - When either streak crosses `stallStopThreshold`, set `a.outcome = OutcomeStalled` and return nil. (Budget/ctx/ProviderLimit handling is unchanged and takes precedence.)

- [ ] **Step 1: Write failing tests**
```go
func TestRun_StopsOnIdenticalCallFlail(t *testing.T)
//   FakeProvider returns the SAME tool call (e.g. compare_access on an out-of-scope URL that errors/blocks) every turn.
//   Assert Run returns, Outcome()==OutcomeStalled, and far fewer than maxIterations provider calls happened (<= stallStopThreshold + small margin).
func TestRun_StopsOnUnproductiveErrorStreak(t *testing.T)
//   FakeProvider returns DIFFERENT but always-erroring/blocked calls each turn -> OutcomeStalled via unproductiveStreak.
func TestRun_SteeringNudgeInjectedOnce(t *testing.T)
//   After the nudge threshold, exactly one steering message is present in the messages the provider later sees (inspect FakeProvider Calls), not one per turn.
func TestRun_VariedProductiveWorkNotStalled(t *testing.T)
//   FakeProvider does a few distinct successful calls then record_finding then stops -> OutcomeCompleted, store has the finding, NOT OutcomeStalled.
```
- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the prompt rewrite + the two counters + nudge + stop. Keep all existing agent tests green.
- [ ] **Step 4: Run `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: stall detection and methodology prompt for weak drivers`.

---

## Task 2: Provider limit-detection breadth

**Files:** Modify `internal/llm/anthropic.go`, `internal/llm/openai.go`, their `_test.go`

**Interfaces:**
- Both providers currently map only context-window overflow to `ErrProviderLimit`. Extend the classifier so a **rate-limit / overload** also maps to `ErrProviderLimit` (clean stop, not a hard error): HTTP 429, or an error message/low-cased containing `rate limit`, `too many requests`, `overloaded`, or `quota`. Keep the existing context-length mapping. Do not swallow genuine 400/401/403 auth/validation errors (those stay hard errors — a 401 is an auth failure, not a limit).

- [ ] **Step 1: Write failing tests**
```go
// anthropic_test.go
func TestChat_RateLimit429MapsToProviderLimit(t *testing.T)   // mock 429 / overloaded_error -> ErrProviderLimit
// openai_test.go
func TestChat_RateLimit429MapsToProviderLimit(t *testing.T)    // mock 429 rate_limit_exceeded -> ErrProviderLimit
func TestChat_AuthErrorStaysHardError(t *testing.T)            // 401 -> NOT ErrProviderLimit (regression guard)
```
- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the broadened classification in both providers (reuse each provider's existing error-inspection point; confirm the SDK's rate-limit error shape — status code 429 and/or error type/code — from the installed SDK).
- [ ] **Step 4: Run `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: map provider rate-limit/overload to ErrProviderLimit`.

---

## Task 3: Evidence-integrity polish

**Files:** Modify `internal/agent/tools.go`, `internal/agent/agent_test.go`

**Interfaces:**
- `rawEvidenceFor(f finding.Finding)`: today it matches the most recent candidate whose `Endpoint == f.Endpoint` and treats it as native/verifying. Tighten so a candidate verifies f ONLY when BOTH `Endpoint` AND `Class` match; a same-endpoint but different-class candidate must not verify f (it may still be attached as non-verifying support via the existing lastEvidence path, or not at all — keep current fallback semantics, only add the class gate to the candidate match).
- `redactSurface(s recon.Surface)`: also apply `stripURLQueryFragment` to each `SecretCandidate.SourceURL` (and to `Endpoints` entries if they are URLs) so a token in a query string is not sent to the provider — mirroring what `scan_frontend_secrets` already does for its summary.

- [ ] **Step 1: Write failing tests**
```go
func TestRawEvidenceFor_DifferentClassSameEndpointNotVerified(t *testing.T)
//   A candidate with class "sql-injection" at URL X; record_finding with class "reflected-xss" at URL X ->
//   finding is stored Unverified==true (candidate did not verify it across classes).
func TestRun_SurfaceSourceURLQueryStrippedToProvider(t *testing.T)
//   Surface has a SecretCandidate SourceURL "https://app/x?token=LEAK"; after a recon tool call,
//   the provider message must not contain "LEAK".
```
- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the class gate in `rawEvidenceFor` and the query-strip in `redactSurface`.
- [ ] **Step 4: Run `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: class-matched evidence verification and surface URL redaction`.

---

## Notes
- Thresholds (10 nudge / 25 stop) are deliberately well above normal tool-call counts so real engagements are unaffected; they exist to bound a flailing weak driver, which the budgets already bound in wall-clock/requests but not in iteration count when recon/record loops are free.
- This is the final capability; after merge the v1 + hardening program is complete.
