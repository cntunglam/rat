# Injection Breadth + `allow_destructive` Guardrail — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A master `allow_destructive` safety kill-switch, then broadened A03 injection coverage — active native-verified checks (SSTI, open-redirect, CRLF, NoSQL; GET-safe and, when the switch is on, mutating/body) plus a passive AI+signal concern surfacer for command-injection and XXE.

**Architecture:** The guardrail lands first: one config flag that gates every destructive/privacy-affecting op above scope/budget/approval. Then injection checks reuse the existing `CheckXxx` + gated-execute-tool pattern; mutating/body checks run only when the switch is on. The passive surfacer is a deterministic signal pass + a bounded one-shot LLM rationale that writes `Unverified`, `Verification:"concern"` findings into the report's review tier.

**Tech Stack:** Go 1.25; existing `internal/checks`, `internal/agent`, `internal/plan`, `internal/report`, `internal/config`, `internal/llm`. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-29-injection-breadth-design.md` (read it, including the guardrail section and resolutions BR1–BR11).

## Global Constraints

- **Go 1.25; no new dependencies.**
- **`allow_destructive bool` defaults false.** `config.Load` **rejects** `allow_destructive: true` together with `is_production: true`. It is the master gate: when OFF, no destructive (mutating) or privacy-leaking op runs, regardless of per-item approval or `policy.allow_mutations`.
- **Active GET checks are non-destructive** (added to `plan.readClasses` ⇒ accepted by `--all-safe`); conservative — a finding only on a clear signal, with input **un-reflected** (reuse `sqli.go` helpers). **Mutating/body** injection probes are `Mutating:true` and **refused unless `allow_destructive` is ON** (the switch is the enable, not just approval).
- **Passive concerns:** NO payload is ever sent; a concern is `Unverified=true, Verification="concern"`, grounded in ≥1 concrete signal + an LLM rationale + a confidence floor (enforced in Go); on provider failure, concerns are dropped.
- Each active check's class is **tool-derived** (never a model arg). `command-injection`/`xxe` are concern-only (not proposable active tests).

## Review Focus

- **Switch OFF ⇒ no destructive/privacy op runs** — a mutating injection, a mutating `http_request`, and the browser-recon scope-leak are all refused/skipped when `allow_destructive` is false, even with an approved item. (Task 2 `TestDestructiveRefusedWhenSwitchOff`.)
- **Production interlock** — `allow_destructive: true` + `is_production: true` fails to load. (Task 1 `TestConfig_DestructiveRejectedOnProduction`.)
- **Conservative detection / no false positives** — a reflected payload echo (the product/marker appearing only because the input was echoed) is NOT a hit for SSTI/CRLF/NoSQL; a status-only change is not a NoSQL hit. (Tasks 3–6 each.)
- **Open-redirect sees the Location without following** — an off-scope marker yields the 3xx via the engine's existing off-scope-redirect refusal; a marker only inside an in-scope Location is not a hit. (Task 4.)
- **A concern never reads as confirmed** — `Verification:"concern"` routes to the review tier, labeled "no active test performed"; a concern with no signal is never emitted. (Task 8/9.)

---

### Task 1: `allow_destructive` config + production interlock

**Files:** Modify `internal/config/config.go`, `internal/config/config_test.go`, `internal/config/testdata/*`.

**Interfaces:**
- `config.Engagement` gains `AllowDestructive bool `yaml:"allow_destructive"`` (default false).
- `config.Load` returns an error when `AllowDestructive && IsProduction`.

- [ ] **Step 1: Write failing tests**
```go
func TestConfig_AllowDestructiveDefaultsFalse(t *testing.T)      // omitted -> false.
func TestConfig_DestructiveRejectedOnProduction(t *testing.T)    // allow_destructive:true + is_production:true -> Load errors.
func TestConfig_DestructiveOkNonProduction(t *testing.T)         // allow_destructive:true + is_production:false -> loads.
```
- [ ] **Step 2–5:** fail → implement → `go test ./internal/config/` → commit `feat: add allow_destructive kill-switch config + production interlock`.

---

### Task 2: Master gate — enforce `allow_destructive` across destructive/privacy ops

**Files:** Modify `internal/agent/tools.go` (the mutating `http_request` gate), `cmd/aipentest/phases.go` (browser-recon gate), `internal/agent/agent.go` (thread the flag into the Agent), their tests.

**Interfaces:**
- The Agent learns `allowDestructive bool` (from cfg). `httpRequestGate`/`approvedMutatingForTarget` refuse a mutating request **unless `allowDestructive`** (in addition to the existing approved-mutating-item requirement). Refusal string names the switch.
- `runDiscover` (browser pass): **browser-recon's scope-leak residual is gated** — when `!allowDestructive`, skip the browser pass with a note ("browser_recon carries an off-scope-leak privacy residual; requires allow_destructive"), since the ws/preconnect leak cannot be technically prevented. When on, run as today (the warning references the switch).

- [ ] **Step 1: Write failing tests**
```go
func TestDestructiveRefusedWhenSwitchOff(t *testing.T) // an approved mutating http_request with allowDestructive=false -> refused (names the switch); with true -> allowed.
func TestBrowserReconRequiresDestructive(t *testing.T) // browser_recon on + allowDestructive=false -> browser pass skipped with a note; with true -> runs.
```
- [ ] **Step 2–5:** fail → implement → `go test ./...` → commit `feat: gate destructive/privacy ops on allow_destructive (http_request + browser-recon)`.

---

### Task 3: `CheckSSTI` (GET)

**Files:** Create `internal/checks/ssti.go`, `internal/checks/ssti_test.go`; modify `internal/agent/tools.go` (the `test_ssti` tool + gate), `internal/plan/plan.go` (`readClasses` + `CanonClass` synonyms), the discover/execute prompts + `toolDefsForPhase` + dispatch allowlist.

**Interfaces:**
- `func CheckSSTI(ctx, eng *httpengine.Engine, rawURL, param string) (finding.Finding, error)` — pick random `a,b` with `a*b` ≥ 5 digits; inject `${a*b}` and `{{a*b}}`; a hit requires the **product** in the probe response AND absent from the baseline AND the literal `a*b` expression absent (un-reflection); either delimiter firing counts. Class `ssti` (medium/high).
- `test_ssti` execute-phase tool, hard-gated via `executeGate("ssti", target, param)`; class tool-derived. `ssti` added to `readClasses` (+ `CanonClass`: `template-injection`→`ssti`).

- [ ] **Step 1: Write failing tests** (httptest: one server that evaluates `${}`/`{{}}`, one that only reflects the payload)
```go
func TestSSTI_EvaluatesExpression(t *testing.T)   // server returns the product -> finding.
func TestSSTI_ReflectedPayloadNoFinding(t *testing.T) // server echoes the literal payload only -> no finding.
func TestRunSSTI_RefusedWithoutApproval(t *testing.T) // execute, no approved item -> refusal, no finding.
```
- [ ] **Step 2–5:** fail → implement → `go test ./...` → commit `feat: SSTI active check`.

---

### Task 4: `CheckOpenRedirect` (GET)

**Files:** Create `internal/checks/openredirect.go` + test; wire `test_open_redirect` tool+gate + `open-redirect` class (readClasses, CanonClass `open-redirection`→`open-redirect`).

**Interfaces:**
- `func CheckOpenRedirect(ctx, eng, rawURL, param string) (finding.Finding, error)` — for redirect-ish params, inject a marker absolute URL `https://<nonce>.aipentest.example/`; the off-scope marker makes the engine return the 3xx via its existing off-scope-redirect refusal. Hit = the 3xx `Location` host == the marker host (URL-parse; resolve relative/protocol-relative against the request URL; a marker only in an in-scope Location's query is NOT a hit). Class `open-redirect` (medium).

- [ ] **Step 1: Write failing tests** (httptest returning a 302 to the marker; one returning 302 to a safe host; one 200)
```go
func TestOpenRedirect_LocationToMarker(t *testing.T)  // 302 Location: marker host -> finding.
func TestOpenRedirect_SafeLocationNoFinding(t *testing.T) // 302 to an unrelated host, or marker only in query -> no finding.
func TestRunOpenRedirect_RefusedWithoutApproval(t *testing.T)
```
- [ ] **Step 2–5:** fail → implement → `go test ./...` → commit `feat: open-redirect active check`.

---

### Task 5: `CheckCRLF` (GET)

**Files:** Create `internal/checks/crlf.go` + test; wire `test_crlf` + `crlf` class (readClasses, CanonClass `http-response-splitting`→`crlf`).

**Interfaces:**
- `func CheckCRLF(ctx, eng, rawURL, param string) (finding.Finding, error)` — inject `%0d%0aX-Aipentest-CRLF: <nonce>`; hit = the response **headers** contain `X-Aipentest-CRLF: <nonce>` (case-insensitive canonicalized name) AND it is absent from the baseline; a body echo is NOT a hit. Class `crlf` (medium).

- [ ] **Step 1: Write failing tests** (httptest: one that splits the header, one that reflects into the body only)
```go
func TestCRLF_HeaderSplit(t *testing.T)            // injected response header present -> finding.
func TestCRLF_BodyEchoNoFinding(t *testing.T)      // payload reflected in body only -> no finding.
func TestRunCRLF_RefusedWithoutApproval(t *testing.T)
```
- [ ] **Step 2–5:** fail → implement → `go test ./...` → commit `feat: CRLF active check`.

---

### Task 6: `CheckNoSQLi` (GET operator injection)

**Files:** Create `internal/checks/nosqli.go` + test; wire `test_nosqli` + `nosql-injection` class (readClasses, CanonClass `nosqli`→`nosql-injection`). Reuse `sqli.go`'s boolean-differential comparison helpers.

**Interfaces:**
- `func CheckNoSQLi(ctx, eng, rawURL, param string) (finding.Finding, error)` — baseline (repeat for stability); inject query-string operator injection (`param[$ne]=`, `param[$gt]=`); a hit = a stable, un-reflected response differential consistent with a bypassed filter (reuse `CheckSQLi`'s boolean logic). A status-only change (200→400/500) is NOT a hit. Class `nosql-injection` (high).

- [ ] **Step 1: Write failing tests**
```go
func TestNoSQLi_OperatorBypassDiffers(t *testing.T)   // the $ne operator changes the response stably -> finding.
func TestNoSQLi_StableNoDiffNoFinding(t *testing.T)    // operator has no effect / only status change -> no finding.
func TestRunNoSQLi_RefusedWithoutApproval(t *testing.T)
```
- [ ] **Step 2–5:** fail → implement → `go test ./...` → commit `feat: NoSQL operator-injection active check`.

---

### Task 7: Mutating/body injection (gated on `allow_destructive`)

**Files:** Modify the check functions (Tasks 3–6) + `internal/agent/tools.go` to accept an **injection location** beyond a GET query param: a form field or JSON body param, using the endpoint's method/content-type (from browser-recon `Form`s + the API spec). Modify `internal/plan` so these items are `Mutating:true`.

**Interfaces:**
- Extend each `CheckXxx` (or add a sibling that takes `method`, `contentType`, `field`) to inject the canary into a form-encoded field or a JSON body value and issue the request with that method. The GET path is unchanged.
- The execute tools accept the location; a mutating (non-GET) injection item is `Mutating:true` and runs only when `allowDestructive` (Task 2 gate applies) AND approved.

- [ ] **Step 1: Write failing tests**
```go
func TestSSTI_BodyFieldInjection(t *testing.T)            // a POST form field evaluating ${a*b} -> finding (the probe used POST).
func TestMutatingInjectionRefusedWhenSwitchOff(t *testing.T) // a mutating injection item with allowDestructive=false -> refused; true -> runs.
func TestMutatingInjectionItemsAreMutating(t *testing.T)  // a body-injection plan item is Mutating==true.
```
- [ ] **Step 2–5:** fail → implement → `go test ./...` → commit `feat: body/mutating injection probes gated on allow_destructive`.

---

### Task 8: Report concern tier (`Verification:"concern"`)

**Files:** Modify `internal/report/report.go` (`partition`), the report template, `internal/report/report_test.go`.

**Interfaces:**
- `partition` routes a finding with `Verification=="concern"` to the **unresolved/review** tier (add the case before the `!f.Active` case). The template renders those entries labeled "review candidate — no active test performed; manually verify," showing the grounding signal from `Evidence.Note`.
- The results-verifier does not re-verify concerns.

- [ ] **Step 1: Write failing tests**
```go
func TestReport_ConcernGoesToReviewTier(t *testing.T)   // an Unverified Verification:"concern" finding -> review/unresolved section, not the main reported list; labeled candidate.
func TestReport_VerifiedStillReported(t *testing.T)      // regression: a verified finding still lands in the reported tier.
```
- [ ] **Step 2–5:** fail → implement → `go test ./internal/report/` → commit `feat: report review tier for injection-risk concerns`.

---

### Task 9: Passive command-injection / XXE concern surfacer

**Files:** Create `internal/checks/injectionconcern.go` (deterministic signal pass) + test; modify `cmd/aipentest/phases.go` (`runDiscover`: call the surfacer after recon, write concerns to the store), `internal/config/config.go` (`injection_concerns bool` default true + a confidence-floor key), `internal/llm` usage for the one-shot rationale.

**Interfaces:**
- `func InjectionConcerns(surface recon.Surface, forms []plan.Item, profiles …) []Candidate` — deterministic signal extractor: cmdi signals (param names `cmd,exec,command,ping,host,ip,domain,url,dns,file,path,run,…`, diagnostic/convert/export endpoint shapes); XXE signals (captured `Content-Type: *xml`/`soap`, `.xml`/`?wsdl`). No live probe.
- A bounded one-shot `llm.Provider` call turns candidates into concerns (rationale + confidence); Go drops any concern without a signal or below the floor; on provider error, emit nothing.
- Each concern → `store.Add(ctx, finding.Finding{Class:"command-injection"|"xxe", Unverified:true, Verification:"concern", Endpoint:…, Evidence:[{Note: signal + rationale + "no active test performed"}], Severity: tentative})`.

- [ ] **Step 1: Write failing tests**
```go
func TestInjectionConcerns_SignalGrounded(t *testing.T)   // a surface with a cmd= param / xml endpoint -> candidates; a clean surface -> none.
func TestConcern_NoSignalNoConcern(t *testing.T)          // the LLM path can't manufacture a concern without a candidate signal.
func TestDiscover_EmitsConcernsWhenEnabled(t *testing.T)  // runDiscover (fake provider) with injection_concerns on -> concern findings in the store (Unverified, Verification:"concern"); off -> none.
```
- [ ] **Step 2–5:** fail → implement → `go test ./...` (whole suite green) → commit `feat: passive command-injection/XXE concern surfacer`.

---

## Notes

- **Guardrail lands first (Tasks 1–2)** so every later mutating path can depend on it.
- Active GET checks (3–6) are additive and independently reviewable; Task 7 generalizes them to the mutating/body case behind the switch.
- **Out of scope (v1):** active exploitation of command-injection/XXE (concern only); SSRF (the surfacer extends to it later); OOB collaborator infra; deepening existing SQLi/XSS.
