# Phased Engagement Pipeline Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the single-pass engagement into ordered phases (discover → approve → execute → verify → report) over a persisted workspace, gated by a pluggable human-or-model verifier, with mutating actions never fired without approval.

**Architecture:** A new `internal/workspace` persistence layer and `internal/plan`/`internal/verifier` packages; `cmd/aipentest` becomes a subcommand orchestrator that loads the workspace, runs a phase-scoped agent, and calls the verifier at each gate. The agent gains a phase mode (discover = propose-only + passive detection; execute = intrusive tools hard-gated against the approved plan). Budgets become per-engagement by persisting consumed counts and seeding each phase.

**Tech Stack:** Go 1.25, stdlib + testify. Module `github.com/lamcao/aipentest`. No new third-party dependency.

**Spec:** `docs/superpowers/specs/2026-11-28-phased-engagement-pipeline-design.md` (read it alongside this plan).

## Global Constraints

- **Fail-closed everywhere a decision is absent:** unknown plan status → not executed; mutating + unapproved → not executed; verifier unreachable → stop with an operator-visible outcome, never advance by default.
- **A mutating action never fires without an approved plan item.** This is the central anti-goal; the execute gate enforces it like scope enforcement.
- **Budgets are per-engagement, not per-invocation:** `max_requests`/`max_tokens`/`max_duration` bound the whole engagement across every phase and loop-back. Consumed counts persist in `state.json` and seed each phase.
- **Loop-backs are capped** at `max_loopbacks` (default 3); exceeding it stops with `OutcomeLoopCapReached`.
- **Redaction parity:** anything handed to the `ModelVerifier` goes through the existing `llm.Redact`/surface-redaction path; raw evidence stays local in the workspace.
- **ModelVerifier default-safe:** in `--auto` it may approve only non-mutating items unless `allow_model_approved_mutations: true` (default false).
- **Keys from env only; openai-compatible stays fail-closed** (unchanged; `verifier_model` resolves its key the same way `newProvider` does).
- **Deterministic offline tests:** a `FakeVerifier`, the existing fake provider, a temp-dir workspace, no network.
- Workspace is the single source of truth; no phase depends on in-memory state from a previous phase.

## Review Focus

- A **mutating plan item executes without an approved item** (gate bypass by renaming class / varying URL) — a reasonable operator expects it refused. → Task 3 test (`TestDispatch_ExecuteRefusesUnapprovedTarget`).
- **Loop-backs blow past `max_requests`** because budgets reset per phase invocation — the operator expects their cap to hold across the whole engagement. → Task 5 test (`TestBudget_ConsumedCarriesAcrossPhases`).
- The **`ModelVerifier` approves a mutating item with the flag OFF** — the operator expects default-safe autonomy. → Task 6 test (`TestModelVerifier_DefaultSafeRefusesMutating`).
- A **secret reaches the `ModelVerifier`** unredacted — the operator expects NDA-grade redaction on every provider call. → Task 6 test (`TestModelVerifier_RedactsInputs`).
- **`run --auto` loops forever** (verifier keeps returning loop) — the operator expects a terminal outcome. → Task 5 test (`TestLoopCap_StopsWithOutcome`).

---

## Task 1: Workspace persistence + state + CLI subcommand skeleton

**Files:**
- Create: `internal/workspace/workspace.go`, `internal/workspace/workspace_test.go`
- Modify: `cmd/aipentest/main.go` (subcommand dispatch)
- Create: `cmd/aipentest/commands.go`, `cmd/aipentest/commands_test.go` (dispatch + stubs)

**Interfaces:**
- Produces:
  - `type Consumed struct { Requests int; Tokens int; Duration time.Duration }`
  - `type LoopEvent struct { Gate, From, To, Notes string; At time.Time }`
  - `type State struct { Phase string; Loopbacks int; LoopHistory []LoopEvent; Consumed Consumed; ConfigDigest string; UpdatedAt time.Time }`
  - Phase string constants: `PhaseNew="new"`, `PhaseDiscovered="discovered"`, `PhasePlanApproved="plan-approved"`, `PhaseExecuted="executed"`, `PhaseVerified="verified"`, `PhaseReported="reported"`.
  - `type Workspace struct { Dir string; State State }`
  - `func Create(dir, configDigest string) (*Workspace, error)` — makes `dir`, writes initial `state.json` (`Phase=PhaseNew`).
  - `func Open(dir string) (*Workspace, error)` — loads `state.json`; error if absent.
  - `func (w *Workspace) Save() error` — writes `state.json` (updates `UpdatedAt`).
  - `func (w *Workspace) LoadSurface() (recon.Surface, error)` / `func (w *Workspace) SaveSurface(recon.Surface) error` — `surface.json`.
  - `func ConfigDigest(cfg *config.Engagement) string` — stable SHA-256 hex over the config's identity fields (Name, Targets, Scope); used to detect a workspace reused against a different config.
  - unexported `readJSON(path string, v any) error` / `writeJSON(path string, v any) error` helpers (pretty, 0o600).
- `cmd/aipentest`: `func dispatch(args []string) int` routing subcommands `discover|approve|execute|verify|report|run`; unknown → usage error, exit 2. Each stub prints "not implemented" for now except as later tasks fill them.

- [ ] **Step 1: Write failing tests** (`workspace_test.go`)
```go
func TestCreateThenOpen_RoundTripsState(t *testing.T)
//   Create(tmp,"dig"); mutate State.Phase=PhaseDiscovered, Consumed.Requests=5; Save();
//   Open(tmp) -> Phase==PhaseDiscovered, Consumed.Requests==5, ConfigDigest=="dig".
func TestOpen_MissingStateErrors(t *testing.T)   // Open(empty tmp) -> error.
func TestSaveLoadSurface_RoundTrips(t *testing.T) // SaveSurface(s); LoadSurface()==s (Endpoints/FrontendSecrets).
func TestConfigDigest_ChangesWithScope(t *testing.T) // two cfgs differing only in Scope -> different digests.
```
- [ ] **Step 2: Write failing test** (`commands_test.go`)
```go
func TestDispatch_UnknownSubcommandErrors(t *testing.T) // dispatch([]string{"frobnicate"})==2.
func TestDispatch_KnownSubcommandsRecognized(t *testing.T) // each of discover/approve/execute/verify/report/run is routed (not usage-error) given a -workspace flag.
```
- [ ] **Step 3: Run tests, verify they fail.** `go test ./internal/workspace/ ./cmd/aipentest/`
- [ ] **Step 4: Implement** `workspace.go` and the `cmd` dispatch skeleton. `main.go` calls `os.Exit(dispatch(os.Args[1:]))`; keep the existing `newProvider`/`Run` for now (a later task rewires `run`).
- [ ] **Step 5: Run `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 6: Commit** — `feat: engagement workspace persistence and CLI subcommand dispatch`.

---

## Task 2: PlanItem model + mutating classifier + plan persistence

**Files:**
- Create: `internal/plan/plan.go`, `internal/plan/plan_test.go`
- Modify: `internal/workspace/workspace.go` (plan load/save), `internal/workspace/workspace_test.go`

**Interfaces:**
- Consumes: `recon.Surface` (Task 1).
- Produces:
  - `type Status string` with `StatusProposed="proposed"`, `StatusApproved="approved"`, `StatusRejected="rejected"`, `StatusExecuted="executed"`.
  - `type Item struct { ID, Class, Target, Param, Rationale string; Mutating bool; Status Status; ResultID string }`
  - `func Classify(class, method string) bool` — returns Mutating. Non-mutating when `method` is empty/GET/HEAD AND `class` is in the read-oriented set (`broken-access-control`, `sql-injection`, `reflected-xss`, `missing-authentication`, `exposed-secret`, `exposed-service`, `cve`, `misconfig`); mutating when method is POST/PUT/PATCH/DELETE OR class is unknown (**default mutating when uncertain**).
  - `func CanonTarget(raw string) string` — scheme+host+path, query string and a single trailing slash stripped; lowercased host.
  - `func Matches(item Item, class, target, param string) bool` — `canonClass(class)==canonClass(item.Class)` AND `CanonTarget(target)==CanonTarget(item.Target)` AND (`item.Param==""` OR `item.Param==param`). (`canonClass` is the agent's existing normalizer; duplicate its mapping here as an unexported `canonClass` so `plan` has no import cycle to `agent`.)
  - `func Merge(existing, proposed []Item) []Item` — appends proposed items whose `(Class,Target,Param)` is not already present (dedup/reconcile on loop-back); preserves existing `Status`.
  - `func NewID() string` — short unique id (e.g. hex of a counter+hash), stable enough for approval references.
- workspace: `func (w *Workspace) LoadPlan() ([]plan.Item, error)` / `SavePlan([]plan.Item) error` — `plan.json`.

- [ ] **Step 1: Write failing tests** (`plan_test.go`)
```go
func TestClassify_ReadClassGETIsSafe(t *testing.T)        // Classify("sql-injection","GET")==false
func TestClassify_WriteMethodIsMutating(t *testing.T)     // Classify("sql-injection","POST")==true
func TestClassify_UnknownClassDefaultsMutating(t *testing.T) // Classify("form-submit","")==true
func TestCanonTarget_StripsQueryAndTrailingSlash(t *testing.T) // "http://H/a/?q=1" -> "http://h/a"
func TestMatches_ParamBoundPayloadFree(t *testing.T)      // item{Class:"sql-injection",Target:"http://h/s",Param:"q"}; Matches(item,"sqli","http://h/s?q=X'","q")==true; wrong param==false
func TestMatches_DifferentTargetRefused(t *testing.T)     // same class, different path -> false
func TestMerge_DedupsOnClassTargetParam(t *testing.T)     // proposed dup of existing is dropped; existing Status preserved
```
- [ ] **Step 2: Write failing test** (`workspace_test.go`): `TestSaveLoadPlan_RoundTrips`.
- [ ] **Step 3: Run tests, verify they fail.**
- [ ] **Step 4: Implement** `plan.go` and workspace plan load/save.
- [ ] **Step 5: Run `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 6: Commit** — `feat: plan item model, mutating classifier, plan persistence`.

---

## Task 3: Phase-scoped agent (discover propose-mode + execute approved-gate)

**Files:**
- Modify: `internal/agent/agent.go`, `internal/agent/tools.go`, `internal/agent/agent_test.go`
- Modify every current caller of `agent.New` to pass a zero `PhaseOptions{}`: `cmd/aipentest/run.go`, and any agent test constructing `New`.

**Interfaces:**
- Consumes: `plan.Item`, `plan.Matches`, `plan.Classify` (Task 2).
- Produces (added to `internal/agent`):
  - `type PhaseOptions struct { Phase string; Plan []plan.Item; SeedTokens int; SeedTranscript []llm.Message }` — `Phase` is `""` (legacy: all tools, current behavior), `"discover"`, or `"execute"`. (Mutating-approval policy lives on the `ModelVerifier`, Task 6, not here — the agent runs only already-approved items.)
  - `agent.New(...)` gains a final param `phaseOpts PhaseOptions` (appended to the existing signature after `netOpts NetworkOptions`).
  - `func (a *Agent) Proposed() []plan.Item` — plan items the model proposed this run (discover mode).
  - `func (a *Agent) Transcript() []llm.Message` — full message list after Run (for persistence).
  - `func (a *Agent) TokensUsed() int` — token count after Run (seeded by `SeedTokens`).
  - `OutcomeLoopCapReached = "stopped: loop-back cap reached"` is NOT here (it's a pipeline outcome, Task 5) — do not add.
- Behavior:
  - `toolDefsFor(phase string) []llm.ToolDef`: `""` → current `toolDefs()`; `"discover"` → recon, http_request, scan_frontend_secrets, scan_source_secrets, run_nuclei, enumerate_dns, scan_ports, record_finding, **propose_action** (NO compare_access/test_unauthenticated_access/test_sqli/test_reflected_xss); `"execute"` → http_request, compare_access, test_unauthenticated_access, test_sqli, test_reflected_xss, record_finding (NO propose_action, NO discovery scanners).
  - New tool `propose_action` (args `{class, target, param?, rationale}`): appends `plan.Item{..., Mutating: plan.Classify(class, ""), Status: plan.StatusProposed, ID: plan.NewID()}` to `a.proposed` (no HTTP method at propose time in Project 1 — Project 2's form items will carry one). Returns a compact ack.
  - Execute-mode gate: in `dispatch`, before running any intrusive tool (compare_access, test_unauthenticated_access, test_sqli, test_reflected_xss), require an approved match: `approvedFor(class, target, param) bool` scans `a.plan` for an item with `Status==StatusApproved && plan.Matches(item, class, target, param)`. No match → return a refusal string (`"refused: no approved plan item for <class> <target>"`) and record nothing; do NOT call the check.
  - `Run` seeds `tokens` from `phaseOpts.SeedTokens` and, when `SeedTranscript` is non-empty, starts `msgs` from it instead of the default system+accounts seed.
- Keep all existing agent unit tests green by having them pass `PhaseOptions{}` (legacy path unchanged).

- [ ] **Step 1: Write failing tests** (`agent_test.go`)
```go
func TestDispatch_DiscoverModeHasNoIntrusiveTools(t *testing.T)
//   New(...,PhaseOptions{Phase:"discover"}); toolDefsFor("discover") names propose_action and NOT test_sqli/compare_access.
func TestRun_DiscoverProposesActions(t *testing.T)
//   Fake provider calls propose_action{class:"sql-injection",target:"http://h/s",param:"q"} then stops;
//   Proposed() has 1 item, Status==StatusProposed, Mutating==false.
func TestDispatch_ExecuteRefusesUnapprovedTarget(t *testing.T)
//   PhaseOptions{Phase:"execute", Plan: []Item{{Class:"sql-injection",Target:"http://h/s",Param:"q",Status:StatusApproved}}};
//   a test_sqli call on "http://h/OTHER" returns a "refused: no approved plan item" string and runs no check (no candidate recorded).
func TestDispatch_ExecuteRunsApprovedTargetPayloadFree(t *testing.T)
//   same approved item; test_sqli on "http://h/s" with param "q" and ANY payload value is allowed (check invoked).
func TestRun_SeedsTokensAndTranscript(t *testing.T)
//   SeedTokens=1000 -> TokensUsed() >= 1000 after a no-op run; SeedTranscript seed appears first in Transcript().
func TestNew_LegacyPhaseEmptyUnchanged(t *testing.T) // Phase:"" exposes the full current tool set.
```
- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement.** Add `proposed []plan.Item` and `plan []plan.Item` + `phase string` + `allowModelMutations bool` fields to `Agent`; thread `phaseOpts`; add `toolDefsFor`, `propose_action` dispatch case, the execute gate, token/transcript seeding, and the three getters. Update `cmd/aipentest/run.go` and existing agent tests to pass `PhaseOptions{}`.
- [ ] **Step 4: Run `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: phase-scoped agent with propose_action and execute approval gate`.

---

## Task 4: Finding lifecycle (passive vs active + verification) + results persistence

**Files:**
- Modify: `internal/finding/finding.go` (or wherever `Finding` is defined), `internal/finding/store.go`, `internal/finding/*_test.go`
- Modify: `internal/workspace/workspace.go` (results load/save), `internal/workspace/workspace_test.go`

**Interfaces:**
- Produces:
  - `finding.Finding` gains `Active bool `json:"active,omitempty"`` (true = produced by executing an approved plan item; false = passive observation from discover) and `Verification string `json:"verification,omitempty"`` with values `"verified" | "rejected" | "needs_rerun" | ""`. `Unverified` semantics are unchanged.
  - `func (s *Store) Load(r io.Reader) error` — the inverse of `ExportJSON`, repopulating the store from `results.json` (for execute/verify/report phases that start fresh).
  - workspace: `func (w *Workspace) LoadResults() (*finding.Store, error)` / `func (w *Workspace) SaveResults(*finding.Store) error` — `results.json` (uses `ExportJSON`/`Load`).
- Report rendering updates are in Task 7; here only the data model + persistence.

- [ ] **Step 1: Write failing tests**
```go
// finding store test
func TestStore_ExportThenLoadRoundTrips(t *testing.T) // Add two findings (one Active+Verification:"verified", one passive); ExportJSON; Load into a new store; List() equal.
func TestFinding_PassiveKeepsUnverifiedSemantics(t *testing.T) // passive finding with Unverified=true stays Unverified after round-trip; Verification stays "".
// workspace test
func TestSaveLoadResults_RoundTrips(t *testing.T)
```
- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the two fields, `Store.Load`, and workspace results load/save.
- [ ] **Step 4: Run `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: finding lifecycle (active/verification) and results persistence`.

---

## Task 5: Verifier interface + HumanVerifier + approve/verify commands + gate enforcement + per-engagement budgets

**Files:**
- Create: `internal/verifier/verifier.go`, `internal/verifier/verifier_test.go`
- Modify: `internal/httpengine/engine.go` (seed/read request count), `internal/httpengine/engine_test.go`
- Modify: `cmd/aipentest/commands.go` (implement `discover`/`approve`/`execute`/`verify`, budget seeding, loop cap), `cmd/aipentest/commands_test.go`
- Modify: `internal/workspace/workspace.go` (transcript load/save, loop-cap helper), `internal/workspace/workspace_test.go`

**Interfaces:**
- Consumes: `workspace.Workspace`, `plan.Item`, `finding.Store` (Tasks 1,2,4), agent `TokensUsed`/`Transcript`/`Proposed` (Task 3).
- Produces (`internal/verifier`):
  - `type Decision struct { Action string; To string; Notes string }` — Action `"advance" | "loop" | "pause"`; `To` is a `workspace` phase when `Action=="loop"`.
  - `type Verifier interface { ReviewPlan(ctx context.Context, w *workspace.Workspace) (Decision, error); ReviewResults(ctx context.Context, w *workspace.Workspace) (Decision, error) }`
  - `type HumanVerifier struct{}` — `ReviewPlan`: advance iff `w.State.Phase==workspace.PhasePlanApproved`, else `Decision{Action:"pause"}`. `ReviewResults`: reads a `verdict.json` the `verify` command wrote (`{action,to,notes}`); absent → `pause`.
  - `type FakeVerifier struct { Plan, Results []Decision }` — pops scripted decisions (for tests).
- `httpengine`: `func (e *Engine) SeedRequests(n int)` and `func (e *Engine) RequestsUsed() int`.
- `workspace`: `func (w *Workspace) SaveTranscript(phase string, msgs []llm.Message) error` / `LoadTranscript(phase string) ([]llm.Message, error)` (`phase-<name>.transcript.json`); `func (w *Workspace) RecordLoop(gate, from, to, notes string) error` — appends a `LoopEvent`, increments `Loopbacks`, returns a sentinel error `ErrLoopCap` when `Loopbacks > maxLoopbacks` (param).
- `cmd` behavior:
  - `discover`: Create-or-Open workspace (digest check), seed `httpengine` + agent tokens from `State.Consumed`, run discover-mode agent, persist surface + merged plan (`plan.Merge`) + passive findings + transcript, accumulate `Consumed`, set `Phase=PhaseDiscovered`, Save.
  - `approve [--all-safe] [--item ID] [--reject ID] [--done]`: load plan, set item `Status`; `--all-safe` approves every non-mutating proposed item; `--done` sets `Phase=PhasePlanApproved`. Mutating items require an explicit `--item ID` (never `--all-safe`).
  - `execute`: gate via `HumanVerifier.ReviewPlan`; on `pause` print how to approve and exit 0 without running; on `advance` seed budgets, run execute-mode agent with the approved plan, persist active results + transcript + `Consumed`, set `Phase=PhaseExecuted`.
  - `verify [--advance] [--loop-to discover|execute --note "..."]`: write `verdict.json`; on loop, call `RecordLoop` (→ `ErrLoopCap` sets `Phase` terminal and prints `OutcomeLoopCapReached`), else set the target phase for re-run.
  - `OutcomeLoopCapReached = "stopped: loop-back cap reached"` lives in `cmd` (or `workspace`).

- [ ] **Step 1: Write failing tests**
```go
// verifier_test.go
func TestHumanVerifier_PauseUntilApproved(t *testing.T)   // Phase=PhaseDiscovered -> pause; Phase=PhasePlanApproved -> advance.
func TestHumanVerifier_ResultsReadsVerdict(t *testing.T)   // verdict.json{action:"loop",to:"execute"} -> that Decision.
// engine_test.go
func TestSeedRequests_CountsAgainstMax(t *testing.T)       // New(max=5); SeedRequests(4); one DoAnonymous ok, next -> ErrBudget; RequestsUsed()==5.
// commands_test.go
func TestBudget_ConsumedCarriesAcrossPhases(t *testing.T)
//   discover consumes R requests (fake), persists Consumed.Requests=R; execute Opens, seeds, and a run that would exceed max_requests stops at the engagement cap (not per-phase).
func TestLoopCap_StopsWithOutcome(t *testing.T)
//   RecordLoop called maxLoopbacks+1 times -> ErrLoopCap; cmd sets terminal phase and reports OutcomeLoopCapReached.
func TestExecute_PausesWhenPlanNotApproved(t *testing.T)   // execute on Phase=PhaseDiscovered prints approve guidance, runs no agent, exit 0.
func TestApprove_AllSafeSkipsMutating(t *testing.T)        // --all-safe approves non-mutating, leaves a mutating item StatusProposed.
```
- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the verifier package, engine seed/read, workspace transcript + loop-cap, and the four subcommands with budget seeding.
- [ ] **Step 4: Run `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: human verifier, approve/verify commands, per-engagement budgets, loop cap`.

---

## Task 6: ModelVerifier + run/run --auto chaining + config

**Files:**
- Modify: `internal/verifier/verifier.go`, `internal/verifier/verifier_test.go` (ModelVerifier)
- Modify: `internal/config/config.go`, `internal/config/config_test.go` (new fields + validation)
- Modify: `cmd/aipentest/commands.go` (`run`, `run --auto`), `cmd/aipentest/commands_test.go`

**Interfaces:**
- Consumes: `llm.Provider`, `llm.Redact`, the surface/plan/results redaction already used by the agent.
- Produces:
  - `type ModelVerifier struct { P llm.Provider; AllowMutations bool }` implementing `Verifier`. `ReviewPlan`: builds a **redacted** summary of the proposed plan, asks the model to approve/reject each and return a `Decision`; when `AllowMutations==false`, any mutating item is forced to `StatusRejected` regardless of the model's answer (it may approve only non-mutating items). `ReviewResults`: redacted results → `Decision{advance|loop}`.
  - `config.Engagement` gains: `Verifier string `yaml:"verifier"`` (`"human"` default, or `"model"`), `VerifierModel ProviderConfig `yaml:"verifier_model"``, `AutoApproveSafe bool `yaml:"auto_approve_safe"``, `MaxLoopbacks int `yaml:"max_loopbacks"`` (default 3 when zero), `AllowModelApprovedMutations bool `yaml:"allow_model_approved_mutations"``.
  - `validate()`: when `Verifier=="model"`, `VerifierModel` must be set; else error. `AllowModelApprovedMutations` with `Verifier!="model"` is a validation warning, not an error.
  - `cmd`: `run` chains discover → approve-gate → execute → verify-gate → report using the configured verifier; with a `HumanVerifier` it stops at the first `pause` printing the next command. `run --auto` forces a `ModelVerifier` (built from `VerifierModel`, `AllowMutations=cfg.AllowModelApprovedMutations`) and never pauses; it honors `max_loopbacks`.
- Build the `ModelVerifier`'s provider via the existing `newProvider(cfg.VerifierModel)`.

- [ ] **Step 1: Write failing tests**
```go
// verifier_test.go (fake llm.Provider)
func TestModelVerifier_ParsesAdvanceAndLoop(t *testing.T)  // scripted model output -> Decision{advance} / {loop,to:"execute"}.
func TestModelVerifier_DefaultSafeRefusesMutating(t *testing.T)
//   AllowMutations=false; model "approves" a mutating item -> item ends StatusRejected (never approved).
func TestModelVerifier_FlagOnCanApproveMutating(t *testing.T) // AllowMutations=true -> mutating item can reach StatusApproved.
func TestModelVerifier_RedactsInputs(t *testing.T)
//   plan/results contain a secret value; the messages passed to the fake provider contain the masked form, never the raw secret.
// config_test.go
func TestValidate_ModelVerifierRequiresModel(t *testing.T)  // verifier:"model" without verifier_model -> error.
func TestLoad_MaxLoopbacksDefaultsTo3(t *testing.T)
// commands_test.go
func TestRunAuto_EndToEndWithFakeModelVerifier(t *testing.T)
//   fake agent provider + FakeVerifier/ModelVerifier(fake llm) -> discover..report completes; report.md exists; a mutating item did NOT run (flag off).
func TestRun_HumanStopsAtApprovalGate(t *testing.T)         // run (verifier:human) prints approve guidance after discover, no execute.
```
- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the ModelVerifier, config fields + validation, and `run`/`run --auto`.
- [ ] **Step 4: Run `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: model verifier and run/run --auto pipeline chaining`.

---

## Task 7: Report phase over the workspace + e2e migration

**Files:**
- Modify: `internal/report/report.go`, `internal/report/report_test.go`
- Modify: `cmd/aipentest/commands.go` (`report` subcommand), `cmd/aipentest/commands_test.go`
- Modify: `cmd/aipentest/e2e_test.go` (drive phases with a verifier)
- Remove/retire: the legacy single-pass `Run` in `cmd/aipentest/run.go` once `run` fully replaces it (keep `newProvider` helpers).

**Interfaces:**
- Consumes: `finding.Store` (with `Active`/`Verification`), `workspace.State` (loop history).
- Produces:
  - `report.Render` gains awareness of the lifecycle: **passive findings** and **active findings with `Verification=="verified"`** are reported as findings; `Verification=="rejected"` are excluded; `Verification=="needs_rerun"` are listed as unresolved. `RunStats` gains `Loopbacks int` and the final outcome string so the report records how the engagement terminated.
  - `report` subcommand: Open workspace, LoadResults, Render into the workspace dir, set `Phase=PhaseReported`.
- e2e: `TestE2E_IDOR...` is migrated to run discover (proposes broken-access-control on the order URL) → approve (`--item`) → execute (compare_access proves it) → verify (`--advance`) → report, with a `FakeVerifier`, asserting the same report contains the verified IDOR with negative-control evidence.

- [ ] **Step 1: Write failing tests**
```go
func TestRender_IncludesVerifiedExcludesRejected(t *testing.T)
//   store has one passive, one Active+verified, one Active+rejected -> report lists the first two, not the rejected.
func TestRender_ListsNeedsRerunAsUnresolved(t *testing.T)
func TestReportCmd_RendersFromWorkspace(t *testing.T)       // results.json in workspace -> report.md written, Phase=PhaseReported.
```
- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the report lifecycle rendering, the `report` subcommand, and migrate the e2e test. Retire the legacy `Run`.
- [ ] **Step 4: Run `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: lifecycle-aware report phase and phased e2e`.

---

## Notes

- The `agent.New` signature grows by one `PhaseOptions` param (Task 3); that is the main integration ripple — update `cmd/aipentest/run.go` and every agent test in the same task.
- No task introduces `OutcomeLoopCapReached` inside `internal/agent`; it is a pipeline/`cmd` outcome (Task 5), distinct from the agent's own `Outcome()` strings.
- The deterministic classifier (Task 2) defaults to **mutating when uncertain** — the whole safety posture rests on that default; the SDD whole-branch review should re-audit it plus the execute gate (Task 3) and the redaction-to-model path (Task 6).
- This is Project 1 of 2. Project 2 (browser-recon) adds a discovery source and mutating form items that slot into `plan.Item`/the gate with no pipeline change.
