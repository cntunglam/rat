# Tech-Stack Fingerprinting Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fingerprint a target's stack in the discover phase (own signature tables + nuclei tech-detect), then narrow the nuclei/CVE run and fire native stack-specific checks for the detected technologies.

**Architecture:** A SQLite knowledge base (`internal/kb`, `modernc.org/sqlite`, seeded from embedded SQL) holds signatures and `tech→tags`/`tech→check` maps. `internal/recon` captures per-host fingerprint signals; `internal/techfp` matches them (and merges nuclei tech-detect) into per-host `TechProfile`s. Two consumers: `checks.RunNuclei` gains additive tech-tag targeting; a native stack-check framework runs gated, native-verified stack checks in execute. The discover handler wires detection between `recon.Discover` and `agent.New`. A local `history.db` records engagements at report.

**Tech Stack:** Go 1.25, stdlib + testify, `modernc.org/sqlite` (pure Go, cgo-free). Module `github.com/lamcao/aipentest`.

**Spec:** `docs/superpowers/specs/2026-11-28-tech-stack-fingerprinting-design.md` (read it alongside this plan).

## Global Constraints

- **Narrowing is additive over an always-on tech-agnostic baseline, never a replacement; fail OPEN for coverage.** The nuclei run always includes the current untargeted/baseline template set; detected-tech tags are *added*. A wrong or low-confidence fingerprint must never *remove* a template set or hide a vuln class.
- **`TechProfile` is per-host**, aggregated per engagement.
- **Detection B (nuclei `-tags tech`) runs through a separate non-destructive, GET-only path** NOT behind nuclei's POST/read-only gate, so read-only engagements still get B.
- **Stack-specific checks are native-verified:** each runs in execute, hard-gated against its approved `plan.Item` (matched incl. `CheckID`), and registers a native candidate so its finding is `Unverified=false`.
- **`history.db` is local and operator-owned; secret VALUES are masked before any write** (same rule as findings today); raw secrets never enter it.
- **`modernc.org/sqlite` only (no cgo).** The knowledge base is seeded from a committed, diffable `go:embed`'d `.sql`; tests run on `:memory:` seeded from it — no fixture `.db` files.
- Non-destructive, scope-gated, budget-counted. Offline-deterministic tests. Graceful degradation: nuclei absent → A-only detection and untargeted nuclei; `history.db` unwritable → warn, don't fail.

## Review Focus

- **Narrowing excludes a stack that wasn't confidently ruled out** (detected tech, or an ungrouped tech, gets excluded) → coverage regression. → Task 5 test (`TestTargetedArgs_NeverExcludesDetectedOrUngrouped`).
- **A low-confidence/empty fingerprint still narrows** → a real vuln class skipped. → Task 5 test (`TestTargetedArgs_LowConfidenceDoesNotNarrow`).
- **A stack-check finding lands `Unverified=true`** (not native-verified) → credibility regression. → Task 6 test (`TestStackCheck_FindingIsNativeVerified`).
- **A raw secret value is written to `history.db`** → NDA leak into a durable store. → Task 8 test (`TestHistory_MasksSecretValues`).
- **nuclei absent crashes tech-detect/targeting** instead of degrading to A-only / untargeted. → Task 4 test (`TestTechDetect_SkipsWhenNucleiAbsent`) + Task 5 test.

---

## Task 1: SQLite knowledge base (`internal/kb`)

**Files:** Create `internal/kb/kb.go`, `internal/kb/seed.sql`, `internal/kb/kb_test.go`; modify `go.mod`/`go.sum` (add `modernc.org/sqlite`).

**Interfaces:**
- Produces:
  - `type Signature struct { Tech, Category, Source, MatchType, MatchValue string; Confidence int }`
  - `type KB struct { … }` wrapping `*sql.DB`.
  - `func Open(path string) (*KB, error)` — opens/creates `patterns.db`, building it from the embedded seed if empty (idempotent). `func OpenMemory() (*KB, error)` — `:memory:` seeded from the same embedded SQL (for tests and ephemeral use). `func (k *KB) Close() error`.
  - `func (k *KB) Signatures() ([]Signature, error)` — all `tech_signatures` rows.
  - `func (k *KB) NucleiTags(techs []string) ([]string, error)` — distinct `nuclei_tag` for the given techs.
  - `func (k *KB) Checks(techs []string) ([]StackCheckRef, error)` where `type StackCheckRef struct { Tech, CheckID, Description string }`.
  - `seed.sql` (go:embed) creates the four tables from the design (`tech_signatures`, `tech_nuclei_tags`, `tech_checks`) and inserts a **small starter set** (a handful of signatures across nginx/apache/php/wordpress/java-spring/django; the matching `tech_nuclei_tags`; and `tech_checks` rows for the Task-6 starter check-ids).

- [ ] **Step 1: Write failing tests** (`kb_test.go`)
```go
func TestOpenMemory_SeedsTables(t *testing.T)           // Signatures() non-empty; a known row (e.g. tech "php", source "cookie", value "PHPSESSID") present.
func TestNucleiTags_MapsTechToTags(t *testing.T)        // NucleiTags([]string{"wordpress"}) contains "wordpress".
func TestChecks_ReturnsStackChecksForTech(t *testing.T) // Checks([]string{"spring"}) contains a known check_id.
func TestOpen_BuildsFileAndReopens(t *testing.T)        // Open(tmp) builds patterns.db; reopen returns the same rows; no duplicate seeding.
```
- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** `kb.go` + `seed.sql`. Use `modernc.org/sqlite` via `database/sql` (driver name `sqlite`). `go mod tidy`.
- [ ] **Step 4: Run `go build ./... && go vet ./... && go test ./internal/kb/`.**
- [ ] **Step 5: Commit** — `feat: SQLite knowledge base for tech fingerprints`.

---

## Task 2: recon fingerprint signal capture + light active probes

**Files:** Modify `internal/recon/recon.go`, `internal/recon/recon_test.go`.

**Interfaces:**
- Consumes: the existing crawl + `httpengine`.
- Produces:
  - `type HostSignals struct { Headers map[string]string; Cookies []string; Metas []string; ScriptSrcs []string; FaviconHash string }`
  - `recon.Surface` gains `Signals map[string]HostSignals` (keyed by host).
  - During the crawl, for each fetched in-scope page, record into the host's `HostSignals`: response headers (notably `Server`, `X-Powered-By`, `X-AspNet-Version`, `Via`), `Set-Cookie` cookie **names**, `<meta name=generator content=…>` values, and `<script src>` paths. Add a small curated, **scope-gated GET** probe set (`/favicon.ico` → `FaviconHash` (hash of body); a short const list of framework-telltale paths whose 200-vs-404 is recorded as a signal). Probes go through the engine (scope + budget).
  - The engine already exposes response headers on its `Evidence`; thread them into signal capture (no new raw request for header/meta/script signals — those come from pages already fetched).

- [ ] **Step 1: Write failing tests** (`recon_test.go`)
```go
func TestDiscover_CapturesHostSignals(t *testing.T)
//   httptest server sets Server: nginx + Set-Cookie: PHPSESSID=x and a <meta name="generator" content="WordPress"> ;
//   s.Signals[host].Headers["Server"]=="nginx", Cookies contains "PHPSESSID", Metas contains "WordPress".
func TestDiscover_FaviconProbeHashed(t *testing.T)   // /favicon.ico served → Signals[host].FaviconHash non-empty; absent → empty, no error.
func TestDiscover_ProbesStayInScope(t *testing.T)    // probes to the target host only; no out-of-scope probe.
```
- [ ] **Step 2–5:** fail → implement → `go test ./internal/recon/` → commit `feat: capture per-host fingerprint signals in recon`.

---

## Task 3: `techfp` profile + signature matching (Detection A)

**Files:** Create `internal/techfp/techfp.go`, `internal/techfp/techfp_test.go`.

**Interfaces:**
- Consumes: `recon.HostSignals` (Task 2), `kb.KB` (Task 1).
- Produces:
  - `type TechProfile struct { Host string; Server string; BackendLangs, Frameworks, CMS, JSLibs []string; Confidence map[string]int }`
  - `func Detect(signals map[string]recon.HostSignals, k *kb.KB) (map[string]TechProfile, error)` — for each host, match its signals against `k.Signatures()` (header/cookie/meta/path/favicon by `MatchType` regex|exact|word), accumulate per-tech confidence, and bucket detected techs into the profile fields by the signature's `Category`.
  - `func (p TechProfile) Techs() []string` — all detected technologies (for tag/check lookups).

- [ ] **Step 1: Write failing tests**
```go
func TestDetect_IdentifiesStackFromSignals(t *testing.T)
//   signals: Server "nginx", cookie "PHPSESSID", meta "WordPress" → profile.Server=="nginx",
//   BackendLangs contains "php", CMS contains "wordpress"; Confidence positive.
func TestDetect_PerHostProfiles(t *testing.T)   // two hosts with different signals → two distinct profiles.
func TestDetect_EmptySignalsEmptyProfile(t *testing.T) // no matches → empty profile, no error (fail-open input).
```
- [ ] **Step 2–5:** fail → implement (use `OpenMemory` kb in tests) → `go test ./internal/techfp/` → commit `feat: tech fingerprint matching (detection A)`.

---

## Task 4: Detection B — non-destructive nuclei tech-detect + A/B merge

**Files:** Create `internal/checks/techdetect.go`, `internal/checks/techdetect_test.go`; modify `internal/techfp/techfp.go` (merge).

**Interfaces:**
- Consumes: `toolexec.Runner`, `policy.Engine`, `techfp.TechProfile`.
- Produces:
  - `func RunTechDetect(ctx context.Context, r toolexec.Runner, pol *policy.Engine, targets []string) (map[string][]string, bool, error)` — returns host→detected-tech-names. Skips (`true`) when nuclei absent. Invokes nuclei with the tech-detection template selection and **GET-only, not POST-gated** (each target checked with `pol.Check("GET", t)`); parses detected technologies per matched-at host. This is the one nuclei path that runs on read-only engagements.
  - `func MergeDetected(profiles map[string]techfp.TechProfile, detected map[string][]string) map[string]techfp.TechProfile` — folds B's techs into A's profiles, raising confidence / adding techs; never lowers confidence.

- [ ] **Step 1: Write failing tests** (FakeRunner with canned nuclei tech-detect JSONL)
```go
func TestRunTechDetect_ParsesTechnologies(t *testing.T)   // canned output → host→["nginx","php"].
func TestRunTechDetect_SkipsWhenNucleiAbsent(t *testing.T) // Available=false → skipped, nil, no error.
func TestRunTechDetect_UsesGETScopeNotPOSTGate(t *testing.T) // a read-only pol still runs it (GET allowed); assert args are the tech-detect selection.
func TestMergeDetected_AddsTechsAndRaisesConfidence(t *testing.T)
```
- [ ] **Step 2–5:** fail → implement → `go test ./internal/checks/ ./internal/techfp/` → commit `feat: nuclei tech-detect enrichment (detection B) and A/B merge`.

---

## Task 5: Consumer 1 — exclude-peers nuclei targeting in `RunNuclei`

**Files:** Modify `internal/checks/nuclei.go`, `internal/checks/nuclei_test.go`; add exclusive-group data+query to `internal/kb` (`seed.sql`, `kb.go`, `kb_test.go`); update the `run_nuclei` caller in `internal/agent/tools.go` to pass the profile (threaded in Task 7 — here accept a nil-safe param).

**REVISED (operator decision):** nuclei's `-tags` is an INCLUDE filter and its default run already runs every template, so additive `-tags` is redundant and delivers no workload reduction. Instead narrow via **`-exclude-tags`**, excluding only the mutually-exclusive peers of a confidently-detected tech. Single nuclei run (no redundant follow-up). Coverage-safe + fail-open.

**Interfaces:**
- `kb`: add a mutually-exclusive-group mapping (seed table e.g. `tech_exclusive_groups(tech, group_name)`; starter groups `cms` = wordpress/drupal/joomla/magento, `backend` = php/java/dotnet/ruby/python/nodejs/go). `func (k *KB) ExcludePeerTags(detected []string) ([]string, error)` — returns the nuclei tags of group-peers of the detected techs that are themselves NOT in `detected` (i.e. the stacks confidently ruled out). Nil-safe.
- `RunNuclei` gains a final nil-safe param `profiles map[string]techfp.TechProfile` and a nil-safe `*kb.KB`. Behavior: for each target, gather its **adequate-confidence** detected techs; compute `ExcludePeerTags`; run nuclei ONCE with the existing baseline args **plus** `-exclude-tags <baseline excludes>,<peer tags>`. The detected stack's own tags and all agnostic templates are never excluded. nil/empty/low-confidence profile, nil KB ⇒ exactly today's untargeted run (fail open). Single run per target.
- Factor arg construction into `func targetedNucleiArgs(base []string, target string, profiles map[string]techfp.TechProfile, k *kb.KB) []string` — returns base (+`-target`) plus any `-exclude-tags` peer additions; unit-testable without exec.

- [ ] **Step 1: Write failing tests**
```go
func TestExcludePeerTags_RulesOutConfidentPeers(t *testing.T) // kb: detected ["wordpress"] → excludes drupal/joomla/magento tags, NOT wordpress; detected ["php"] → excludes java/dotnet/... not php.
func TestTargetedArgs_ExcludesPeerStacksWhenConfident(t *testing.T) // profile{wordpress high-conf} → args contain "-exclude-tags" including drupal; NOT excluding wordpress or agnostic tags.
func TestTargetedArgs_NeverExcludesDetectedOrUngrouped(t *testing.T) // a detected tech and a tech in no exclusive group are never in the exclude list (coverage safety).
func TestTargetedArgs_LowConfidenceDoesNotNarrow(t *testing.T) // empty/low-confidence profile or nil kb → no extra -exclude-tags; equals the untargeted arg set (fail open).
func TestRunNuclei_NilProfileUnchanged(t *testing.T)          // nil profiles → identical behavior to before this task (regression guard); single run.
```
- [ ] **Step 2–5:** fail → implement → `go build ./... && go vet ./... && go test ./...` (keep existing nuclei/agent + kb tests green; kb seed-hash rebuild still passes) → commit `feat: exclude-peers nuclei targeting (consumer 1)`.

---

## Task 6: `plan.Item.CheckID` + native stack-check framework (Consumer 2 core)

**Files:** Modify `internal/plan/plan.go`, `internal/plan/plan_test.go`; create `internal/checks/stackcheck.go`, `internal/checks/stackcheck_test.go`; modify `internal/agent/tools.go`, `internal/agent/agent.go`, `internal/agent/agent_test.go`.

**Interfaces:**
- `plan.Item` gains `CheckID string `json:"check_id,omitempty"``. `Matches` and `Merge` additionally key on `CheckID` (so two stack checks sharing class+target but different `CheckID` do NOT collapse); existing non-stack items have `CheckID==""` and behave exactly as before.
- `internal/checks/stackcheck.go`: `type StackCheck struct { ID, Class string; Severity string; Run func(ctx, *httpengine.Engine, target string) (hit bool, ev finding.Evidence, err error) }` and a `Registry` mapping `CheckID → StackCheck`. Starter checks: `spring-actuator-env` (GET `/actuator/env` 200 + body marker → `exposed-config`), `django-debug` (trigger error page, detect `DEBUG=True`/traceback → `debug-exposure`), `php-lfi` (a non-destructive LFI canary on a param → `lfi`), `git-exposed` (GET `/.git/config` 200 → `exposed-vcs`), `env-exposed` (GET `/.env` 200 + `=` lines → `exposed-secret`). All GET/non-destructive, through the engine (scope/budget/evidence).
- Agent: a new **execute-phase** tool `run_stack_check` (args `{check_id, target}`) added to `executeTools`. In `dispatch`: hard-gate it against an approved plan item matching `(canonClass(check.Class), target, CheckID)` via the Task-3 pipeline gate semantics extended with `CheckID`; on match, run the registry check; a hit records a **native-verified** finding (`Unverified=false`) with the check's evidence. No approved match ⇒ refusal string, no run (fail-closed, same as the other intrusive tools).
- `plan.Classify` already defaults unknown classes to mutating; the stack-check classes are read-only GETs, so register their canonical classes in the read-oriented set (or mark the proposed items `Mutating:false` explicitly at proposal time) so `approve --all-safe` and the default-safe model gate treat them as non-mutating. (Pick one and test it.)

- [ ] **Step 1: Write failing tests**
```go
// plan_test.go
func TestMatches_DistinguishesByCheckID(t *testing.T)  // same class+target, different CheckID → not a match; same CheckID → match.
// stackcheck_test.go
func TestStackCheck_GitExposedDetectsAndEvidences(t *testing.T) // httptest /.git/config 200 → hit + evidence; 404 → no hit.
// agent_test.go
func TestStackCheck_FindingIsNativeVerified(t *testing.T)
//   execute phase, approved item {class, target, CheckID:"git-exposed"} → run_stack_check records a finding with Unverified==false.
func TestStackCheck_RefusedWithoutApprovedItem(t *testing.T)    // no approved item → refusal string, no finding.
func TestStackCheck_ClassifiedNonMutating(t *testing.T)         // a proposed stack-check item is non-mutating (approvable by --all-safe).
```
- [ ] **Step 2–5:** fail → implement → `go build ./... && go vet ./... && go test ./...` → commit `feat: CheckID + native stack-check framework (consumer 2 core)`.

---

## Task 7: Pipeline integration — detection in discover, profiles to the agent, stack-check proposals

**Files:** Modify `cmd/aipentest/phases.go`, `cmd/aipentest/phases_test.go`; modify `internal/agent/agent.go`/`tools.go` (accept profiles), `internal/workspace/workspace.go` (persist the profile).

**Interfaces:**
- `runDiscover` (phases.go:~316): after `recon.Discover`, open the `kb` (graceful if unavailable), call `techfp.Detect(surface.Signals, kb)` then `RunTechDetect`+`MergeDetected` when nuclei is present, producing `profiles map[string]techfp.TechProfile`. Then: (a) deterministically generate **proposed stack-check `plan.Item`s** from `kb.Checks(profileTechs)` for each in-scope host (class from the registry, `Target`=host, `CheckID`, `Mutating:false`, `Status:proposed`) and `plan.Merge` them with the model's proposals; (b) thread `profiles` into `agent.New`/`PhaseOptions` so the `run_nuclei` tool targets additively and the model sees a profile summary; (c) persist the profile to the workspace (`SaveTechProfiles`).
- `runExecute` similarly threads `profiles` so `run_nuclei`/stack checks target correctly.
- Agent `PhaseOptions` gains `TechProfiles map[string]techfp.TechProfile`; `run_nuclei` dispatch passes them to `RunNuclei`; the discover surface summary shown to the model includes a per-host tech line.
- `workspace`: `SaveTechProfiles`/`LoadTechProfiles` (`techprofiles.json`).

- [ ] **Step 1: Write failing tests** (`phases_test.go`, with a fake provider + a seeded `:memory:`/temp kb and an httptest target)
```go
func TestDiscover_ProducesTechProfileAndStackProposals(t *testing.T)
//   target advertising php+wordpress signals → workspace techprofiles.json has the host profile;
//   plan.json contains proposed stack-check items (CheckID set, Mutating false) for the detected techs.
func TestDiscover_NoKBDegradesGracefully(t *testing.T)  // kb unavailable → discover still completes; no stack proposals; no crash.
```
- [ ] **Step 2–5:** fail → implement → `go build ./... && go vet ./... && go test ./...` → commit `feat: wire tech fingerprinting into the discover/execute pipeline`.

---

## Task 8: `history.db` at report + hardening

**Files:** Modify `internal/kb` or create `internal/history/history.go` + test; modify `cmd/aipentest/phases.go` (`runReport`), `cmd/aipentest/phases_test.go`.

**Interfaces:**
- `history` (modernc sqlite, local file): `Open(path)`, `Append(engagement, profiles, findings)` writing `engagements`/`tech_profiles`/`findings` per the design schema. **Secret values are masked** (reuse the finding/evidence masking) before writing; raw secrets never stored. `history.db` location is operator-local; an unwritable DB logs a warning and does not fail the run.
- `runReport` appends the completed engagement (name, target, outcome, per-host profiles, findings) after rendering.

- [ ] **Step 1: Write failing tests**
```go
func TestHistory_AppendRoundTrips(t *testing.T)        // Append then query back the engagement + a profile + a finding.
func TestHistory_MasksSecretValues(t *testing.T)       // a finding carrying a raw secret → the stored row contains the masked form, never the raw value.
func TestReport_HistoryUnwritableWarnsNotFails(t *testing.T) // an unwritable history path → report still succeeds.
```
- [ ] **Step 2–5:** fail → implement → `go build ./... && go vet ./... && go test ./...` → commit `feat: cross-run engagement history (history.db) at report`.
- [ ] **Hardening/whole-branch pass** (handled by the SDD final review): audit fail-open narrowing, native-verification of stack checks, redaction into history, and graceful degradation (nuclei/kb absent).

---

## Notes

- **New dependency:** `modernc.org/sqlite` (pure Go) — the only non-stdlib addition; confirm it is cgo-free in CI.
- The `agent.New`/`PhaseOptions` and `RunNuclei` signature growth (Tasks 5–7) is the main integration ripple; update all callers in the owning task and keep the suite green.
- `plan.Item.CheckID` (Task 6) is additive — existing items and the existing gate behavior are unchanged when `CheckID==""`.
- This feature builds on the merged phased pipeline (Project 1). It does not change the live run-state persistence (workspace JSON); SQLite is additive (knowledge base + history).
