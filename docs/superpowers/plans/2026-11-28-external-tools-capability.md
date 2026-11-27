# External-Tool Orchestration Capability (nuclei + source-repo secrets)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Orchestrate best-in-class external scanners on the spine: `nuclei` for CVE/misconfig against in-scope targets, and `gitleaks` + `trufflehog` for secrets in an optional source repo — each exposed as an agent tool, degrading gracefully when a tool isn't installed, with offline (stubbed) tests.

**Architecture:** A small `exec`-runner abstraction (interface, so tests stub it) with tool-availability detection. Two checks parse the tools' JSON(L) into native-verified `finding.Finding`s. Two agent tools (`run_nuclei`, `scan_source_secrets`) dispatch them. Because external tools make their OWN requests/filesystem reads (OUTSIDE the httpengine/policy spine), the plan constrains them explicitly (see Constraints).

**Tech Stack:** Go 1.25, stdlib (`os/exec`, `encoding/json`), testify. External CLIs: `nuclei`, `gitleaks`, `trufflehog` (installed on this machine). Module `github.com/lamcao/aipentest`.

**Spec:** design doc hybrid-orchestration scope; the established `checks`/agent pattern.

## Global Constraints
- **External tools run OUTSIDE the in-code safety spine** (their own HTTP/FS access), so constrain them:
  - `nuclei`: run ONLY against the configured in-scope target(s); pass **`-exclude-tags dos,intrusive,fuzzing`** (non-destructive) and disable template interactsh/off-scope follow where configurable; never pass a target the policy engine would reject (validate each target URL with `policy.Engine.Check` before invoking).
  - `trufflehog`: run with **`--no-verification`** by default — verification sends candidate secrets to third-party services, which is unacceptable for NDA engagements. (A later opt-in could enable it.)
  - `gitleaks`: local filesystem only (no network).
- **Graceful degradation:** if a tool is not on `PATH`, the check returns no error and a clear "skipped: <tool> not installed" note — never a hard failure.
- Findings a tool confirms are **native-verified** (`Unverified=false`). Secret values from source scans are **masked before reaching the provider** (like `scan_frontend_secrets`); raw stays local in the store.
- **Offline deterministic tests:** every test stubs the runner with canned tool output — no real `nuclei`/`gitleaks`/`trufflehog` execution, no network, in CI. Tool-present and tool-absent paths both tested via the stub.

## Review Focus
- A tool that is absent (`LookPath` fails) must yield a graceful skip, not an error or crash. → Tasks 2/3 tests.
- `nuclei` must be invoked with the non-destructive exclusions and only in-scope targets (an out-of-scope target must be refused before exec). → Task 2 test (assert args + a policy-rejected target is not run).
- `trufflehog` must be invoked with `--no-verification`. → Task 3 test (assert args).
- Malformed / empty tool output must not crash the parser. → Tasks 2/3 tests.
- Source-secret values must not reach the provider via the tool. → Task 4 test.

---

## Task 1: Command-runner abstraction + availability

**Files:** Create `internal/toolexec/runner.go`, `internal/toolexec/runner_test.go`

**Interfaces:**
- `type Runner interface { Available(name string) bool; Run(ctx context.Context, name string, args ...string) (stdout []byte, stderr []byte, err error) }`
- `func NewExecRunner() *ExecRunner` — real impl: `Available` = `exec.LookPath(name) == nil`; `Run` = `exec.CommandContext(ctx, name, args...)` capturing stdout/stderr.
- A test stub (in the package or exported `FakeRunner{Avail map[string]bool; Out map[string][]byte; Err map[string]error; Calls [][]string}`) is fine to live beside it for other packages' tests, OR each check package defines its own — builder's choice; keep it simple.

- [ ] Steps: TDD — `TestExecRunner_AvailableTrueForGoItself` (or `/bin/sh`), `TestExecRunner_RunCapturesStdout` (run `echo hi`), `TestExecRunner_AvailableFalseForMissing`. Implement. Commit `feat: external command runner abstraction`.

---

## Task 2: nuclei orchestration

**Files:** Create `internal/checks/nuclei.go`, `internal/checks/nuclei_test.go`

**Interfaces:**
- `func RunNuclei(ctx context.Context, r toolexec.Runner, pol *policy.Engine, targets []string) (findings []finding.Finding, skipped bool, err error)` —
  - if `!r.Available("nuclei")` → `nil, true, nil` (skipped).
  - filter `targets` to those `pol.Check("GET", t).Allowed`; if none remain, skip.
  - invoke `nuclei` with `-jsonl -silent -duc -exclude-tags dos,intrusive,fuzzing -target <each>` (builder tunes exact flags), parse each JSONL line into a finding: `Class` from template severity/type (e.g. `"cve"` if template-id looks like a CVE else `"misconfig"`), `Severity` from nuclei's severity, `Endpoint` = matched-at URL, Title = template name, Evidence = one item with the raw nuclei JSON line in the body. Malformed lines skipped.

- [ ] Steps: TDD with a FakeRunner returning canned nuclei JSONL (one CVE + one misconfig line) → 2 findings with right class/severity/endpoint; `..._SkipsWhenNucleiAbsent`; `..._RefusesOutOfScopeTarget` (a target the pol rejects isn't passed / no finding); `..._MalformedLineIgnored`; assert the invocation args include the non-destructive exclude-tags. Implement. Commit `feat: nuclei CVE/misconfig orchestration`.

---

## Task 3: source-repo secret scan (gitleaks + trufflehog)

**Files:** Create `internal/checks/sourcesecrets.go`, `internal/checks/sourcesecrets_test.go`

**Interfaces:**
- `func ScanSourceSecrets(ctx context.Context, r toolexec.Runner, repoPath string) (findings []finding.Finding, skipped bool, err error)` —
  - if `repoPath == ""` → skipped. Run `gitleaks` (`detect --source <repo> --report-format json --no-banner`) and `trufflehog` (`filesystem <repo> --json --no-verification`) when each is `Available`; if neither available → skipped.
  - parse each tool's JSON into `class:"exposed-secret-source"` findings (`Endpoint` = `<file>#<line>` or `<file>#<hash8>`, Title = rule/detector + file, Evidence = the raw secret value in the body, Severity high). **Merge/dedup** across the two tools by file+secret so the same secret found by both isn't double-counted.

- [ ] Steps: TDD with FakeRunner returning canned gitleaks JSON + canned trufflehog JSON → merged findings (a secret both tools find appears once); `..._SkipsWhenNoRepo`; `..._SkipsWhenNeitherToolInstalled`; `..._TrufflehogInvokedWithNoVerification` (assert args); `..._MalformedOutputIgnored`. Implement. Commit `feat: source-repo secret scan (gitleaks+trufflehog)`.

---

## Task 4: agent tools `run_nuclei` + `scan_source_secrets`

**Files:** Modify `internal/agent/agent.go` (carry targets + source-repo path into the Agent), `internal/agent/tools.go`, `internal/agent/agent_test.go`

**Interfaces:**
- Extend `agent.New(...)` to also receive `targets []string` and `sourceRepoPath string` (and a `toolexec.Runner`, defaulting to `NewExecRunner()`), stored on the Agent; update `cmd/aipentest/run.go` to pass `cfg.Targets`, `cfg.SourceRepoPath`.
- `run_nuclei` tool (no args) → `checks.RunNuclei(ctx, a.runner, a.pol?, a.targets)`; add each finding to the store as native-verified; return a summary (count, skipped?) to the model.
- `scan_source_secrets` tool (no args) → `checks.ScanSourceSecrets(ctx, a.runner, a.sourceRepoPath)`; add findings native-verified; return a **value-masked** summary (count + masked) to the model — raw secrets stay in the store only.
- The Agent needs the `*policy.Engine` for nuclei target filtering — pass it into `New` too (or expose from the engine).

- [ ] Steps: TDD with a FakeRunner injected into the Agent: `TestRun_RunNucleiRecordsFindings` (canned nuclei → store has the findings, verified); `TestRun_ScanSourceSecretsMasksValuesToProvider` (canned gitleaks secret → store keeps raw, provider message masked); `TestRun_ExternalToolsSkipGracefullyWhenAbsent`. Keep all existing agent tests green (the `New` signature change ripples — update every caller incl. `cmd/aipentest/run.go` and existing agent tests). Implement. Commit `feat: run_nuclei and scan_source_secrets agent tools`.

---

## Notes
- The `New` signature change is the main integration risk — update all callers and the e2e test.
- Exact nuclei/gitleaks/trufflehog flags + JSON shapes should be confirmed against the installed versions during implementation (the builder may run `nuclei -h` etc.), but all TESTS use stubbed canned output.
