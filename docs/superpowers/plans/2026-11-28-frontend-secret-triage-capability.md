# Frontend Secret-Key Triage Capability Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Turn the secret candidates recon already harvests from served frontend assets into credible findings, using a deterministic publishable-vs-secret classifier (so publishable-by-design keys don't flood the report), exposed as a `scan_frontend_secrets` agent tool; genuinely-ambiguous candidates are surfaced to the model to triage.

**Architecture:** `internal/checks/frontendsecrets.go` classifies each `recon.SecretCandidate{Value,Kind,SourceURL}` into **sensitive** (a real exposed secret → a verified finding), **publishable** (safe-by-design → no finding), or **unknown** (ambiguous → surfaced for model triage). The agent tool `scan_frontend_secrets` runs the classifier over the already-discovered `recon.Surface`, records the sensitive ones directly as native-verified findings, and returns a **redacted** summary (counts + the unknowns, values masked) so the model can `record_finding` for any unknowns it judges sensitive (those stay `Unverified`). No new dependency.

**Tech Stack:** Go 1.25, stdlib + testify. Module `github.com/lamcao/aipentest`.

**Spec:** design doc §7.7 / v1 "frontend exposure (black-box)"; the established `checks`/agent pattern.

## Global Constraints
- **Credibility first:** a *verified* finding is only produced for a candidate matching a known **sensitive** pattern. Publishable-by-design keys produce NO finding. Ambiguous candidates are NOT auto-flagged as verified — they are returned for model/operator triage and, if the model records them, stay `Unverified`.
- The raw secret value stays in the store/evidence (local, unredacted) but is **redacted before any provider message** (reuse the existing redaction on the tool result) — the model and report tiers never leak the raw value except the local technical report.
- Deterministic classification lives in Go (`checks`), not the model.
- Offline deterministic tests; no network (this check consumes an in-memory `recon.Surface`, no engine calls).

## Review Focus
- A **publishable** key (Stripe `pk_live_...`, Firebase `AIza...`+firebaseConfig, reCAPTCHA site key) must NOT become a finding. → Task 1 test.
- A **sensitive** secret (Stripe `sk_live_`, AWS `AKIA...`, `-----BEGIN PRIVATE KEY-----`, GitHub `ghp_`, Slack `xoxb-`) MUST become a finding with correct severity. → Task 1 test.
- An **ambiguous** candidate (an unrecognized high-entropy string) must be classified `unknown` (not a false verified finding). → Task 1 test.
- The tool must NOT send raw secret values to the provider — the returned summary masks values. → Task 2 test.
- `scan_frontend_secrets` on an empty surface records nothing and does not crash. → Task 2 test.

---

## Task 1: Deterministic frontend-secret classifier

**Files:**
- Create: `internal/checks/frontendsecrets.go`, `internal/checks/frontendsecrets_test.go`

**Interfaces:**
- Consumes: `internal/recon` (`Surface`, `SecretCandidate`), `internal/finding`.
- Produces:
  - `type SecretClass int` with `Publishable`, `Sensitive`, `Unknown`.
  - `func ClassifySecret(c recon.SecretCandidate) (SecretClass, severity string)` — pattern/prefix based:
    - **Publishable** (no finding): Stripe `pk_live_`/`pk_test_`, Google `AIza` browser keys, Firebase config apiKey, reCAPTCHA `6L` site keys.
    - **Sensitive** (finding) with severity: `-----BEGIN` private keys / AWS `AKIA` / Stripe `sk_`/`rk_` → **critical**; GitHub `ghp_`/`gho_`/`ghs_`/`github_pat_`, Slack `xox[bpas]-`, Google service-account JSON, generic `password`/`secret`-assigned high-entropy → **high**.
    - **Unknown** otherwise.
  - `func FrontendSecretFindings(s recon.Surface) (sensitive []finding.Finding, unknown []recon.SecretCandidate)` — builds a `class:"exposed-secret"` finding per Sensitive candidate (`Endpoint = SourceURL`, Title "Exposed <Kind> in frontend asset", filled Consequence/Remediation, Evidence = one item noting the kind + SourceURL with the raw value in the response body field) and collects the Unknowns. Publishable candidates are dropped.

- [ ] **Step 1: Write failing tests**

```go
func TestClassifySecret_Publishable(t *testing.T)   // pk_live_, AIza..., 6Lc... -> Publishable, no finding
func TestClassifySecret_Sensitive(t *testing.T)     // sk_live_, AKIA..., BEGIN PRIVATE KEY, ghp_, xoxb- -> Sensitive, right severity
func TestClassifySecret_Unknown(t *testing.T)       // random high-entropy -> Unknown
func TestFrontendSecretFindings_SplitsSensitiveFromPublishableAndUnknown(t *testing.T)
//   a surface with one pk_ (drop), one sk_ (finding), one random (unknown) -> 1 finding, 1 unknown
func TestFrontendSecretFindings_FindingHasSourceAndKind(t *testing.T) // evidence/endpoint carry SourceURL + kind
```

- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the classifier (one table/slice of `{pattern, class, severity}`, checked in order; use compiled regexps/prefix checks) and `FrontendSecretFindings`.
- [ ] **Step 4: Run tests, verify they pass; `go vet ./...`.**
- [ ] **Step 5: Commit** — `feat: deterministic frontend secret classifier`.

---

## Task 2: `scan_frontend_secrets` agent tool

**Files:**
- Modify: `internal/agent/tools.go` (toolDefs + dispatch), `internal/agent/agent_test.go`

**Interfaces:**
- Produces: a `scan_frontend_secrets` `llm.ToolDef` (no args / empty object schema), and a `dispatch` case that:
  - calls `checks.FrontendSecretFindings(a.surface)`,
  - adds each sensitive finding to `a.store` as native-verified (set `Unverified=false`; these come from the deterministic classifier, not the model) — attach the raw candidate evidence,
  - returns a JSON summary to the model: `{recorded: N, unknown: [{kind, source_url, value_masked}...]}` where values are masked via `llm.Redact`/replacement so the raw secret never reaches the provider. The model may then `record_finding` for any unknown it judges sensitive (those stay Unverified).

- [ ] **Step 1: Write failing tests**

```go
func TestRun_ScanFrontendSecretsRecordsSensitiveAsVerified(t *testing.T)
//   Agent.New given a surface with a sk_live_ candidate; fake scripts scan_frontend_secrets -> empty.
//   Assert store has 1 finding, class exposed-secret, Unverified==false, evidence carries the SourceURL.
func TestRun_ScanFrontendSecretsMasksValuesToProvider(t *testing.T)
//   Surface with a sk_live_SECRET; after Run, the tool message the FakeProvider received (Calls) must NOT contain the raw secret, while the stored finding keeps it.
func TestRun_ScanFrontendSecretsEmptySurfaceNoCrash(t *testing.T)
```

- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the tool def + dispatch. Reuse the existing redaction helpers for the summary. Keep the raw values only in the store.
- [ ] **Step 4: Run tests, verify they pass; `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: expose scan_frontend_secrets agent tool`.

---

## Notes
- Severity tuning and the exact pattern list are refinable; start with the well-known high-signal patterns above.
- Source-repo secret scanning (trufflehog/gitleaks on a provided repo) is the separate external-tool plan, not this one.
