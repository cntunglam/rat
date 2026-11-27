# Real LLM Provider Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the agent runnable against a real model — two providers behind the existing `llm.Provider` interface (Anthropic default + a fail-closed OpenAI-compatible/local provider), built on the official Go SDKs, with correct tool-calling history replay, real token accounting, and honest stop-reasons.

**Architecture:** Extend the neutral `llm` seam so each assistant turn round-trips a provider-native handle (preserving Claude thinking/tool-use blocks) and carries a stop-reason + real usage. Implement `AnthropicProvider` and `OpenAIProvider` on the official SDKs, each tested offline by pointing the SDK at an `httptest` mock. Wire `newProvider` to construct the right provider from config, reading keys from env, with the OpenAI-compatible path fail-closed (requires an explicit base URL, never falls back to cloud). The `FakeProvider` stays the backbone of agent-loop tests.

**Tech Stack:** Go 1.23; `github.com/anthropics/anthropic-sdk-go/v2`; `github.com/openai/openai-go`; stdlib `net/http/httptest` for tests. Module `github.com/lamcao/aipentest`.

**Spec:** `docs/superpowers/specs/2026-11-28-real-llm-provider-design.md`

## Global Constraints

- Go 1.23; the **official** Anthropic + OpenAI Go SDKs (no hand-rolled HTTP, no OpenAI-compat shim for Anthropic).
- Default model **`claude-opus-5-5`**; the Anthropic provider uses **adaptive thinking** (`thinking: {type:"adaptive"}`). Model is configurable via `ProviderConfig.Model`; never silently downgraded.
- **API keys come from environment variables only** — never from the config file, and never written to a log line, an error string, the report, or evidence.
- The **`openai-compatible` provider is fail-closed**: it REQUIRES an explicit `base_url`, errors at startup if it is empty, and never falls back to a cloud endpoint or an ambient cloud API key. A distinct `openai` name is used for deliberate OpenAI cloud.
- **`MaxTokens` is a cumulative spend cap** — accumulate each turn's real `InputTokens + OutputTokens` across the run.
- **Honest outcomes:** a no-tool-call turn that ended on `max_tokens`/`refusal`, or a provider context/limit error, maps to a distinct run Outcome — never `OutcomeCompleted`.
- The foundation's **redaction-before-provider** path (`agent.go` redacts evidence before `Chat`) stays intact and untouched.
- **Tests are offline and deterministic:** SDKs pointed at an `httptest` mock; no network, no real keys, no real spend in CI.

## Review Focus

- **`openai-compatible` with an empty `base_url`** must error at startup, never silently send the engagement to a cloud endpoint. → Task 2 (config validation) + Task 5 (factory) tests.
- **Ambient cloud env present** (`OPENAI_API_KEY` / `ANTHROPIC_BASE_URL` set) must not make the local provider attach a cloud key or cloud base. → Task 5 test: `openai-compatible` with empty base_url errors regardless of env; it reads the key from the *configured* env var only.
- **A no-tool-call turn that ended on `max_tokens` or `refusal`** must become a distinct Outcome, not `OutcomeCompleted` (upholds the no-silent-false-clean guarantee). → Task 1 test.
- **An API error must never contain the API key** in the returned error or any log. → Tasks 3, 4, 5 tests.
- **Multi-turn replay** must reconstruct a valid history (assistant tool_use + matching tool_result), or a real API would 400 mid-run. → Tasks 3 & 4 round-trip tests inspecting the second request the mock receives.

---

## Task 1: Extend the llm seam (native handle, stop-reason, usage) + agent honest outcomes

**Files:**
- Modify: `internal/llm/provider.go`, `internal/llm/fake.go`, `internal/agent/agent.go`
- Test: `internal/llm/fake_test.go`, `internal/agent/agent_test.go`

**Interfaces:**
- Produces:
  - `type Usage struct { InputTokens, OutputTokens int }`
  - `type Response struct { Text string; ToolCalls []ToolCall; StopReason string; Usage Usage; Native any }` (adds `StopReason`, `Usage`, `Native` to the existing struct)
  - `type Message struct { Role, Text, ToolCallID string; ToolCalls []ToolCall; Native any }` (adds `ToolCalls`, `Native`)
  - Stop-reason constants: `StopEndTurn = "end_turn"`, `StopToolUse = "tool_use"`, `StopMaxTokens = "max_tokens"`, `StopRefusal = "refusal"`, `StopOther = "other"`.
  - `var ErrProviderLimit = errors.New("llm: provider context/limit reached")` — a sentinel providers return for context-window-overflow / unrecoverable-limit errors.
  - New agent Outcome constants: `OutcomeTruncated`, `OutcomeRefused`, `OutcomeProviderLimit` (alongside the existing ones).
- Consumes: nothing new.

- [ ] **Step 1: Write the failing tests**

```go
// agent_test.go
func TestRun_MaxTokensTurnIsNotCompleted(t *testing.T) {
  // Fake scripts a single Response{Text:"...", StopReason: llm.StopMaxTokens} (no tool calls).
  // After Run: a.Outcome() == OutcomeTruncated, NOT OutcomeCompleted.
}
func TestRun_RefusalTurnIsNotCompleted(t *testing.T) { /* StopRefusal -> OutcomeRefused */ }
func TestRun_ProviderLimitErrorIsCleanOutcome(t *testing.T) {
  // Fake returns (Response{}, llm.ErrProviderLimit): Run returns nil, Outcome()==OutcomeProviderLimit, partial findings kept.
}
func TestRun_AccumulatesRealUsageAgainstMaxTokens(t *testing.T) {
  // Fake scripts responses carrying Usage; MaxTokens small -> OutcomeTokenBudget; assert it trips on summed real usage, not chars/4.
}
func TestRun_AppendsAssistantToolCallsAndNativeToHistory(t *testing.T) {
  // Fake scripts tool_use then empty; inspect FakeProvider.Calls[1].Msgs: the assistant message carries ToolCalls (and Native is round-tripped as set).
}
// fake_test.go
func TestFake_ScriptedStopReasonAndUsageReturned(t *testing.T)
```

- [ ] **Step 2: Run tests, verify they fail** — `go test ./internal/agent/ ./internal/llm/` → FAIL (new fields/constants undefined).
- [ ] **Step 3: Implement**
  - Add the struct fields + constants + `ErrProviderLimit` in `provider.go`.
  - `agent.go`: when appending the assistant turn, set `ToolCalls: resp.ToolCalls` and `Native: resp.Native`. Replace token accounting: accumulate `resp.Usage.InputTokens + resp.Usage.OutputTokens`; when a response reports zero usage, fall back to the existing `estimateTokens` so untouched tests still work. On a no-tool-call turn, pick the Outcome from `resp.StopReason`: `StopEndTurn` or empty → `OutcomeCompleted`; `StopMaxTokens` → `OutcomeTruncated`; `StopRefusal` → `OutcomeRefused`; any other value (incl. `StopOther`) → `OutcomeProviderLimit`. On a `Chat` error, `errors.Is(err, llm.ErrProviderLimit)` → set `OutcomeProviderLimit`, return nil (clean, partial findings kept) — keep the existing ctx/budget handling.
  - `fake.go`: no behavior change needed beyond returning the scripted `Response` (which now carries the new fields); confirm `Calls` still records msgs.
- [ ] **Step 4: Run tests, verify they pass; run `go test ./...`.**
- [ ] **Step 5: Commit** — `feat: llm seam carries native turn, stop-reason, usage; agent honest outcomes`.

---

## Task 2: ProviderConfig fields + fail-closed validation

**Files:**
- Modify: `internal/config/config.go`
- Test: `internal/config/config_test.go`, new fixtures under `internal/config/testdata/`

**Interfaces:**
- Produces (on `config.ProviderConfig`): `BaseURL string`, `APIKeyEnv string`, `MaxTokens int` (optional model-tuning; keep the set minimal). `Name` + `Model` already exist. Add YAML tags (`base_url`, `api_key_env`, `max_tokens`).
- Validation rule (in the existing `validate()`): if `Provider.Name == "openai-compatible"` then `Provider.BaseURL` must be non-empty, else a descriptive error (`openai-compatible provider requires base_url`).

- [ ] **Step 1: Write the failing tests**

```go
func TestLoad_OpenAICompatibleRequiresBaseURL(t *testing.T) {
  // fixture: provider.name=openai-compatible, no base_url -> Load errors, message contains "base_url".
}
func TestLoad_OpenAICompatibleWithBaseURLOK(t *testing.T) { /* loads fine */ }
func TestLoad_AnthropicIgnoresBaseURL(t *testing.T) { /* anthropic without base_url still loads */ }
```

- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** the fields (with YAML tags, strict decoding already on) and the validation branch. Add the three fixtures.
- [ ] **Step 4: Run tests, verify they pass.**
- [ ] **Step 5: Commit** — `feat: provider config base_url/api_key_env + fail-closed openai-compatible validation`.

---

## Task 3: Anthropic provider

**Files:**
- Create: `internal/llm/anthropic.go`, `internal/llm/anthropic_test.go`
- Modify: `go.mod`/`go.sum` (`go get github.com/anthropics/anthropic-sdk-go/v2`)

**Interfaces:**
- Consumes: `llm.Message`, `llm.ToolDef`, `llm.Response`, `llm.Usage`, stop constants, `ErrProviderLimit` (Task 1).
- Produces:
  - `type AnthropicProvider struct { ... }`
  - `func NewAnthropic(apiKey, model, baseURL string) *AnthropicProvider` (baseURL optional, for tests; apiKey already resolved from env by the caller)
  - `func (p *AnthropicProvider) Chat(ctx, msgs []llm.Message, tools []llm.ToolDef) (llm.Response, error)` — builds `anthropic.MessageNewParams` (Model, MaxTokens, adaptive `Thinking`, `Tools` from `ToolDef` JSON-Schema, `Messages` from neutral history), calls `client.Messages.New`, parses content into `Response` (text block → `Text`; `tool_use` block → `ToolCall{ID,Name,Args}`; `resp.ToParam()` → `Native`; `resp.Usage` → `llm.Usage`; `resp.StopReason` mapped to the stop constants). History rebuild: for an assistant `Message` whose `Native` is this provider's `anthropic.MessageParam`, append it verbatim; a `tool` message → a user message carrying a `tool_result` block keyed by `ToolCallID`; system/user map directly; fall back to `Text`+`ToolCalls` when `Native` isn't ours. On a context-window/limit API error, return `ErrProviderLimit`; on other API errors return a wrapped error that **does not include the API key**.

- [ ] **Step 1: Write the failing tests** (point the SDK at an `httptest` mock via `option.WithBaseURL`)

```go
func TestAnthropic_ParsesTextTurn(t *testing.T)        // mock returns text + usage + end_turn -> Response fields set
func TestAnthropic_ParsesToolCallTurn(t *testing.T)    // mock returns tool_use -> ToolCalls populated, StopReason tool_use
func TestAnthropic_MapsMaxTokensStop(t *testing.T)     // stop_reason max_tokens -> llm.StopMaxTokens
func TestAnthropic_ReplayReconstructsHistory(t *testing.T) // 2nd Chat with assistant Native + tool result -> inspect request body the mock got: assistant tool_use + matching tool_result present
func TestAnthropic_ErrorDoesNotLeakKey(t *testing.T)   // mock 400; returned error string does not contain the key
```

- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** `anthropic.go` per the Go SDK (README patterns: `anthropic.NewClient(option.WithAPIKey, option.WithBaseURL)`, `client.Messages.New`, `resp.ToParam()`, adaptive `ThinkingConfigParamUnion{OfAdaptive: ...}`, `MaxTokens`). Map tool JSON Schema into the SDK tool param's input schema.
- [ ] **Step 4: Run tests, verify they pass; `go vet ./...`.**
- [ ] **Step 5: Commit** — `feat: Anthropic provider (adaptive thinking, tool-calling, native replay, usage)`.

---

## Task 4: OpenAI-compatible provider (fail-closed local)

**Files:**
- Create: `internal/llm/openai.go`, `internal/llm/openai_test.go`
- Modify: `go.mod`/`go.sum` (`go get github.com/openai/openai-go`)

**Interfaces:**
- Consumes: the Task 1 types.
- Produces:
  - `type OpenAIProvider struct { ... }`
  - `func NewOpenAI(apiKey, model, baseURL string) *OpenAIProvider` — `baseURL` set via `option.WithBaseURL`; `apiKey` via `option.WithAPIKey` (may be empty for local).
  - `func (p *OpenAIProvider) Chat(...) (llm.Response, error)` — translate neutral msgs/tools to chat-completions (`tools`=functions from `ToolDef`; assistant replay via `Native` = the native assistant message with `tool_calls`; `tool` message → `role:"tool"` with `tool_call_id`=`ToolCallID`); parse the assistant message → `Response` (content→Text, `tool_calls`→`ToolCall`, `finish_reason`→stop constants incl. `length`→`StopMaxTokens`, `resp.Usage`→`llm.Usage`, native message→`Native`). Context/limit error → `ErrProviderLimit`; errors never include the key.

- [ ] **Step 1: Write the failing tests** (SDK pointed at an `httptest` mock via `option.WithBaseURL`)

```go
func TestOpenAI_ParsesTextTurn(t *testing.T)
func TestOpenAI_ParsesToolCallTurn(t *testing.T)       // tool_calls -> ToolCalls
func TestOpenAI_MapsLengthFinishToMaxTokens(t *testing.T) // finish_reason "length" -> StopMaxTokens
func TestOpenAI_ReplayReconstructsHistory(t *testing.T) // 2nd Chat: inspect request body -> assistant tool_calls + role:tool result present
func TestOpenAI_ErrorDoesNotLeakKey(t *testing.T)
```

- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** `openai.go` using the OpenAI Go SDK (fetch its tool-calling docs for exact types — do not guess). `NewOpenAI` sets base URL + optional key.
- [ ] **Step 4: Run tests, verify they pass; `go vet ./...`.**
- [ ] **Step 5: Commit** — `feat: OpenAI-compatible provider (base-URL local, tool-calling, native replay, usage)`.

---

## Task 5: Provider factory, wiring, env keys, docs

**Files:**
- Modify: `cmd/aipentest/run.go` (replace the `newProvider` stub), and a config docs file (`README.md` or `docs/`)
- Test: `cmd/aipentest/run_test.go` (or extend `e2e_test.go`)

**Interfaces:**
- Consumes: `config.ProviderConfig`, `llm.NewAnthropic`, `llm.NewOpenAI`.
- Produces: `func newProvider(cfg config.ProviderConfig) (llm.Provider, error)`:
  - `cfg.Name == ""` or `"anthropic"` → resolve key from `cfg.APIKeyEnv` or `ANTHROPIC_API_KEY`; error (naming the env var, not its value) if unset; `llm.NewAnthropic(key, cfg.Model_or_default, "")`.
  - `"openai"` (explicit cloud) → key from `cfg.APIKeyEnv` or `OPENAI_API_KEY`; default base URL.
  - `"openai-compatible"` (**fail-closed local**) → require `cfg.BaseURL` non-empty (error otherwise, even though config validation also checks — defense in depth); key is optional and read ONLY from `cfg.APIKeyEnv` if set (never an ambient cloud default); `llm.NewOpenAI(key, cfg.Model, cfg.BaseURL)`.
  - Unknown name → descriptive error.
  - Default model when `cfg.Model == ""`: `claude-opus-5-5` for anthropic.

- [ ] **Step 1: Write the failing tests**

```go
func TestNewProvider_AnthropicNeedsKeyEnv(t *testing.T)   // unset env -> error names the var, not a value
func TestNewProvider_OpenAICompatibleRequiresBaseURL(t *testing.T) // empty base_url -> error, regardless of OPENAI_API_KEY being set (Review Focus)
func TestNewProvider_OpenAICompatibleDoesNotUseAmbientCloudKey(t *testing.T) // key read only from cfg.APIKeyEnv
func TestNewProvider_UnknownNameErrors(t *testing.T)
```

- [ ] **Step 2: Run tests, verify they fail.**
- [ ] **Step 3: Implement** `newProvider` per the above. Write the config/README docs: the three provider names, the env-var names, that `openai-compatible` needs `base_url` and keeps traffic local, and the **recommended local models** note from the design (§7.7): tool-calling is required; DeepHat V2 / Qwen2.5-Coder-7B / Foundation-Sec-8B-Instruct, with the verify-and-vet caveat.
- [ ] **Step 4: Run tests, verify they pass; `go build ./... && go vet ./... && go test ./...`.**
- [ ] **Step 5: Commit** — `feat: provider factory wiring (fail-closed local, env keys) + config docs`.

---

## Notes
- No change to the agent's attack behavior or the foundation's redaction/finding paths beyond the seam fields in Task 1.
- A prompted-JSON tool-calling fallback for non-tool-calling local models, streaming, `refusal` server-side fallback, and Bedrock/Vertex/Foundry clients are explicit non-goals (future plans).
