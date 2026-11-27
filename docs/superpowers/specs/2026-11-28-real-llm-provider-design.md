# Real LLM Provider — Design

**Date:** 2026-11-28
**Status:** Draft for approval
**Builds on:** `2026-11-27-ai-pentest-agent-foundation.md` (the foundation walking skeleton, now merged)

---

## 1. Intent & Why

The foundation agent runs end-to-end but against a *stub* provider — `newProvider()` returns "not configured", so the tool can't actually call a model and therefore can't run a real engagement. This plan makes the agent **actually runnable against a real model**, with two concrete providers behind the existing `llm.Provider` interface:

1. **Anthropic (Claude)** — the cloud default.
2. **OpenAI-compatible** — one implementation that targets the OpenAI API *and*, via a base-URL override, local/self-hosted runtimes (Ollama, vLLM, LM Studio) for **NDA-restricted clients** who cannot send traffic to a third-party cloud.

After this plan, a consultant can point the CLI at a staging target with a real `claude-opus-5-5` (or a local model) and get a genuine autonomous run + report.

## 2. Goals

- Two working providers implementing `llm.Provider.Chat(ctx, msgs, tools) (Response, error)`, built on the **official Go SDKs** (`github.com/anthropics/anthropic-sdk-go/v2`, `github.com/openai/openai-go`).
- Correct, replayable tool-calling conversations with current Claude models — assistant turns preserve their **native content** (thinking + tool-use blocks) across turns.
- The OpenAI-compatible provider reaches a **local endpoint** via a configurable base URL, with the API key optional (local runtimes need none).
- Secrets (API keys) come from **environment variables**, never the config file, never logged.
- Provider + model selectable from `ProviderConfig`; `newProvider()` constructs the real provider from config.
- **Offline, deterministic tests** — each provider is tested against an `httptest` mock server (the SDK pointed at it via base-URL); no network, no real keys, no real spend in CI. The `FakeProvider` stays for agent-loop tests.
- Real **token usage** from provider responses replaces the `chars/4` estimate, so budgets are accurate.

## 3. Non-Goals (this plan)

- Streaming responses (the agent needs the whole turn; non-streaming is simpler and correct here). *May revisit if large outputs hit timeouts.*
- Managed Agents / Tool Runner / Agent SDK surfaces — we own the loop already.
- A prompted-JSON tool-calling shim for weak local models (see Constraints — deferred).
- Bedrock / Vertex / Foundry provider clients (the plain Anthropic + OpenAI-compatible pair covers the stated need).
- Any change to what the agent *does* — this is purely the model-call seam.

## 4. Anti-Goals (failure even if it "runs")

- **A leaked API key** — in a log line, an error string, the config file, the report, or evidence sent onward.
- **A broken/again-escaped redaction path** — the foundation redacts evidence before it reaches the provider; the real provider must not reintroduce a cleartext path.
- **Silent incorrect history** — dropping the assistant's native blocks so the model loses its own prior reasoning / tool context, degrading the run invisibly.
- **Real spend in CI** — a test that accidentally hits a real endpoint.

## 5. Constraints

- **Language/stack:** Go 1.23, official Anthropic + OpenAI Go SDKs. This adds two real dependencies — an accepted, deliberate departure from the "lean deps" posture, chosen by the human in brainstorming (official SDKs over hand-rolled HTTP).
- **Default model:** `claude-opus-5-5` (current Opus; strong reasoning for autonomous decisioning). Configurable via `ProviderConfig.Model`; never silently downgraded.
- **Thinking:** adaptive thinking on by default for the Anthropic provider (better attack decisions — the whole point of the agent). Configurable; cost implication noted.
- **Tool-calling is mandatory.** The agent is a tool-calling loop. The OpenAI-compatible provider assumes the endpoint supports the standard `tools`/`tool_calls` API. **"Use a local model" means "use a tool-calling-capable local model"** — documented as an operator requirement; a prompted-JSON fallback for weak models is a separate later plan.
- **Secrets:** API keys from env (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or a configurable var name); the SDKs read these by default. Config may name the env var, never hold the key.
- **Redaction invariant preserved:** the agent still redacts evidence before any provider call (foundation behavior); this plan does not touch that path except to keep it intact.
- **Local egress is fail-closed (human decision):** the `openai-compatible` provider **requires an explicit `base_url`** and must **never** fall back to a cloud endpoint or an ambient cloud API key. A misconfig (missing `base_url`) is a startup error, not a silent send to `api.openai.com`. A deliberate cloud OpenAI run uses a distinct, explicit provider name. (This reduces the footgun; it is not a cryptographic proof the operator's URL is non-cloud.)

## 6. Approaches Considered (settled in brainstorming)

**Scope — which providers:** (A) Anthropic only vs **(B) Anthropic + OpenAI-compatible** (chosen — the human's near-term engagements include NDA-restricted clients needing local models; one OpenAI-compatible impl covers OpenAI *and* local runtimes via base-URL).

**Build — how to talk to the APIs:** hand-rolled minimal HTTP clients vs **official SDKs** (chosen by the human — robust types, built-in retries/backoff, versioning handled; the OpenAI SDK's base-URL option still reaches local endpoints).

## 7. Architecture (the decided "how")

### 7.1 The message-preservation change (the one cross-cutting change)
Today `llm.Message{Role, Text, ToolCallID}` and the agent appends each assistant turn as **text only** (`agent.go:102`), dropping which tool calls were made. A real API cannot replay that. Change:

- `llm.Response` gains an opaque **`Native any`** handle — the provider's native representation of the assistant turn (Anthropic: the content blocks incl. thinking + tool_use via the SDK's round-trippable message param; OpenAI: the native assistant message with `tool_calls`).
- `llm.Message` (assistant role) carries `ToolCalls []ToolCall` **and** the opaque `Native` handle.
- The **agent** appends the assistant turn with its `Native` handle and tool calls (not just text), and keeps tool-result messages keyed by `ToolCallID` (already present).
- Each **provider** rebuilds native history from `msgs`: for an assistant message it round-trips its own `Native` handle verbatim; for a `tool` message it emits a native tool-result/`role:"tool"` block referencing `ToolCallID`; system/user map directly. A `Native` handle from a *different* provider is ignored (falls back to `Text` + `ToolCalls`) — providers aren't mixed within a run, but this keeps it safe.
- The `FakeProvider` sets `Native = nil`; agent tests are unaffected.

This is the correctness spine: it's what lets Claude preserve its own thinking/tool-use across turns and what gives the OpenAI provider a valid `tool_calls`→`tool` message chain.

### 7.2 Providers
- `internal/llm/anthropic.go` — `AnthropicProvider` implementing `Provider`. Builds `anthropic.MessageNewParams` (model, max_tokens, adaptive thinking, tools from `[]ToolDef`, messages from the neutral history), calls `client.Messages.New`, parses `response.Content` into `Response{Text, ToolCalls, Native}` (tool_use → ToolCall; the round-trippable param → Native), maps `response.Usage` into real token counts. Client via `anthropic.NewClient(option.WithAPIKey(env))`, optional `option.WithBaseURL` for testing.
- `internal/llm/openai.go` — `OpenAIProvider` implementing `Provider`, built on `github.com/openai/openai-go`. `option.WithBaseURL(cfg.BaseURL)` points at OpenAI or a local endpoint; `option.WithAPIKey(env)` (optional for local). Translates neutral msgs/tools ↔ chat-completions `tools`/`tool_calls`/`role:"tool"`; parses the assistant message into `Response` (+ Native); maps `usage`.
- Both expose real usage so the agent can replace `estimateTokens`.

### 7.3 Config & factory
- `config.ProviderConfig` grows: `BaseURL string` (**required** for the `openai-compatible`/local provider; ignored/optional for `anthropic` and the explicit cloud `openai`), `APIKeyEnv string` (optional; the env var name to read, defaulting per provider), and optional model-tuning knobs (`MaxTokens int`, thinking/effort — builder's discretion on exact fields). `Model` and `Name` already exist. No secret ever in config.
- Three provider names: `"anthropic"` (default, cloud Claude), `"openai"` (explicit OpenAI **cloud**), `"openai-compatible"` (**local/self-hosted — fail-closed**, see §5). `newProvider(cfg config.ProviderConfig) (llm.Provider, error)` switches on `cfg.Name`, and for `openai-compatible` **errors at startup if `base_url` is empty** and does not read an ambient cloud key. It constructs the SDK client reading the key from the configured/default env var, and returns the provider — or a clear error if a required key env is unset (naming the env var, never its value).

### 7.4 Token accounting
`agent.Run` currently sums `estimateTokens` (chars/4). Replace with real usage: `Response` carries `InputTokens`/`OutputTokens` (or a `Usage` struct) from the provider; the agent accumulates those against `MaxTokens`. The `FakeProvider` can report zero or a scripted usage; keep the chars/4 helper only as a fallback when a provider returns no usage.

**`MaxTokens` is a cumulative SPEND cap, not a context-size limit (resolved call):** the agent sums each turn's `InputTokens + OutputTokens` across the whole run and stops (`OutcomeTokenBudget`) when the total exceeds `MaxTokens`. This is the natural meaning of a cost budget (adaptive thinking inflates output tokens, which this correctly counts). Document it as a spend cap in the config so operators tune it accordingly.

### 7.6 Honest stop-reasons & Outcomes (resolved call)
A real provider turn can end on `max_tokens` truncation or a safety `refusal` and legitimately carry **zero tool calls** — which today (`agent.go:98`) would read as `OutcomeCompleted` and, on a zero-finding run, recreate exactly the silent false-clean the foundation guards against. So:
- `llm.Response` gains a **`StopReason`** field (e.g. `end_turn` / `max_tokens` / `refusal` / `other`), parsed from each provider.
- The agent treats a no-tool-call turn as `OutcomeCompleted` **only** when `StopReason` is a genuine end-turn; a `max_tokens`/`refusal` (or a context-window-overflow error from a small local model) maps to a distinct, operator-visible Outcome (e.g. `OutcomeTruncated` / `OutcomeRefused` / `OutcomeProviderLimit`), never "completed."
- This is a correctness fix that upholds the foundation's "0 findings must not look clean" guarantee; it does **not** change the agent's attack behavior (§3 non-goal).

### 7.5 Testing (offline, deterministic)
- Each provider: point the SDK at an `httptest.Server` via base-URL that returns canned API JSON (a text turn; a tool-call turn; a usage block; an error status for the error path). Assert the provider produces the right `Response` (text, tool calls, native round-trip, usage) and that a follow-up call *replays* the native assistant turn + tool results correctly.
- Redaction/secret: a test asserting no API key appears in any error returned or logged.
- `FakeProvider` remains the backbone of agent-loop tests (unchanged).
- A thin, build-tagged or env-gated **live smoke test** (optional, not in CI) that hits a real endpoint when a key is present — builder's discretion.

### 7.7 Recommended local models (operator guidance — goes in docs/README)
Because the agent is a **tool-calling loop** and the hybrid design does the *proving* with deterministic native checks (the model only decides what to attack next), a **reliable tool-caller matters more than cyber fine-tuning**. Recommend, in the config docs:
1. **DeepHat V2 / WhiteRabbitNeo (7B, Qwen2.5-Coder base)** — cyber-specialized *and* supports tool calling, ~6 GB VRAM @ Q4, Ollama tag; the default local pick.
2. **Qwen2.5-Coder-7B / Qwen3-8B** — vanilla but rock-solid tool callers; rely on the native checks for rigor.
3. **Foundation-Sec-8B-Instruct (Cisco)** — best provenance/optics for NDA/enterprise, pending a tool-calling check.
State plainly: the chosen local model **must** support native `tools`/`tool_calls`; non-tool-calling cyber models (e.g. Lily-Cybersecurity-7B) won't drive the loop. These are community/vendor claims — operators should verify tool-calling on the actual model, and vet provenance/legal posture of uncensored offensive fine-tunes before client use. (A prompted-JSON fallback for non-tool-calling models remains a separate later plan.)

## 8. Left to the Builder

- Exact SDK call shapes and type names (per the Anthropic Go README already in hand; fetch the OpenAI Go SDK docs for its tool-calling types — do not guess).
- The precise `Native` handle type (an `any` holding the SDK's round-trippable message param is fine) and how each provider stores/detects its own.
- Exact `ProviderConfig` field set for model tuning (max_tokens, effort/thinking) and sensible defaults.
- Mapping of neutral `ToolDef.Schema` (JSON Schema) into each SDK's tool/input-schema type.
- Retry/error surfacing beyond the SDKs' built-in retries (the SDKs retry 408/409/429/5xx + connection by default); map a terminal API error to a clear Go error.
- Whether to add the `refusal` stop-reason handling / server-side fallback now or defer (builder's call; note it).
- Test fixtures (canned API JSON) and the mock server.

## 9. Builder-Check Resolutions

**Human decision:**
- **Local egress is fail-closed** (§5, §7.3) — `openai-compatible` requires an explicit `base_url`, never falls back to a cloud endpoint or ambient cloud key; a distinct `openai` name is used for deliberate cloud.

**Calls I made (builder can verify):**
- **`MaxTokens` = cumulative spend cap** (§7.4) — sum real input+output usage per turn across the run.
- **Honest stop-reasons** (§7.6) — `Response.StopReason`; truncation/refusal/provider-limit map to distinct Outcomes, never `OutcomeCompleted`, preserving the no-silent-false-clean guarantee.
