# rat

An autonomous, LLM-driven web-app pentest agent: it recons a target, runs
natively-verified checks (zero false positives — every reported finding is
proven), and writes a report. It can also expose its checks to a coding agent
over MCP.

## LLM provider configuration

Set `provider.name` in the engagement config. Three values are supported:

| name | meaning | default key env var |
|---|---|---|
| `anthropic` (or empty) | Anthropic cloud. Default model `claude-opus-5-5`. | `ANTHROPIC_API_KEY` |
| `openai` | OpenAI **cloud**. `base_url` optional (SDK default). | `OPENAI_API_KEY` |
| `openai-compatible` | **Local** OpenAI-compatible server (Ollama, vLLM, llama.cpp, LM Studio). | none (optional) |

Other fields: `model`, `base_url`, `api_key_env`, `max_tokens`.

### API keys

Keys are read **from environment variables only**. They are never stored in the
config file and never logged; error messages name the variable, not its value.
Set `api_key_env` to use a different variable name.

### `openai-compatible` is fail-closed (local)

- `base_url` is **required**. Config validation and the provider factory both
  reject an empty value, so traffic cannot silently fall back to a cloud endpoint.
- The API key is optional and read **only** from the variable named by
  `api_key_env`. It never falls back to `OPENAI_API_KEY` or any other ambient
  cloud credential, so a cloud key in your shell is never sent to a local server.

Example:

```yaml
provider:
  name: openai-compatible
  base_url: http://localhost:11434/v1
  model: qwen3:8b
```

### Recommended local models

**Tool-calling support is REQUIRED**; the agent drives its tools through it.
Candidates (about 7-8B):

- DeepHat V2 / WhiteRabbitNeo (7B)
- Qwen2.5-Coder-7B / Qwen3-8B
- Foundation-Sec-8B-Instruct

Caveats: verify tool-calling actually works on the specific model/quantization
and serving stack you run, and vet the provenance of uncensored offensive
fine-tunes before using them. A prompted-JSON fallback for models without
tool-calling is not implemented.
