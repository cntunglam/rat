# rat

**rat** is an autonomous, LLM-driven web-application penetration-testing agent.
Point it at a target you're authorized to test; it recons the attack surface,
runs a battery of **natively-verified** checks, and writes a report. Its
defining rule: **zero false positives** — a finding is only reported when the
tool proved it with its own deterministic check, never on the say-so of the
model.

> ⚠️ **Authorization required.** rat sends real traffic — and, with destructive
> checks enabled, real attack payloads (SQL injection, XSS, rate-limit abuse) —
> at its target. Only run it against systems you own or have **explicit written
> permission** to test. Staying in scope and within the law is your
> responsibility.

## Why it's different

- **Verified, not hallucinated.** Every reported finding comes from a
  deterministic check that confirmed the issue (an actual cross-account read, a
  working `' OR 1=1--` login bypass, a forged JWT the server accepted). The LLM
  plans and triages; it never gets to *declare* a vulnerability. Unproven leads
  are surfaced separately as "concerns," never mixed into the findings.
- **Phased, with gates.** Work moves through explicit phases
  (discover → approve → execute → verify → report). Mutating and destructive
  actions sit behind approval gates and a production interlock, so nothing
  dangerous runs by accident.
- **Model-agnostic.** Drive it with Anthropic, OpenAI, or any OpenAI-compatible
  local/self-hosted model (Ollama, vLLM, llama.cpp, LM Studio).
- **Usable by other agents.** `rat mcp` exposes its verified checks as an MCP
  server; a coding agent can configure and drive an engagement **by prompt**,
  with every authority-widening step gated by a human approval.

## How it works

rat runs a pipeline you can step through manually or run end-to-end:

| Phase | What it does |
|---|---|
| `discover` | Recon: network + HTTP surface mapping, tech fingerprinting, optional headless-browser crawl with authenticated login. |
| `approve`  | Review the planned checks; mutating items need explicit approval (or a model gate under `--auto`). |
| `execute`  | Run the approved checks against the target. |
| `verify`   | Confirm each candidate finding with a deterministic oracle. |
| `report`   | Emit the report: verified findings (reported) vs. unproven concerns (a separate tier). |

`rat run --auto` runs all five phases with the model acting as the
approval/verification gate.

## Checks

rat ships deterministic checks across the common web-app risk classes:

- **Access control / IDOR** — cross-account object reads, missing authorization.
- **Injection** — SQL (including login bypass), NoSQL, SSTI, CRLF, open
  redirect; **proven SSRF, command-injection and XXE** via the opt-in [OAST
  collaborator](#oast-collaborator-out-of-band-checks) (passive *concerns*
  when it is not configured).
- **Auth & session** — JWT inspection and forgery (alg confusion, HS256 crack),
  session lifecycle, rate-limit / anti-automation gaps (login, password reset,
  registration).
- **Auth & session** — JWT inspection and forgery (alg:none, HS256 crack,
  RS256→HS256 key confusion, `kid` injection), session lifecycle, rate-limit /
  anti-automation gaps (login, password reset, registration).
- **Client-side** — reflected / stored / DOM XSS, CSRF, Subresource Integrity.
- **Exposure** — exposed admin/debug/metrics endpoints, `.git` / `.env` leaks,
  secrets in frontend JavaScript and in source.
- **Transport & posture** — TLS/HSTS/cookie flags and security headers.
- **Tech detection** and optional **nuclei** templates.

## Install

Requires **Go 1.25+**.

```bash
git clone https://github.com/cntunglam/rat.git
cd rat
go build -o bin/rat ./cmd/rat
```

Some checks use optional external tools if present (`nuclei`, `gitleaks`,
`trufflehog`); headless-browser recon needs a local Chrome/Chromium.

A release build stamps the tag it was built from, so `rat version` and the MCP
server's `serverInfo` report it:

```bash
go build -ldflags "-X github.com/cntunglam/rat/internal/version.Version=v0.3.0" -o bin/rat ./cmd/rat
bin/rat version        # rat v0.3.0   ("rat dev" without the flag)
```

## Quickstart

1. Write an engagement config (`engagement.yaml`):

```yaml
name: example
targets:
  - https://app.example.test
scope:
  in_scope:
    - app.example.test          # bare hostnames rat may touch
accounts:                        # optional: two accounts enable cross-account / IDOR checks
  - { id: a, role: user, bearer_token: <TOKEN-A> }
  - { id: b, role: user, bearer_token: <TOKEN-B> }
policy:
  read_only: true                # safe default: no mutations, no payloads
  allow_mutations: false
budgets:
  max_requests: 300
  max_duration: 20m
  max_tokens: 600000
provider:
  name: anthropic                # or openai / openai-compatible
  model: claude-opus-5-5
verifier: model                  # required for `run --auto`
verifier_model:
  name: anthropic
  model: claude-opus-5-5
authorization_ack: true          # you assert you are authorized
output_dir: ./out
```

Or scaffold a starting config with `rat init --target https://app.example.test
--scope app.example.test` and fill in the account tokens.

2. Run the pipeline:

```bash
export ANTHROPIC_API_KEY=...     # keys are read from env only — never stored or logged
bin/rat run --auto -workspace ./ws -config engagement.yaml
```

The report lands in `output_dir`; the full workspace (audit log, per-phase
artifacts) lives under `-workspace`. Prefer stepping through it? Run the phase
subcommands in order (`rat discover`, `approve`, `execute`, `verify`, `report`)
against the same `-workspace`.

### Destructive checks

Active payloads (SQLi/XSS, rate-limit hammering, mutating requests) are **off by
default**. Enabling them requires, together: `policy.read_only: false`,
`policy.allow_mutations: true`, `allow_destructive: true`,
`allow_model_approved_mutations: true`, and `is_production: false`. rat refuses
to run destructive checks against a target marked `is_production` — by design.

## Browser-recon & authenticated login

`browser_recon: true` opts into a headless-browser crawl during `discover`, with
an optional authenticated login. It is **CLI-only** — the MCP server has no
browser, so `browser_recon` and `browser_login` do nothing there. The crawl
gates off-scope requests at the CDP interceptor, but WebSocket handshakes and
`<link rel=preconnect>` open a connection before the interceptor can pause it —
an accepted off-scope residual that can't be gated.

`browser_login.method` selects the login flow:

- `password` (default when empty) — the username/password form flow
  (`user_field` / `pass_field` / `submit_field`).
- `magic_link` — rat fills the email and submits to trigger the email, then the
  operator pastes either the full magic link or just the token.
  - `email_field` — email input selector (optional; located heuristically if omitted).
  - `request_submit_field` — submit button of the request step (optional).
  - `verify_url_pattern` — optional; a bare pasted token is substituted into its
    `{code}` placeholder. Omit it to paste the full link. The resolved URL
    arrives by email, so it's scope-checked (as untrusted) before navigation.
- `otp` — rat fills the email (and `password`, if set) and submits, then the
  operator pastes the code, which rat types into `code_field` and submits.
  - `code_field` — one-time-code input selector (**required** for `otp`).
  - `code_submit_field` — submit button (optional).

`magic_link` and `otp` make `rat execute` (and the discover browser pass)
**interactive**: rat prints a prompt to stderr and waits for the operator to
paste the link/code (5-minute default), so these can't run fully unattended. The
pasted token/code is never logged, and a verify URL appears in any error only as
its `scheme://host` origin — never the token.

## LLM provider configuration

Set `provider.name` in the engagement config. Three values are supported:

| name | meaning | default key env var |
|---|---|---|
| `anthropic` (or empty) | Anthropic cloud. Default model `claude-opus-5-5`. | `ANTHROPIC_API_KEY` |
| `openai` | OpenAI **cloud**. `base_url` optional (SDK default). | `OPENAI_API_KEY` |
| `openai-compatible` | **Local** OpenAI-compatible server (Ollama, vLLM, llama.cpp, LM Studio). | none (set `api_key_env`) |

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

```yaml
provider:
  name: openai-compatible
  base_url: http://localhost:11434/v1
  model: qwen3:8b
```

### Recommended local models

**Tool-calling support is REQUIRED**; the agent drives its tools through it.
Candidates (about 7–8B):

- DeepHat V2 / WhiteRabbitNeo (7B)
- Qwen2.5-Coder-7B / Qwen3-8B
- Foundation-Sec-8B-Instruct

Caveats: verify tool-calling actually works on the specific model/quantization
and serving stack you run, and vet the provenance of uncensored offensive
fine-tunes before using them. A prompted-JSON fallback for models without
tool-calling is not implemented.

## OAST collaborator (out-of-band checks)

The proven **SSRF**, **command-injection** and **XXE** oracles need an
out-of-band proof channel: an OAST collaborator speaking the **interactsh**
wire protocol (a public `oast.*` server or a self-hosted interactsh instance).
It is **opt-in** — with no `oast` block rat behaves exactly as before: no
out-of-band check is proposed or run, and injection candidates keep surfacing
as passive *concerns*.

```yaml
oast:
  server_url: https://oast.example.com  # enables the feature; must be an absolute https:// URL
  api_token_env: RAT_OAST_TOKEN         # optional: NAME of the env var holding the server API token
  poll_interval: 2s                     # how often the collaborator is polled (default 2s)
  wait: 60s                             # how long one check waits for its interaction (default 60s)
```

- The token is read **from the environment only**, like LLM API keys: a
  `token:` key inside the config file is rejected at load, and the token value
  never appears in logs, errors or audit events (the registration secret key
  never does either).
- Collaborator traffic is **tooling infra**: it does not go through the target
  HTTP engine and does not count against `budgets.max_requests` (like nuclei),
  but every register/poll/hit is audit-logged.
- **Fail-closed**: if registration or a poll fails, the out-of-band checks
  simply do not run — nothing is guessed and nothing is reported; the in-band
  checks (SQLi/XSS/SSTI/…) are unaffected.
- With `oast` configured, nuclei's interactsh-backed templates are enabled
  against YOUR collaborator (`-interactsh-url <server_url>` instead of the
  unconditional `-no-interactsh`).
- Payload safety: collaborator callback payloads **never** address
  internal/link-local/metadata hosts (`169.254.*`, `10.*`, `127.*`, `::1`,
  `192.168.*`, `172.16/12`, metadata hostnames) — a hardcoded refusal list in
  the payload builder. Probes that actively address internal ranges (the
  timing-differential family) are never sent; that signal stays concern-only.

> **Interaction envelope (known limitation).** Reference interactsh servers
> answer `/poll` with an RSA/AES envelope (`data` + `aes_key`) rather than the
> plaintext `dns`/`http`/`smtp` arrays. Registration and polling are verified
> live against the reference protocol (`/register` takes `base64(PEM)`,
> `/poll` takes `?id=&secret=`); this build decodes the **plaintext** form only,
> so against an envelope-returning server an out-of-band proof cannot be
> established: the client surfaces `ErrEncryptedEnvelope` and the check fails
> closed (a concern, never a finding). Use a server configured to return
> plaintext interactions, or wait for the envelope decoder (tracked in
> `docs/BACKLOG.md`).

> **Collaborator trust caveat.** The collaborator sees every interaction your
> target performs (and the unique markers of your probes), and your probes
> embed its hostname. Use a server you trust — a self-hosted interactsh or
> your own account on a public `oast.*` service. A malicious or compromised
> collaborator could observe your testing activity and serve crafted
> responses; never point `server_url` at a host you do not control.

Gating recap: the GET SSRF / command-injection probes are read-class (the
callback is the proof channel), so `approve --all-safe` may accept them — but
they are only ever *proposed* when the collaborator is configured. The
command-injection body/sleep-timing variants and every XXE probe are mutating
and destructive-gated (`allow_destructive` + an explicitly approved mutating
item), like the other body injections.

## MCP server mode

`rat mcp` runs rat as an MCP server over stdio, exposing its verified checks
(plus read-only `findings` / `surface` / `report` resources) to an MCP-capable
client such as a coding agent. There are two ways to run it.

### Promptable mode (no `--config`)

```bash
rat mcp
```

The server starts **unconfigured**: only the config tools and read-only
resources are live, and the check tools stay locked until a target is set and
recon runs. The connected agent builds the engagement **by prompt** using:

| Tool | Sets |
|---|---|
| `set_scope(in_scope, out_of_scope)` | the authorization boundary |
| `set_target(targets)` | the target(s) — must sit within approved scope; triggers recon |
| `add_account(id, role, bearer_token)` | an account for IDOR / cross-account checks |
| `set_destructive(enabled)` | the destructive switch |
| `engagement_status()` | current scope, targets, account count, destructive state, recon state |

**Injection guardrail.** Any action that *widens authority* — a new in-scope
host, a removed exclusion, a new account, or enabling destructive — triggers a
human **MCP elicitation** you approve out-of-band. The prompt text is rendered
server-side from the validated arguments and matched **exact-string** (no
subset/CIDR/wildcard), so a hijacked agent that asks for `evil.com` produces a
prompt that literally says `evil.com` — which you decline. De-escalations
(narrowing scope, disabling destructive) don't prompt. This is what keeps
"configure everything by prompt" safe against prompt injection from a target.

Enabling destructive refuses with no target set and is re-asserted when the
target host changes; the operator asserts the host is authorized and
**non-production** at enable time.

### Launch-config mode (`--config`)

```bash
rat mcp --config engagement.yaml
```

Fully configured at launch from the same engagement file as the CLI; recon runs
at startup and the config tools above are **not** registered. Use this when the
engagement is fixed up front.

### Both modes

Destructive checks require per-use approval via MCP elicitation, under the same
`allow_destructive` and production interlock as the CLI; a config with
`is_production: true` hard-blocks destructive regardless. Response bodies that
carry secrets are redacted in the resources.

## Safety model

- **Authorization & scope** — requests never leave the configured scope;
  `authorization_ack` is mandatory.
- **Destructive interlock** — destructive payloads are gated and can never run
  against a target marked production.
- **Secrets** — API keys come from environment variables only, never the config
  or logs; sensitive response bodies are redacted in findings and MCP resources.

## License

[MIT](LICENSE).
