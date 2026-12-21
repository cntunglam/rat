# AGENTS.md

**rat** is an autonomous, LLM-driven web-application penetration-testing agent (Go 1.25+, module `github.com/cntunglam/rat`). Its defining rule is **zero false positives**: a finding is only reported when a deterministic native check proved it; the LLM plans and triages but never declares a vulnerability. Unproven leads are surfaced separately as "concerns."

> ⚠️ This tool sends real attack traffic. Never point it at a target without explicit authorization. Tests must only use local `httptest` servers — never external hosts.

## Commands

```bash
go build -o bin/rat ./cmd/rat     # build
go vet ./...                       # vet (clean)
go test ./internal/...             # fast unit tests (~1 min)
go test -count=1 -timeout 600s ./cmd/rat   # SLOW: ~10 min (pipeline e2e tests have ~22s deliberate delays each)
go test -tags browser_integration ./internal/browserrecon   # needs local Chrome/Chromium
```

- No Makefile; plain `go` tooling.
- `*_live_test.go` files are ordinary tests against local `httptest` servers (not network-live).
- `*_integration_test.go` under `internal/browserrecon` are gated behind `//go:build browser_integration`.
- CLI: `rat <discover|approve|execute|verify|report|run|log|init|mcp>`; `rat run --auto` chains all phases with the model as approval/verify gate.

## Architecture

Pipeline phases: **discover → approve → execute → verify → report**, all operating on a shared `-workspace` dir (per-phase artifacts + `audit.db` SQLite audit log).

### cmd/rat
CLI entry (`main.go` → `dispatch` in `commands.go`), phase handlers (`phases.go`), `run` chaining (`run.go`), audit-log viewer (`logcmd.go`, `audit.go`), MCP server mode (`mcpcmd.go`), config scaffolding (`initcmd.go`).

### internal packages
- **httpengine** — the single gateway for ALL target-touching HTTP. Holds per-account auth, enforces policy/scope before sending, enforces request budgets, refuses off-scope redirects, captures raw evidence. Never bypass it with a raw `http.Client` for target traffic.
- **agent** — LLM tool-calling loop; registers tools (`tools.go`) spanning recon, checks, netscan, browser recon.
- **checks** — deterministic verified checks (IDOR/access control, SQLi/NoSQLi/SSTI/CRLF/open-redirect, JWT inspection & forgery, XSS incl. DOM, CSRF, SRI, exposure, posture/TLS, rate-limit, nuclei integration). This is the proof layer behind "zero false positives."
- **browserrecon** — headless Chrome (go-rod) crawl with authenticated login flows (password / magic_link / otp), CDP request hijack for scope gating, DOM-XSS driver, cookie/secret harvest. Known residual: WebSocket handshakes and `<link rel=preconnect>` can escape the CDP interceptor (documented, accepted).
- **policy** — mutating/destructive gating. Destructive checks require ALL of: `read_only: false`, `allow_mutations: true`, `allow_destructive: true`, `allow_model_approved_mutations: true`, `is_production: false`. Production interlock is absolute.
- **llm** — provider abstraction: `anthropic`, `openai`, `openai-compatible` (local; fail-closed — `base_url` required, key only from `api_key_env`, never ambient cloud creds). `fake.go` drives tests. Keys come from env only, never config/logs; `redact.go` scrubs secrets.
- **mcpserver** — `rat mcp` MCP-over-stdio mode. Promptable mode (no `--config`) exposes config tools (`set_scope`, `set_target`, `add_account`, `set_destructive`); every authority-**widening** action triggers human MCP elicitation with exact-string matching (`widening.go`). De-escalations don't prompt.
- **verifier** — confirmation oracles for candidate findings; `model` verifier gates `run --auto`.
- **config** — engagement YAML schema/validation. **workspace** — on-disk engagement state. **audit** — SQLite event log. **finding / report** — finding model (verified vs. concern tiers) and report emission.
- **recon / netscan / techfp / kb / plan / history / toolexec** — HTTP surface mapping, network scan, tech fingerprinting, knowledge base, plan gating, request history, external tool execution (nuclei/gitleaks/trufflehog if present).

## Conventions & invariants

- Findings require deterministic proof; new checks must include a native verification oracle, not model judgment.
- Scope enforcement is exact-string host matching; anything that widens authority (scope, accounts, destructive) is human-gated.
- Secrets: API keys env-only; sensitive response bodies redacted in findings and MCP resources; magic-link/OTP tokens never logged.
- Design docs live in `docs/superpowers/specs/` and plans in `docs/superpowers/plans/` (dated `YYYY-MM-DD-<feature>`); deferred ideas in `docs/BACKLOG.md`. Read the relevant spec before extending a check.
- Git-ignored scratch: `/engagements/`, `/eval/`, `/.superpowers/`, `.claude` — do not commit run configs or workspace output.
- Tests use `testify` (`assert`/`require`) and the `llm.Fake` provider; keep them hermetic (httptest only).

## Local-only files (do NOT commit)
- `AGENTS.md` and `docs/reviews/` are local working docs (review reports, improvement roadmap). Per user preference they stay untracked until explicitly asked to commit. Only code goes into branches/PRs.
