# Backlog

Deferred ideas and known residuals, captured so they aren't lost. Not yet designed or scheduled.

## Features (ideas, not yet designed)

### Endpoint clustering & prioritization (scaling to large apps)
On a real app with thousands of routes, "crawl and check everything" does not scale (requests × params × accounts × checks explodes; LLM cost explodes). Needed:
- **Pattern collapsing:** templatize instance URLs into patterns (`/api/orders/1001`…`/9999` → `/api/orders/{id}`) and test once per pattern. We already templatize JS literals but NOT crawled instance URLs — a real gap, made more urgent by the anchor-endpoint recon fix (`847c27c`), which surfaces more raw endpoints.
- **Cluster + representative sampling** of look-alike endpoints (same path shape + param set).
- **Risk-based prioritization:** rank endpoints by signal (auth/admin/write-ish/param-bearing/state-changing) and spend the budget top-down; backs the LLM's "what to attack next" with deterministic ranking.
- Budget (`max_requests`/`max_duration`) and the discover→approve gate are the governors.
*(Raised 2026-11-28; user chose to figure out the approach later.)*

### Small page-crawler (non-API) for data collection
User idea: a lightweight crawler that walks all *pages* (HTML content, not API endpoints), collects data/content, and feeds it back into the pentest flow as context. Scope to be clarified (what data, how it feeds discover). *(Raised 2026-11-28.)*

## Known residuals (from Project 1 — phased engagement pipeline)

- **`redactURL` path-segment token:** a bare unkeyed token in a URL *path* segment (e.g. `/reset/<tok>`) still reaches the provider; query/fragment/userinfo are stripped. Parity with the agent's existing `redactSurface`, so a consistent pre-existing residual — but NDA-sensitive, worth closing. *(Whole-branch review, deferred.)*
- **First-wins dedupe drops a verified finding:** if a discover-phase model records a *passive-unverified* finding at the same `class+endpoint` that execute later *natively proves*, `Store.Add`'s first-wins dedupe keeps the unverified one and drops the verified evidence. Narrow trigger, under-claim direction, but it can silently drop a true positive. *(Whole-branch review, deferred.)*

## Known residuals (from tech-stack fingerprinting)

- **History bodies for `exposed-config`/`exposed-vcs` not markered:** `history.evidenceText` replaces `exposed-secret`/`exposed-secret-source` bodies with a marker, but `/actuator/env` (`exposed-config`) and `.git/config` (`exposed-vcs`) bodies are only `llm.Redact`-masked — a secrets-bearing actuator/env body with unusually-keyed values could persist partially. Keyed values (`password=`/`secret=`/…) are caught. *(Whole-branch review, deferred; bounded.)*
- **`llm.Redact` bare `Basic`/`Token` gap (pre-existing):** the agent evidence path masks a bare `Authorization: Basic xxx` value only via the key-aware header masker; a header value with no recognized key could reach the provider. Pre-existing, not widened by this work; relates to the `redactURL` path-token item above. *(Whole-branch review, noted, not widened.)*
- **`kb.OpenMemory` not on-disk `patterns.db`:** the pipeline builds the knowledge base in-memory from the embedded seed; there is no operator-updatable `patterns.db` file (no config KB-path yet). v1 choice; add a config path + `kb.Open(path)` wiring if operator-tunable patterns become a requirement.
- **Minor polish (M2–M5 from the whole-branch review):** exclusion model doesn't treat a framework as implying its language (php+spring edge); `profileForTarget` host/port fallback nondeterminism if a profile map held both `h` and `h:port` (recon keying avoids it today); stack-check proposals have no confidence floor (a conf-40 match still proposes, noise not risk); spurious "nuclei enrichment failed" warning on tech-less targets. *(Cosmetic, deferred.)*
