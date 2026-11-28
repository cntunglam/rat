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
