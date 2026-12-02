# Missing Subresource Integrity (SRI) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a deterministic `missing-sri` finding for cross-origin `<script>`/`<link rel=stylesheet>` subresources served without an `integrity` attribute, as a model-independent floor over `recon.Surface`.

**Architecture:** Enrich recon's per-host HTML signal capture to record each script/stylesheet subresource (URL, kind, has-integrity). A pure grader `checks.SRIFindings(surface)` turns cross-origin, no-integrity subresources into findings. It is wired into the discover-phase guaranteed floor beside the injection-concern surfacer — no new requests, no budget, no gating.

**Tech Stack:** Go; `internal/recon` (regex HTML signal capture), `internal/checks` (deterministic graders), `cmd/aipentest/phases.go` (discover floor).

**Spec:** `docs/superpowers/specs/2026-12-03-sri-subresource-integrity-design.md`

## Global Constraints

- **No new HTTP requests.** The recon enrichment adds no fetches (it reads the body `captureSignals` already has); `SRIFindings` is pure over `recon.Surface`. Nothing dials, nothing is scope/budget-gated.
- **Finding shape:** Class `missing-sri`, Severity `medium`, `Unverified=false` (deterministic). Recorded in discover → stays passive (`Active=false`); do not set Active.
- **Zero false positives:** a same-origin subresource (host equals the page host), a host-less/relative URL, or a tag with a **non-empty** `integrity` value is NEVER a finding.
- **`HostSignals.ScriptSrcs` is left exactly as-is** (it feeds JS harvesting). The new `Subresources` field is purely additive.
- **Deterministic / model-independent:** verdict comes from the served markup and a host comparison, never the LLM.
- `integrity=""` (empty value) counts as **no** integrity (a finding), because an empty attribute gives no protection.

## Review Focus

- **Exotic subresource URLs** — `HTTPS://CDN.X/…` (uppercase scheme), `//cdn.x/a.js` (protocol-relative), `/local.js` and `local.js` (relative → same-origin), `data:`/`blob:` (no host) — `subresourceHost` must extract the host or return `""` without panicking, and relative/data URLs must never become findings. *(Task 2 tests.)*
- **Empty / malformed integrity** — `integrity=""` and `integrity` with only whitespace must be treated as absent (→ finding); a real `integrity="sha384-…"` must be treated as present (→ clean). *(Task 1 + Task 2 tests.)*
- **`<link>` rel disambiguation** — `rel="stylesheet"` (→ graded), `rel="preload" as="script"` and `rel="icon"` (→ NOT graded in v1), `rel="stylesheet preload"` multi-value (→ graded). *(Task 1 tests.)*
- **Inline / no-src tags** — `<script>…</script>` with no `src`, and `<link>` with no `href`, must be ignored (not captured). *(Task 1 tests.)*
- **Attribute quoting / ordering** — `integrity` before or after `src`, single or double quotes, must parse. Unquoted attributes are a documented v1 residual. *(Task 1 tests.)*

---

### Task 1: Recon enrichment — capture subresource tags

**Files:**
- Modify: `internal/recon/recon.go` (add `Subresource` type + `HostSignals.Subresources` field; enrich `captureSignals`)
- Test: `internal/recon/recon_test.go`

**Interfaces:**
- Produces: `recon.Subresource{URL string; Kind string; HasIntegrity bool}` and `HostSignals.Subresources []Subresource`. `Kind` is `"script"` or `"stylesheet"`. Consumed by Task 2.

- [ ] **Step 1: Write the failing test** `TestCaptureSignals_Subresources`

Feed `captureSignals(host, headers{Content-Type: text/html}, body, true)` a body containing:
```html
<script src="https://cdn.x/a.js"></script>
<script src="https://cdn.x/b.js" integrity="sha384-abc"></script>
<script src="/local.js"></script>
<script>inline()</script>
<link rel="stylesheet" href="https://cdn.x/s.css">
<link rel="stylesheet" href="https://cdn.x/t.css" integrity="sha256-xyz">
<link rel="preload" as="script" href="https://cdn.x/p.js">
<link rel="icon" href="/favicon.ico">
```
Assert `Signals[host].Subresources` contains exactly (order-independent):
`{https://cdn.x/a.js, script, false}`, `{https://cdn.x/b.js, script, true}`, `{/local.js, script, false}`, `{https://cdn.x/s.css, stylesheet, false}`, `{https://cdn.x/t.css, stylesheet, true}` — and does NOT contain the inline script, the preload, or the icon link. Add an `integrity=""` script case → `HasIntegrity:false`.

- [ ] **Step 2: Run the test, verify it fails** (`go test ./internal/recon/ -run TestCaptureSignals_Subresources`) — fails to compile (`Subresources` undefined).

- [ ] **Step 3: Implement.** Add the `Subresource` type and the `Subresources []Subresource` field to `HostSignals`. In `captureSignals`, inside the existing `if html {` block, after the `scriptSrcRe` loop, run two tag sweeps:
  - `scriptTagRe = (?is)<script\b[^>]*>` — for each tag, extract `src` via `srcAttrRe = (?is)\bsrc\s*=\s*["']([^"']*)["']`; if a non-empty src is present, append `Subresource{URL:src, Kind:"script", HasIntegrity: hasIntegrity(tag)}`.
  - `linkTagRe = (?is)<link\b[^>]*>` — for each tag, if `relAttrRe` value (lowercased) contains `stylesheet` AND an `href` (via `hrefAttrRe`) is present, append `Subresource{URL:href, Kind:"stylesheet", HasIntegrity: hasIntegrity(tag)}`.
  - `hasIntegrity(tag) bool` = `integrityAttrRe = (?is)\bintegrity\s*=\s*["']([^"']+)["']` matches AND the captured value is non-empty after `TrimSpace`.
  - Dedup appended subresources by `URL+"\x00"+Kind` (a small local `seen` set or an `addUniqueSub` helper), mirroring `addUnique`.

- [ ] **Step 4: Run the test, verify it passes.**

- [ ] **Step 5: Commit** (`feat(recon): capture script/stylesheet subresources with integrity flag`).

---

### Task 2: `SRIFindings` grader

**Files:**
- Create: `internal/checks/sri.go`
- Test: `internal/checks/sri_test.go`

**Interfaces:**
- Consumes: `recon.Surface` (`Signals map[string]HostSignals`, each with `Subresources []recon.Subresource`) from Task 1.
- Produces: `func SRIFindings(s recon.Surface) []finding.Finding` and `const SRICheckID = "missing-sri"`. Consumed by Task 3.

- [ ] **Step 1: Write the failing tests.**
  - `TestSubresourceHost`: `https://cdn.x/a.js`→`cdn.x`; `HTTPS://CDN.X/a.js`→`cdn.x` (lowercased); `//cdn.x/a.js`→`cdn.x`; `/local.js`→``; `local.js`→``; `data:text/js,…`→``; `https://cdn.x:8443/a.js`→`cdn.x:8443`.
  - `TestSRIFindings`: build `recon.Surface{Signals: map[string]HostSignals{"app.test": {Subresources: [...]}}}` with the Task-1 example set. Assert exactly two `missing-sri` findings (the `cdn.x` script `a.js` and stylesheet `s.css`), Severity `medium`, `Unverified==false`, and that `b.js`/`t.css` (have integrity), `/local.js` (relative), and a same-host `https://app.test/x.js` entry produce none. Assert each finding's `Endpoint` is the subresource URL and the `Class` is `missing-sri`.
  - `TestSRIFindings_Empty`: empty surface → nil/empty.

- [ ] **Step 2: Run the tests, verify they fail** (compile error: `SRIFindings` undefined).

- [ ] **Step 3: Implement** `internal/checks/sri.go`:
  - `subresourceHost(rawURL string) string`: `url.Parse`; return `strings.ToLower(u.Host)` (covers absolute and, because `//host/p` parses with a Host, protocol-relative). On parse error or empty Host, return `""`. (`u.Host` includes `:port` when present — intended per spec.)
  - `SRIFindings(s recon.Surface) []finding.Finding`: for each `host, hs` in `s.Signals`, for each `sub` in `hs.Subresources`: `sh := subresourceHost(sub.URL)`; skip if `sh == "" || sh == strings.ToLower(host)`; skip if `sub.HasIntegrity`; else append `sriFinding(host, sub)`.
  - `sriFinding(pageHost string, sub recon.Subresource) finding.Finding`: Class `SRICheckID`, Severity `medium`, `Endpoint: sub.URL`, `Unverified: false`, Title `"Cross-origin <kind> loaded without Subresource Integrity"`, a Consequence naming CDN-compromise → code/style execution in the page origin, a Remediation (add `integrity`+`crossorigin`, or self-host), and one `finding.Evidence{Note: fmt.Sprintf("page %s loads cross-origin %s %q without an integrity attribute", pageHost, sub.Kind, sub.URL)}`. No secret material (markup is public).

- [ ] **Step 4: Run the tests, verify they pass.** Run `go vet ./internal/checks/`.

- [ ] **Step 5: Commit** (`feat(checks): SRIFindings grader for missing subresource integrity`).

---

### Task 3: Wire into the discover floor + reconcile backlog

**Files:**
- Modify: `cmd/aipentest/phases.go` (`runDiscover`, after the injection-concern surfacer block ~line 1340, before `merged`/`SaveResults`)
- Modify: `docs/BACKLOG.md` (mark SRI shipped; correct the stale CSRF "missing" claim)
- Test: none new — the glue mirrors the untested injection-concern block; correctness is covered by Task 1 + Task 2 unit tests. Verification is build + `go vet` + full suite.

**Interfaces:**
- Consumes: `checks.SRIFindings(surface)` (Task 2) and the in-scope `surface` + `store` locals in `runDiscover`.

- [ ] **Step 1: Implement the floor call.** In `runDiscover`, after the injection-concern surfacer records its findings (and after `w.SaveSurface(surface)`), add:
```go
// Deterministic SRI floor: grade cross-origin subresources served without
// integrity from the already-captured recon markup. No requests, model-
// independent; recorded here so it survives even if the agent loop never
// scans. Passive + Unverified=false (proven from served markup).
for _, f := range checks.SRIFindings(surface) {
    store.Add(ctx, f)
}
```
Place it so it runs unconditionally in discover (not inside the injection-concern timeout/goroutine).

- [ ] **Step 2: Reconcile `docs/BACKLOG.md`.** Under the A08 supply-chain section, mark "Missing Subresource Integrity (SRI)" as **shipped 2026-12-03** (deterministic `missing-sri` floor, cross-origin script/stylesheet without integrity) with its residuals (preload/modulepreload, integrity-without-crossorigin, full-origin compare, rendered-DOM). Separately, correct the stale CSRF entry: CSRF is **already shipped** (`checks.CheckCSRF` + `csrfProposals`, active switch-gated cross-origin replay) — fix the "missing" line and the coverage ledger omission.

- [ ] **Step 3: Verify.** `go build ./...`; `go vet ./...`; `go test ./...` (note the known pre-existing A07 rate-limit latency flake is not a regression — it fails on `main` too and passes on rerun).

- [ ] **Step 4: Commit** (`feat(discover): record missing-SRI findings as a deterministic floor; docs: reconcile backlog`).
