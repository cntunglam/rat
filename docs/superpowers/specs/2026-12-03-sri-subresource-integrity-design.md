# Missing Subresource Integrity (SRI) — Design

**Status:** approved (Option A, 2026-12-03)
**Date:** 2026-12-03
**Related:** A08 Integrity Failures coverage gap
(`docs/BACKLOG.md` → "Supply-chain / integrity — passive checks: Missing
Subresource Integrity (SRI) on third-party `<script>`/`<link>`"). Sibling in
shape to `internal/checks/frontendsecrets.go` (a deterministic grader over
`recon.Surface`, no new requests).

## Intent & why

A page that loads a third-party `<script src>` or `<link rel=stylesheet>` from
a CDN **without** an `integrity=` attribute trusts that CDN completely: if the
CDN (or its DNS, or a MITM) serves tampered bytes, the attacker runs arbitrary
JavaScript / injects CSS in the page's origin. Subresource Integrity (SRI)
pins a cryptographic hash of the expected bytes so the browser refuses a
tampered resource. Its **absence on a cross-origin subresource** is a standard
**A08 Software & Data Integrity Failures** finding, and the project has zero
coverage of it today.

## Goals

- Add a deterministic, surface-driven, non-destructive finding:
  - **`missing-sri`** (medium) — a page serves a **cross-origin**
    `<script src>` or `<link rel="stylesheet" href>` that carries **no
    `integrity` attribute**.
- Produce it as a **post-process over `recon.Surface`**, the way
  `FrontendSecretFindings` does — **no new HTTP requests, no budget, no
  posture-registry wiring**. It runs as a surface-driven floor, model-independent
  (`Unverified=false`), from the HTML recon already fetched.
- Enrich recon's per-host signal capture to record, per subresource tag, the
  URL, the kind (script/stylesheet), and whether it has an `integrity`
  attribute — the one fact today's `ScriptSrcs` (URL-only) throws away.

## Non-goals (v1)

- **Validating the integrity hash** (that the digest matches the bytes, or that
  the algorithm is strong) — v1 grades only presence/absence of the attribute.
- **`integrity` without `crossorigin`** (technically broken SRI, since the
  browser silently drops integrity on a no-CORS fetch) — a real but
  false-positive-prone case; deferred (residual).
- **`<link rel="preload"/"modulepreload">` and `rel="prefetch"`** subresources —
  deferred; v1 covers the two dominant tag shapes (classic script + stylesheet).
- **Same-origin subresources** — SRI is a third-party-trust control; a
  same-origin script is already fully trusted, so grading it is noise.
- **Dynamically injected scripts** (added by JS at runtime) — v1 grades the
  **served HTML** only. The rendered-DOM path (`browserrecon`) is a possible
  v1.1 source; the served-markup grade is the deterministic floor.
- Any remediation, exploitation, or state change.

## Anti-goals

- No new requests and no new scope surface: the check reads `recon.Surface`,
  which was already fetched under scope and budget. It dials nothing.
- No model-asserted findings: every `missing-sri` is produced deterministically
  from the served markup.
- No false positives on first-party assets: a relative URL, or an absolute URL
  whose host equals the page host, is same-origin and is never a finding.

## Design

### One enrichment + one grader

**1. Recon enrichment (`internal/recon/recon.go`).** Add to `HostSignals`:

```go
type Subresource struct {
    URL          string // the raw src/href as written in the tag
    Kind         string // "script" | "stylesheet"
    HasIntegrity bool   // the tag carries an integrity= attribute
}
// HostSignals gains:
Subresources []Subresource
```

In `captureSignals` (which already has the served HTML `body` when `html` is
true), capture **every** `<script ... src=...>` and `<link ... rel=stylesheet ...
href=...>` tag as a `Subresource` (deduped by URL+Kind). Detection of
`integrity` is a presence test over the matched tag text. `ScriptSrcs` is left
exactly as-is (it feeds JS endpoint/secret harvesting); the new field is
additive.

Capture is dumb: it records **all** script/stylesheet subresources with an
explicit `src`/`href`, first-party and third-party alike. The grader decides
cross-origin. (Keeping recon dumb keeps the cross-origin policy in one place and
testable in isolation.)

**2. Grader (`internal/checks/sri.go`).** Mirror `FrontendSecretFindings`:

```go
func SRIFindings(s recon.Surface) []finding.Finding
```

For each `host` in `s.Signals`, for each `Subresource`:
- Resolve the subresource's **explicit host**: the host component of an
  absolute (`https://cdn…/…`) or protocol-relative (`//cdn…/…`) URL. A relative
  URL (no host) → same-origin → **skip**.
- If the explicit host **equals the page `host`** (the map key) → same-origin →
  **skip**.
- If `HasIntegrity` → protected → **skip**.
- Otherwise → **`missing-sri`** finding (medium, `Unverified=false`).

### Finding shape

| Field | Value |
|---|---|
| Class | `missing-sri` |
| Severity | `medium` |
| Title/consequence/remediation | A cross-origin `<kind>` is loaded without SRI; a compromised CDN could run arbitrary code in this origin. Remediation: add `integrity` (+`crossorigin`) or self-host. |
| Endpoint | the subresource URL (unique per resource; also dedups the same CDN asset referenced from multiple pages under the store's class\|endpoint key). |
| Evidence | synthesized `finding.Evidence`: a short note naming the page host, the subresource URL, and the kind. No secret material (a `src`/`href` is public markup). |

### Cross-origin rule (the FP boundary)

"Cross-origin" for v1 = the subresource URL has an **explicit host that differs
from the page host** (`host[:port]` map key). This deliberately treats
`http` vs `https` and port as part of the host string where present, and treats
a host-less relative URL as same-origin. A scheme/port-only difference on the
same hostname is a rare edge; v1 accepts it as a possible under/over-report and
notes it as a residual rather than parsing full origins.

### FP discipline (zero-false-positive)

- Same-origin and relative subresources are never findings (the dominant case
  for an app's own bundles — e.g. Angular/Juice Shop ships its own `main.js`
  same-origin, so it is correctly silent).
- A tag that already has `integrity` is clean.
- Deterministic: presence of an attribute and a host comparison, no heuristic.

## Validation

- **Unit tests (the real surface):**
  - Recon enrichment: an HTML body with (a) a cross-origin script w/o integrity,
    (b) a cross-origin script w/ integrity, (c) a same-origin relative script,
    (d) a cross-origin stylesheet `<link>` w/o integrity, (e) an inline script
    (no src) → assert the captured `Subresources` slice (URL, Kind, HasIntegrity)
    and that inline/relative are handled correctly.
  - `SRIFindings`: a `Surface` with the above → assert exactly the cross-origin
    no-integrity script + stylesheet produce `missing-sri`, and the
    with-integrity / same-origin / relative ones do not. Protocol-relative
    `//cdn/...` cross-origin → finding. Empty surface → no findings.
- **Juice Shop eval:** Juice Shop serves its own bundles **same-origin**; if it
  references no third-party CDN subresource in the served `index.html`, the
  check is **N/A** (0 findings) and the answer key is unchanged — validated by
  the Go tests, not the live eval (same situation as the TLS checks). If it does
  reference a CDN asset without SRI, that is a true finding. Confirm during
  implementation which it is, and document so a clean eval is not misread.

## Residuals / future (v1.1+)

- `integrity`-without-`crossorigin` (silently-dropped SRI).
- `<link rel="preload"/"modulepreload"/"prefetch">` subresources.
- Full-origin comparison (scheme + host + port) instead of host-string compare.
- Rendered-DOM subresources (dynamically injected scripts) via `browserrecon`.
- Weak-hash grading (`integrity="sha256-…"` is acceptable; a future check could
  flag only truly weak/absent algorithms).
