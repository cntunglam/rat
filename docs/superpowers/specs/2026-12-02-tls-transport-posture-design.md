# TLS / Transport Posture — Design

**Status:** draft for review
**Date:** 2026-12-02
**Related:** extends the passive security-posture pack
(`docs/superpowers/specs/2026-11-29-posture-pack-design.md`,
`internal/checks/posture.go`) — this is the explicitly-deferred v1.1 slice it
named under Non-goals ("TLS-version / cipher inspection and HTTP→HTTPS redirect").
Backlog origin: "A02/A05 posture … **Still open:** TLS/transport: weak TLS
version, missing HTTP→HTTPS redirect (the one posture slice not yet built)."

## Intent & why

Close the last passive-posture gap: the **transport layer**. Today the pack reads
one HTTP response and grades headers / cookies / CORS, and `missing-hsts` already
fires on HTTPS targets. What it never inspects is the connection *underneath* HTTP:
whether a plaintext endpoint upgrades to HTTPS, and whether the TLS a site does
serve is itself weak (deprecated protocol version, or an expired/not-yet-valid
certificate). These are standard OWASP **A02 Cryptographic Failures** /
**A05 Misconfiguration** findings and the only posture slice left unbuilt.

## Goals

- Add, per in-scope target, native-verified, non-destructive transport findings:
  - **`missing-https-redirect`** (medium) — a plaintext HTTP origin that returns
    content without a redirect to `https://`. **Gated on `is_production`** (see
    FP discipline): emitted only when the engagement marks the target production.
  - **`weak-tls-version`** (high) — the server completes a TLS handshake at
    **TLS 1.1 or below**, i.e. it accepts a deprecated protocol version.
  - **`tls-cert-expired`** / **`tls-cert-not-yet-valid`** (high) — the leaf
    certificate's validity window does not contain "now".
- Run on the **same rails** as every posture check: proposed in discover, gated,
  executed in execute, rendered in the two-tier report; `Unverified=false`.
- **Deterministic and model-independent** — the verdict comes from the handshake
  and the response, never the LLM.

## Non-goals (v1)

- **Cipher-suite grading** (weak/export/RC4/CBC), **hostname mismatch**,
  **self-signed / untrusted-chain** validation, **OCSP/CRL revocation**,
  **HSTS-preload eligibility**, **TLS-downgrade/renegotiation** — deferred; each
  adds real false-positive surface and tuning. (Listed as residuals below.)
- **Non-standard HTTP/HTTPS ports** discovery — v1 derives `:80`/`:443` from the
  target host and the target's own port; port-sweeping is `netscan`'s job.
- Any remediation, exploitation, or state change.

## Anti-goals

- No attack payloads, no mutation: the redirect check is one benign GET; the TLS
  checks are read-only handshakes that send no application data.
- No model-asserted transport findings — every finding is produced by the
  deterministic check from a real handshake / response.
- No new scope surface: the only host dialed is the target's own host (already
  scope-filtered at proposal time). No speculative dials to other hosts.

## Constraints

- Reuse the posture `PostureCheck{ID, Run}` registry, `PostureProposedItem`
  proposal shape, and `runPostureChecks` execution path — a drop-in registry
  entry, no new phase wiring.
- Charge the **same request budget** as everything else: each handshake/GET
  reserves one unit via `eng.TakeRequest()` (the pattern the headless browser
  already uses to charge non-HTTP work), and a budget-exhausted probe is a
  skip (N/A), never a finding.
- Honor `ctx` cancellation and a bounded dial timeout, so a filtered `:443`
  cannot hang the run.

## Approaches considered

1. **Drop-in posture check with a transport probe (chosen).** One new registry
   entry `transport-security` whose `Run` performs: (a) an HTTP redirect probe
   via the engine, and (b) one or two raw `crypto/tls.Dial` handshakes, emitting
   up to three finding classes — mirroring how `security-headers` emits six
   classes from one probe. Fits the existing rails; the only cross-cutting change
   is threading `is_production` into the check (below).
2. **Separate transport-scanner module (rejected).** A `netscan`-style package
   duplicates the discover→approve→execute wiring the posture registry already
   gives for free, for no benefit — these are posture findings, not a scan.
3. **Shell out to `testssl.sh` / `sslscan` (rejected).** A heavy external
   dependency with its own output format to parse, against the project's
   deterministic-native-check ethos and its zero-false-positive discipline
   (we own the verdict logic). `crypto/tls` in the stdlib does what v1 needs.

## Design

### One check, two probe types

Register `transport-security` in `PostureRegistry`. Its `Run` branches by the
target's scheme, so each sub-check runs only where it is meaningful:

- **Redirect sub-check** — derive the target's **HTTP** origin (`http://host[:port]`,
  default `:80`), GET it anonymously through `eng.DoAnonymous`, and read the
  status + `Location`. A `2xx` that serves content (no `3xx` to an `https://`
  Location) is the gap. **Skipped entirely when `!is_production`** (no probe, no
  budget spent) — so it is silent on dev/local/staging and on the plaintext
  Juice Shop eval, and fires only against a declared-production target.
- **TLS sub-checks** — run **only when an HTTPS endpoint is in play** (target
  scheme `https`, dialing `host:443`-or-the-target-port). On a plaintext-only
  target (Juice Shop) there is no handshake to grade, so both are N/A. Two
  read-only handshakes against the target's own host:
  - **`weak-tls-version`:** `tls.Dial` with
    `tls.Config{MinVersion: VersionTLS10, MaxVersion: VersionTLS11,
    InsecureSkipVerify: true}`. A successful handshake proves the server accepts
    ≤ TLS 1.1 → finding (record the negotiated version). `InsecureSkipVerify`
    isolates *version* acceptance from cert validity (the next check owns certs).
  - **`tls-cert-expired` / `tls-cert-not-yet-valid`:** a normal-version handshake
    (`InsecureSkipVerify: true` so we still read the cert when other issues
    exist); inspect `ConnectionState().PeerCertificates[0]` `NotBefore`/`NotAfter`
    against `time.Now()`. Record subject + the failing bound.
  - A dial that is refused / times out / speaks no TLS is **N/A** (no finding) —
    the zero-FP default: absence of a reachable HTTPS listener is not a weakness.

### Threading `is_production`

`PostureCheck.Run` currently is
`func(ctx, eng, target, accountID) ([]finding.Finding, error)` and has no access
to engagement config. Extend it with the one flag the redirect sub-check needs:
add an `isProduction bool` parameter (the three existing checks accept-and-ignore
it), and have `runPostureChecks` pass `cfg.IsProduction`. Minimal, explicit, and
keeps the gate in code next to the finding it governs rather than hidden at
proposal time.

### Finding classes

| Class | Severity | Fires when |
|---|---|---|
| `missing-https-redirect` | medium | `is_production` AND the HTTP origin serves content without a 3xx→`https` |
| `weak-tls-version` | high | handshake succeeds at TLS ≤ 1.1 |
| `tls-cert-expired` | high | leaf cert `NotAfter` < now |
| `tls-cert-not-yet-valid` | high | leaf cert `NotBefore` > now |

Each carries a precise title / consequence / remediation (same `headerGap`-style
metadata table as the existing checks).

### Evidence

TLS findings have no HTTP body, so `Run` synthesizes a `finding.Evidence`: the
dialed `https://host:port` as the request URL and a short, non-secret note
(negotiated version / cipher, or cert subject + the failing validity bound) in
the evidence. Certificate fields are public data — no redaction concern — but the
synthesized evidence goes through the same store/report path as any finding.

### FP discipline (zero-false-positive)

- Redirect: prod-gated, so dev/local/staging never produce it; the eval
  (`is_production: false`) stays clean.
- TLS checks: a non-HTTPS or unreachable target is N/A, never a finding; a dial
  error is N/A; only a *completed* weak handshake or a *read* out-of-window cert
  is a finding. Version acceptance and cert validity are objective facts of the
  handshake, not heuristics.

## Validation

- **Unit tests (the real coverage surface):** `httptest.NewUnstartedServer` with
  a custom `tls.Config` to force `MaxVersion: VersionTLS11` (asserts
  `weak-tls-version` fires) and a modern server (asserts it does not); a
  self-signed cert minted with `NotAfter` in the past and another with
  `NotBefore` in the future (assert the two cert classes); a plain HTTP server
  that 301s to `https` vs one that 200s (assert redirect fires only when
  `is_production` and only on the 200). Dial-refused and non-prodredirect cases
  assert N/A.
- **Juice Shop eval:** the target is plaintext `http://localhost:3000`,
  `is_production: false` → **all three are N/A**, so the answer key and finding
  counts are unchanged. This feature is validated by the Go tests above, **not**
  by the live eval — unlike SQLi/XSS, there is no TLS surface on the eval target
  to exercise. (Documented so a clean eval is not misread as the checks failing.)

## Residuals / future (v1.1+)

- Cipher-suite grading, hostname-mismatch, self-signed / untrusted-chain, OCSP/CRL
  revocation, HSTS-preload eligibility, TLS 1.2-with-weak-cipher, downgrade /
  renegotiation tests.
- Non-standard port discovery (hand off to / correlate with `netscan`).
- A redirect check that follows a short chain (http→https→canonical host) rather
  than grading only the first hop.
- An optional local HTTPS eval fixture (a TLS-terminating proxy in front of Juice
  Shop) if we later want the transport checks exercised end-to-end in the eval.
