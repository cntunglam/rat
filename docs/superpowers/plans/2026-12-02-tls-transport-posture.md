# TLS / Transport Posture Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a `transport-security` passive posture check that detects a missing HTTP→HTTPS redirect, acceptance of a deprecated TLS version (≤ 1.1), and an expired / not-yet-valid certificate — the last unbuilt posture slice.

**Architecture:** One new registry entry in the existing posture pack (`internal/checks/`) composed of three pure, independently-tested probe primitives, plus a thin `is_production` seam threaded through `PostureCheck.Run`. The TLS probes dial with `crypto/tls` directly (transport layer), charging the shared request budget via `eng.TakeRequest()` exactly as the headless browser does; the redirect probe is a non-following HTTP GET. No new phase wiring — discover→approve→execute→report comes free from the posture registry.

**Tech Stack:** Go stdlib `crypto/tls`, `crypto/x509`, `net/http`, `httptest`; `testify`.

**Spec:** `docs/superpowers/specs/2026-12-02-tls-transport-posture-design.md`

## Global Constraints

- **Zero false positives:** emit a finding ONLY on (a) a *completed* TLS handshake at ≤ TLS 1.1, (b) a leaf cert whose validity window excludes now, or (c) `is_production` AND a plaintext HTTP origin that serves content (2xx) with no 3xx→`https` first hop. Every dial/GET failure, unreachable port, non-HTTPS target, or N/A condition yields **no finding** (and no fatal error).
- **Non-destructive / read-only:** TLS probes send no application data; the redirect probe is one benign GET. Never mutate state.
- **Deterministic & model-independent:** all findings `Unverified=false`; no LLM involved. Do NOT set `Active` (runExecute's `MarkActiveExcept` does).
- **Budget:** each network probe reserves exactly one unit via `eng.TakeRequest()`; when it returns false the probe is skipped (N/A) — never a finding, never fatal. Partial findings from earlier probes are kept.
- **Bounded & cancellable:** every dial/GET uses `ctx` and a bounded timeout (use `tls.Dialer`/`net.Dialer` with a 5s timeout) so a filtered `:443` cannot hang the run.
- **No new scope surface:** dial only the target's own host (already scope-filtered at proposal time). Never dial another host.
- **Reuse the posture rails:** `PostureRegistry` / `PostureProposedItem` / `runPostureChecks`. Add no new discover/execute wiring.
- **Severities (fixed):** `weak-tls-version`, `tls-cert-expired`, `tls-cert-not-yet-valid` = `high`; `missing-https-redirect` = `medium`.
- **Gate:** `missing-https-redirect` is emitted only when `is_production` is true; the redirect probe is skipped entirely (no request spent) when false.

## Review Focus

- **Plaintext / unreachable target** (e.g. the Juice Shop eval, `http://localhost:3000`): no `:443` listener → both TLS checks must be N/A, never a crash or finding. *(pinned in Task 5)*
- **Budget exhausted mid-check:** a probe whose `TakeRequest()` returns false must skip (N/A) while keeping any earlier findings; the check never errors fatally. *(pinned in Task 5)*
- **`is_production=false`:** the redirect sub-check must neither probe nor emit. *(pinned in Task 5)*
- **Untrusted httptest cert / engine auto-redirect:** TLS probes must read a self-signed cert (`InsecureSkipVerify`) rather than fail; the redirect probe must NOT rely on the engine following redirects — it uses its own non-following client and reads the first hop. *(pinned in Tasks 3 & 4)*
- **Dial hang on a filtered port:** every dial/GET carries `ctx` and a bounded 5s timeout (enforced in the probe implementations, Tasks 2–4); Task 2's unreachable-host test exercises the prompt-failure path. *(pinned in Tasks 2–4)*

---

### Task 1: Thread `is_production` through the posture seam

**Files:**
- Modify: `internal/checks/posture.go` (the `PostureCheck.Run` field type; the three check signatures `runSecurityHeaders`/`runCookieSecurity`/`runCORS`)
- Modify: `cmd/aipentest/phases.go:1656` (`runPostureChecks` signature + the `check.Run(...)` call) and its call site at `cmd/aipentest/phases.go:1601`
- Test: `internal/checks/posture_test.go` (update existing direct calls to the three `run*` funcs)

**Interfaces:**
- Produces: `PostureCheck.Run func(ctx context.Context, eng *httpengine.Engine, target, accountID string, isProduction bool) ([]finding.Finding, error)` — the new seam every posture check (incl. Task 5's) uses.
- Consumes: `config.Engagement.IsProduction` (exists, `internal/config/config.go:29`), passed by `runPostureChecks`.

- [ ] **Step 1: Confirm the current green suite**
Run: `go test ./internal/checks/ ./cmd/aipentest/` — Expected: PASS (baseline before the refactor).

- [ ] **Step 2: Add the parameter to the `PostureCheck.Run` type and the three checks**
In `posture.go`, change the `Run` field type to take a trailing `isProduction bool`. Give `runSecurityHeaders`, `runCookieSecurity`, `runCORS` the extra param as `_ bool` (none use it yet).

- [ ] **Step 3: Thread it through execution**
In `phases.go`, add `isProduction bool` to `runPostureChecks` and pass it in the `check.Run(ctx, eng, it.Target, accountID, isProduction)` call. At the call site (`phases.go:1601`), pass the engagement's `cfg.IsProduction` (confirm `cfg` is in scope there; it is the execute phase).

- [ ] **Step 4: Fix existing test call sites**
Update any `posture_test.go` test that calls `runSecurityHeaders/runCookieSecurity/runCORS` directly to pass a trailing `false`.

- [ ] **Step 5: Build + green suite (verification)**
Run: `go build ./... && go test ./internal/checks/ ./cmd/aipentest/` — Expected: PASS. This task adds no behavior; the deliverable is the threaded seam with the suite still green.

- [ ] **Step 6: Commit** — `refactor(posture): thread is_production into PostureCheck.Run`

---

### Task 2: Weak-TLS-version probe

**Files:**
- Create: `internal/checks/transport.go`
- Test: `internal/checks/transport_test.go`

**Interfaces:**
- Produces: `func probeTLSVersion(ctx context.Context, hostport string) (version uint16, weak bool, err error)` — dials `hostport` as a TLS client capped at TLS 1.1; `weak=true` with the negotiated `version` when the handshake *succeeds* (server accepts ≤ 1.1). Any handshake/dial failure → `weak=false` (err non-nil for a genuine transport error, so the caller can tell "refused weak version / unreachable" apart from success). Helper `func tlsVersionName(v uint16) string` ("TLS 1.0"/"TLS 1.1"/"TLS 1.2"/"TLS 1.3").

- [ ] **Step 1: Write the failing tests**
```go
func TestProbeTLSVersion_AcceptsTLS11_IsWeak(t *testing.T) {
    // httptest.NewUnstartedServer; srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}; srv.StartTLS()
    // hostport from srv.Listener.Addr().String()
    v, weak, err := probeTLSVersion(context.Background(), hostport)
    require.NoError(t, err); assert.True(t, weak); assert.Equal(t, "TLS 1.1", tlsVersionName(v))
}
func TestProbeTLSVersion_ModernServer_NotWeak(t *testing.T) {
    // srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}; StartTLS()
    _, weak, _ := probeTLSVersion(context.Background(), hostport)
    assert.False(t, weak)
}
func TestProbeTLSVersion_Unreachable_NotWeakErr(t *testing.T) {
    _, weak, err := probeTLSVersion(context.Background(), "127.0.0.1:1") // nothing listening
    assert.False(t, weak); assert.Error(t, err)
}
```

- [ ] **Step 2: Run the tests to verify they fail** — Run: `go test ./internal/checks/ -run TestProbeTLSVersion` — Expected: FAIL (undefined `probeTLSVersion`).

- [ ] **Step 3: Implement `probeTLSVersion` + `tlsVersionName`**
Use `d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11, InsecureSkipVerify: true}}` then `conn, err := d.DialContext(ctx, "tcp", hostport)`. On success read `conn.(*tls.Conn).ConnectionState().Version`, close, return `weak=true`. On error return `weak=false, err`.

- [ ] **Step 4: Run the tests to verify they pass** — Run: `go test ./internal/checks/ -run TestProbeTLSVersion` — Expected: PASS.

- [ ] **Step 5: Commit** — `feat(checks): weak-TLS-version probe (accepts deprecated ≤TLS1.1)`

---

### Task 3: Certificate-validity probe

**Files:**
- Modify: `internal/checks/transport.go`
- Test: `internal/checks/transport_test.go` (+ a self-signed cert test helper)

**Interfaces:**
- Produces: `func probeCertValidity(ctx context.Context, hostport string) (problem, subject string, notAfter time.Time, ok bool, err error)` — normal-version dial with `InsecureSkipVerify: true`; reads the leaf cert. `problem` is `"expired"` (NotAfter < now), `"not-yet-valid"` (NotBefore > now), or `""` (in window). `ok=true` when a leaf cert was read; `ok=false, err!=nil` when unreachable / no cert.
- Consumes: a test-only helper `func selfSignedCert(t *testing.T, notBefore, notAfter time.Time) tls.Certificate` (ecdsa P-256 + `x509.CreateCertificate`).

- [ ] **Step 1: Write the failing tests**
```go
func TestProbeCertValidity_Expired(t *testing.T) {
    cert := selfSignedCert(t, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
    // NewUnstartedServer; srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}; StartTLS()
    problem, _, _, ok, err := probeCertValidity(context.Background(), hostport)
    require.NoError(t, err); assert.True(t, ok); assert.Equal(t, "expired", problem)
}
func TestProbeCertValidity_NotYetValid(t *testing.T) {
    cert := selfSignedCert(t, time.Now().Add(24*time.Hour), time.Now().Add(48*time.Hour))
    // ... serve it
    problem, _, _, _, _ := probeCertValidity(context.Background(), hostport)
    assert.Equal(t, "not-yet-valid", problem)
}
func TestProbeCertValidity_InWindow_NoProblem(t *testing.T) {
    cert := selfSignedCert(t, time.Now().Add(-1*time.Hour), time.Now().Add(24*time.Hour))
    problem, _, _, ok, _ := probeCertValidity(context.Background(), hostport)
    assert.True(t, ok); assert.Equal(t, "", problem)
}
```

- [ ] **Step 2: Run to verify failure** — Run: `go test ./internal/checks/ -run TestProbeCertValidity` — Expected: FAIL (undefined).

- [ ] **Step 3: Implement `selfSignedCert` helper and `probeCertValidity`**
Helper: build an `x509.Certificate` template with the given `NotBefore`/`NotAfter`, self-sign with a fresh ecdsa key, return `tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}`. Probe: `tls.Dialer` with `InsecureSkipVerify: true`, 5s timeout; read `ConnectionState().PeerCertificates[0]`; compare `NotBefore`/`NotAfter` to `time.Now()`.

- [ ] **Step 4: Run to verify pass** — Run: `go test ./internal/checks/ -run TestProbeCertValidity` — Expected: PASS.

- [ ] **Step 5: Commit** — `feat(checks): certificate validity-window probe`

---

### Task 4: Missing-HTTPS-redirect probe

**Files:**
- Modify: `internal/checks/transport.go`
- Test: `internal/checks/transport_test.go`

**Interfaces:**
- Produces:
  - `func httpOriginOf(target string) (string, bool)` — the HTTP origin to probe: scheme `http`, same host; port = the target's port when the target is `http`, else `80`. Returns false on an unparseable target.
  - `func probeMissingHTTPSRedirect(ctx context.Context, client *http.Client, httpOrigin string) (missing bool, firstHopStatus int, location string, ok bool, err error)` — issues ONE non-following GET to `httpOrigin`. A first-hop 3xx (301/302/303/307/308) whose `Location` has scheme `https` → `missing=false` (upgrades). A 2xx → `missing=true`. `ok=false` on transport error / other statuses (N/A). It is the CALLER's job (Task 5) to pass a non-following, bounded client and to charge the budget.

- [ ] **Step 1: Write the failing tests**
```go
func nonFollowingClient() *http.Client {
    return &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func TestProbeRedirect_Upgrades_NotMissing(t *testing.T) {
    // httptest server that 301s with Location: https://secure.example/
    missing, _, loc, ok, err := probeMissingHTTPSRedirect(context.Background(), nonFollowingClient(), srv.URL)
    require.NoError(t, err); assert.True(t, ok); assert.False(t, missing); assert.Contains(t, loc, "https://")
}
func TestProbeRedirect_PlaintextServed_Missing(t *testing.T) {
    // server that 200s with a body
    missing, _, _, ok, _ := probeMissingHTTPSRedirect(context.Background(), nonFollowingClient(), srv.URL)
    assert.True(t, ok); assert.True(t, missing)
}
func TestHTTPOriginOf(t *testing.T) {
    o, ok := httpOriginOf("https://ex.test/x"); require.True(t, ok); assert.Equal(t, "http://ex.test", o)
    o, _ = httpOriginOf("http://localhost:3000/"); assert.Equal(t, "http://localhost:3000", o)
}
```

- [ ] **Step 2: Run to verify failure** — Run: `go test ./internal/checks/ -run 'TestProbeRedirect|TestHTTPOriginOf'` — Expected: FAIL.

- [ ] **Step 3: Implement `httpOriginOf` and `probeMissingHTTPSRedirect`**
`httpOriginOf`: `url.Parse`, rebuild `http://host[:port]` (port only when target is http and had an explicit port). Probe: `http.NewRequestWithContext(ctx, "GET", httpOrigin, nil)`, `client.Do`, read `resp.StatusCode` and `resp.Header.Get("Location")`; classify per the interface. Always `resp.Body.Close()`.

- [ ] **Step 4: Run to verify pass** — Run: `go test ./internal/checks/ -run 'TestProbeRedirect|TestHTTPOriginOf'` — Expected: PASS.

- [ ] **Step 5: Commit** — `feat(checks): non-following HTTP→HTTPS redirect probe`

---

### Task 5: Assemble `transport-security`, register, gate, and verify end-to-end

**Files:**
- Modify: `internal/checks/transport.go` (the check + metadata + evidence helper), `internal/checks/posture.go` (register in `PostureRegistry`)
- Test: `internal/checks/transport_test.go`

**Interfaces:**
- Consumes: `probeTLSVersion`, `probeCertValidity`, `probeMissingHTTPSRedirect`, `httpOriginOf` (Tasks 2–4); `PostureCheck.Run` seam with `isProduction` (Task 1); `eng.TakeRequest()`.
- Produces: `func runTransportSecurity(ctx context.Context, eng *httpengine.Engine, target, accountID string, isProduction bool) ([]finding.Finding, error)` registered as `PostureRegistry["transport-security"]`; a `transportGaps` metadata map (class → title/consequence/remediation) for `missing-https-redirect`, `weak-tls-version`, `tls-cert-expired`, `tls-cert-not-yet-valid`; helper `func tlsEvidence(url, note string) finding.Evidence`.

**Behavior:** (1) If `isProduction` and `httpOriginOf(target)` succeeds and `eng.TakeRequest()`: run the redirect probe with a non-following 5s client; on `missing` → `missing-https-redirect` finding. (2) If the target scheme is `https`: derive `host:port` (port or `443`); for each of the two TLS probes, if `eng.TakeRequest()`, run it; `weak` → `weak-tls-version`; `problem != ""` → `tls-cert-expired`/`tls-cert-not-yet-valid`. (3) Non-`https` target → skip both TLS probes (N/A). A budget-exhausted or failed probe is skipped; keep earlier findings; return a nil error unless nothing is recoverable.

- [ ] **Step 1: Write the failing end-to-end tests**
```go
// Helper: tlsServer(t, cfg *tls.Config) (hostport, httpsURL string) via NewUnstartedServer+StartTLS.
func TestTransport_WeakVersionAndExpiredCert_Https(t *testing.T) {
    // server: MaxVersion TLS1.1 AND an expired selfSignedCert
    eng := engineWithBudget(t, host, 100) // policy InScope=host, budget 100
    fs, err := runTransportSecurity(ctx, eng, httpsURL, "", false)
    require.NoError(t, err)
    cl := classesOf(fs)
    assert.Contains(t, cl, "weak-tls-version"); assert.Contains(t, cl, "tls-cert-expired")
    for _, f := range fs { assert.False(t, f.Unverified); assert.Equal(t, "high", f.Severity) }
}
func TestTransport_PlaintextTarget_NoTLSFindings(t *testing.T) {
    // target http://127.0.0.1:<port> with no TLS listener; isProduction=false
    fs, err := runTransportSecurity(ctx, eng, "http://127.0.0.1:1", "", false)
    require.NoError(t, err); assert.Empty(t, fs)
}
func TestTransport_RedirectGatedOnProduction(t *testing.T) {
    // plaintext http server that 200s
    fsProd, _ := runTransportSecurity(ctx, eng, httpURL, "", true)
    assert.Contains(t, classesOf(fsProd), "missing-https-redirect")
    fsDev, _ := runTransportSecurity(ctx, eng, httpURL, "", false)
    assert.NotContains(t, classesOf(fsDev), "missing-https-redirect")
}
func TestTransport_BudgetExhausted_NoFatal(t *testing.T) {
    // engine with budget 0 → every TakeRequest() false
    fs, err := runTransportSecurity(ctx, engZero, httpsURL, "", true)
    require.NoError(t, err); assert.Empty(t, fs)
}
func TestTransport_RegisteredInPostureRegistry(t *testing.T) {
    _, ok := PostureRegistry["transport-security"]; assert.True(t, ok)
    assert.Contains(t, PostureCheckIDs(), "transport-security")
}
```

- [ ] **Step 2: Run to verify failure** — Run: `go test ./internal/checks/ -run TestTransport` — Expected: FAIL (undefined `runTransportSecurity`).

- [ ] **Step 3: Implement the check, metadata, evidence helper, and registry entry**
Add `transportGaps` with the four classes' copy and the fixed severities. Implement `runTransportSecurity` per Behavior above, synthesizing evidence via `tlsEvidence` (the dialed `https://host:port` or `http` origin as the request URL; negotiated version / cert subject+bound as the `Note`). Register `"transport-security": {ID: "transport-security", Run: runTransportSecurity}` in `PostureRegistry`.

- [ ] **Step 4: Run to verify pass** — Run: `go test ./internal/checks/ -run TestTransport` — Expected: PASS.

- [ ] **Step 5: Full suite + build (verification)**
Run: `go build ./... && go test ./...` — Expected: PASS (nothing else regressed; the new check is proposed/executed on every in-scope target with no change to the posture wiring).

- [ ] **Step 6: Commit** — `feat(checks): transport-security posture check (redirect + weak TLS + cert validity)`
