# A07 v1a — JWT Forgery-Replay Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove a target accepts a forged JWT by replaying crafted tokens against a validated oracle endpoint, as a switch-gated agent tool — a non-destructive, native-verified auth-bypass finding.

**Architecture:** A pure, hand-rolled JWT codec (no library) forges `alg:none`, weak-HS256-resign, and claim-tamper-keep-signature tokens. `CheckJWTForgery` validates a model-named endpoint as an oracle (authenticated response distinct in body/shape from both unauthenticated and junk-token responses), then replays each forgery (GET-only) and reports a finding only when a forged token reproduces the authenticated response. A `test_jwt` agent tool wires it in, gated on `allow_destructive` at point of use with a tool-derived class.

**Tech Stack:** Go 1.25; stdlib only (`encoding/base64`, `encoding/json`, `crypto/hmac`, `crypto/sha256`, `go:embed`). Reuses `internal/httpengine` (`DoAnonymous` with custom `Headers`), `internal/finding`, the `allow_destructive` interlock, and the native-check + gated-tool pattern from posture/injection.

**Spec:** docs/superpowers/specs/2026-11-29-a07-auth-design.md (v1a — JWT sections only)

## Global Constraints

- Go **1.25**; **no new dependencies**; JWT is **hand-rolled** (we must emit tokens a real library would refuse, e.g. `alg:none` and tampered-but-unresigned).
- **Switch-gated at point of use:** `test_jwt` refuses when `!allowDestructive` (naming `allow_destructive`, spending **0 requests**), before any work. The `allow_destructive`+`is_production` interlock already forbids the switch on production.
- **Class is tool-derived**, never read from model args (the model cannot claim a different class or bypass the gate).
- **Conservative — finding only on proof:** a forged token must reproduce the **authenticated body/JSON-shape** on an endpoint where **both** the unauthenticated request **and** a junk token were rejected. Status code alone is never sufficient (SPAs return `200 + HTML shell` for everything).
- **Replays are GET-only** (a forged privilege claim against a state-changing endpoint would make the replay itself destructive).
- All base64url is **unpadded**; HS256 signing is over the **original header bytes** (never a re-marshalled header — key reorder changes the signing input).
- A decodable/crackable token whose replay is **not** accepted is at most a review-tier **concern** (`finding.Finding{Unverified:true, Verification:"concern"}`), never a finding.
- Never print tokens/credentials; redacted URL via the existing `llm.RedactURL` on any finding Target.

## Review Focus

- **SPA that 200s everything** (identical shell for authed/unauth/junk): must produce **no finding** — oracle validation fails because authed is not distinct. *(Task 2 test: `TestJWTForgery_SPAShellNoOracle`.)*
- **Public endpoint** (authenticated response equals unauthenticated): not an oracle → no finding. *(Task 2: `TestJWTForgery_PublicEndpointNoOracle`.)*
- **Properly-validating endpoint** (rejects `alg:none`, verifies signature, strong secret): no finding. *(Task 2: `TestJWTForgery_StrictServerNoFinding`.)*
- **Opaque (non-JWT) bearer token**: `isJWT` false → tool no-ops, no crash. *(Task 3: `TestTestJWT_NonJWTTokenNoOp`.)*
- **Malformed JWT** (≠3 segments, bad base64, non-JSON header): parse error handled, no panic. *(Task 1: `TestParseJWT_Malformed`.)*
- **Switch off**: `test_jwt` refused, 0 requests, names `allow_destructive`. *(Task 3: `TestTestJWT_RefusedWhenSwitchOff`.)*

---

## File Structure

- `internal/checks/jwt.go` (new) — pure JWT codec + forgery + HS256 crack/sign + embedded weak-secret list.
- `internal/checks/jwt_weak_secrets.txt` (new) — curated weak HS256 secrets, embedded.
- `internal/checks/jwtforgery.go` (new) — `CheckJWTForgery`: oracle validation + replay + finding/concern.
- `internal/agent/tools.go` (modify) — `test_jwt` tool + `allow_destructive` gate + token/location extraction.
- `internal/plan/plan.go` (modify) — register the `jwt-forgery` class (CanonClass/Classify), excluded from the `--all-safe` sweep.
- `cmd/aipentest/phases.go` (modify) — propose a `jwt-forgery` item in discover (switch on + JWT account) and run it in execute; route finding/concern to the report.

---

### Task 1: JWT codec, forgery, and HS256 crack/sign (pure)

**Files:**
- Create: `internal/checks/jwt.go`
- Create: `internal/checks/jwt_weak_secrets.txt`
- Test: `internal/checks/jwt_test.go`

**Interfaces:**
- Produces (used by Task 2):
  - `type jwt struct { headerSeg, payloadSeg, sigSeg string; header, payload map[string]any }`
  - `func parseJWT(token string) (*jwt, error)` — splits on `.`; requires exactly 3 segments; decodes header & payload JSON; errors otherwise.
  - `func isJWT(s string) bool` — 3 segments and the header decodes to JSON containing an `alg`.
  - `func (t *jwt) forgeAlgNone() []string` — one token per `none`/`None`/`NONE`: header re-encoded with `alg` set and `typ` preserved, original `payloadSeg`, **empty signature** (trailing `.` retained).
  - `func (t *jwt) forgeClaimKeepSig(edits map[string]any) (string, error)` — decode payload JSON, apply `edits`, re-encode payload, keep original `headerSeg` and `sigSeg`.
  - `func (t *jwt) crackHS256(secrets []string) (secret string, ok bool)` — only when header `alg` is `HS256`; a secret matches when `signHS256(t.headerSeg, t.payloadSeg, secret)` reproduces `t.sigSeg`.
  - `func (t *jwt) forgeHS256Resign(secret string, edits map[string]any) (string, error)` — header with `alg:HS256` (reuse original `headerSeg` when already HS256, else craft `{"alg":"HS256","typ":"JWT"}`), payload with `edits` applied, signed with `secret`.
  - `func signHS256(headerSeg, payloadSeg, secret string) string` — returns `headerSeg.payloadSeg.sig` where `sig = b64urlEncode(HMAC-SHA256(secret, headerSeg+"."+payloadSeg))`.
  - `func b64urlEncode([]byte) string` / `func b64urlDecode(string) ([]byte, error)` — RawURLEncoding (unpadded).
  - `var defaultWeakSecrets []string` — parsed from the embedded file (one secret per line, blank/`#` lines skipped).

- [ ] **Step 1: Write failing tests** in `jwt_test.go`:
  - `TestParseJWT_RoundTrip`: a known token parses; `headerSeg`/`payloadSeg`/`sigSeg` recombine to the original; `header["alg"]` and a payload claim read correctly.
  - `TestParseJWT_Malformed`: `"a.b"`, `"a.b.c.d"`, `"!!.!!.x"`, `""` each return an error, no panic.
  - `TestIsJWT`: a real HS256 token → true; `"opaque-token"`, a UUID, `"a.b.c"` with non-JSON header → false.
  - `TestForgeAlgNone`: returns 3 tokens; each has `alg` ∈ {none,None,NONE}, an empty third segment, and the original payload segment.
  - `TestForgeClaimKeepSig`: editing `{"role":"admin"}` yields a token whose decoded payload has `role=admin`, valid JSON, and the **same** `sigSeg` as the original.
  - `TestSignHS256_KnownVector`: `signHS256` over a fixed header/payload with secret `"secret"` equals a precomputed constant.
  - `TestCrackHS256_FindsWeak`: a token signed with `"secret"` is cracked from `defaultWeakSecrets`; a token signed with a 32-byte random secret is **not** cracked.
  - `TestForgeHS256Resign_Verifies`: resign with a cracked secret + `{"role":"admin"}`; the result verifies under that secret and carries the edited claim.
- [ ] **Step 2: Run tests, verify they fail** (`go test ./internal/checks/ -run TestParseJWT -v` → undefined).
- [ ] **Step 3: Implement** `jwt.go` with the signatures above; create `jwt_weak_secrets.txt` (curated: `secret`, `password`, `changeme`, `admin`, `jwt`, `secretkey`, `your-256-bit-secret`, `test`, `key`, common framework defaults). Keep functions pure; no network, no logging.
- [ ] **Step 4: Run tests, verify pass**; `gofmt`.
- [ ] **Step 5: Commit** (`feat: hand-rolled JWT codec + forgery + HS256 crack`).

---

### Task 2: `CheckJWTForgery` — oracle validation + replay

**Files:**
- Create: `internal/checks/jwtforgery.go`
- Test: `internal/checks/jwtforgery_test.go`

**Interfaces:**
- Consumes: Task 1 codec; `httpengine.Engine.DoAnonymous(ctx, httpengine.Request{Method:"GET", URL, Headers})`; `httpengine.ErrAuthFailed` (treat as "rejected", not a hard error); `finding.Finding`/`finding.Evidence`.
- Produces (used by Task 3):
  - `type tokenLocation struct { InCookie bool; CookieName string }` — header `Authorization: Bearer` when `!InCookie`, else the named cookie.
  - `func CheckJWTForgery(ctx context.Context, eng *httpengine.Engine, target, realToken string, loc tokenLocation) (finding.Finding, error)`.
  - `func bodyShapeEquivalent(a, b finding.CapturedResponse) bool` — JSON-equal (order-insensitive) or whitespace-normalized equal (reuse/port accesscontrol.go's equivalence; if that helper is unexported, extract it here and have accesscontrol call the shared one — note for reviewer).

- **Behavior:**
  - Build three GET probes to `target`: **authed** (real token via `loc`), **unauth** (no token), **junk** (`"not.a.valid.jwt"` via `loc`).
  - **Oracle valid** iff the authed response is success-shaped (2xx, non-empty) AND `bodyShapeEquivalent(authed, unauth)` is false AND `bodyShapeEquivalent(authed, junk)` is false (both unauth and junk are *rejected/different*). Otherwise return `finding.Finding{}, nil` (cannot prove anything — not an oracle).
  - For each forgery in order — `forgeAlgNone()` (3), `forgeClaimKeepSig` (edit a likely privilege claim found in the payload, e.g. flip `role`→`admin` / bump `id`/`sub`), and, if `crackHS256(defaultWeakSecrets)` succeeds, `forgeHS256Resign(secret, sameEdit)` — replay (GET) via `loc`. The **first** forged token whose response is `bodyShapeEquivalent` to **authed** → return a finding.
  - Finding: `Unverified:false`, Severity `Critical` for a resign/claim-forge identity bypass, `High` for `alg:none`; Title/Evidence name the forgery class and carry the (redacted) target + the proof (authed-vs-forged match, junk rejected). Never include the token value.
  - If `crackHS256` succeeded but **no** forgery replay was accepted → return a **concern** (`Unverified:true, Verification:"concern"`, summary "JWT signed with a weak secret; forgery replay not accepted — manually verify").
  - Any probe `ErrAuthFailed`/non-2xx on the **real** token means no oracle → `finding.Finding{}, nil`.

- [ ] **Step 1: Write failing tests** with `httptest` servers in `jwtforgery_test.go`:
  - `TestJWTForgery_AlgNoneAccepted`: server accepts a token with `alg:none` (decodes claims, ignores sig) and rejects unauth/junk → **High** finding.
  - `TestJWTForgery_NoVerifyClaimTamper`: server decodes claims but never checks the signature → claim-tamper-keep-sig accepted → **Critical** finding.
  - `TestJWTForgery_WeakSecretResign`: server validates HS256 with secret `"secret"` → crack+resign+identity-edit accepted → **Critical** finding.
  - `TestJWTForgery_StrictServerNoFinding`: server verifies HS256 with a strong random secret and rejects `alg:none` → no finding, no concern.
  - `TestJWTForgery_SPAShellNoOracle`: server returns identical `200 + <html>…` for authed/unauth/junk → **no finding** (oracle invalid).
  - `TestJWTForgery_PublicEndpointNoOracle`: authed response equals unauth → no finding.
  - `TestJWTForgery_WeakSecretButRejectedReplay_Concern`: HS256 weak secret cracks, but the server pins the original `jti` so replay fails → **concern**, not a finding.
  - `TestJWTForgery_CookieLocation`: token carried in a cookie (not header) — forgeries replay in the cookie and are detected.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** `jwtforgery.go`. Build requests with `Headers["Authorization"]="Bearer "+tok` or `Headers["Cookie"]=name+"="+tok`. GET only. Use a fresh engine per test (`httpengine.New` with a permissive scope for the test host).
- [ ] **Step 4: Run, verify pass; gofmt; `go vet`.**
- [ ] **Step 5: Commit** (`feat: JWT forgery-replay check with oracle validation`).

---

### Task 3: `test_jwt` agent tool + `allow_destructive` gate + plan class

**Files:**
- Modify: `internal/agent/tools.go`
- Modify: `internal/plan/plan.go`
- Test: `internal/agent/tools_test.go` (or `agent_test.go`, matching existing test placement)

**Interfaces:**
- Consumes: `CheckJWTForgery`, the existing `executeGate`, `a.allowDestructive`, the acting account's `BearerToken`/`Cookies`, `checkResult` (zero Finding → nil).
- The tool: `test_jwt` with arg `target` (string). Class is the tool-derived literal `"jwt-forgery"`.
  - **Gate:** if `!a.allowDestructive` → return the destructive-refusal (same shape as the injection refusal: names `allow_destructive`, **0 requests**), before any probe. Else require an approved item via `executeGate("jwt-forgery", target, "")`.
  - Extract `realToken` + `tokenLocation` from the acting account: a JWT-shaped `BearerToken` → header; else a JWT-shaped cookie value (`isJWT`) → cookie with that name. If neither is a JWT → no-op (nil), do not spend the gate.
  - Call `CheckJWTForgery`; map via `checkResult`.
- `plan.go`: `CanonClass` maps `jwt`, `jwt_forgery`, `jwt-forgery` → `"jwt-forgery"`. `Classify("jwt-forgery", "GET")` is non-mutating (replays are GET), **but** the class is **excluded from the `--all-safe` / `readClasses` auto-sweep** (it is switch-gated; it runs only on an approved item). Add it to the recognized-class set used for proposals.

- [ ] **Step 1: Write failing tests:**
  - `TestTestJWT_RefusedWhenSwitchOff`: `allowDestructive=false`, approved `jwt-forgery` item present → dispatch `test_jwt` → output contains the destructive-refusal prefix and `allow_destructive`; `RequestsUsed()==0`.
  - `TestTestJWT_RunsWhenApprovedAndSwitchOn`: `allowDestructive=true` + approved item + a JWT account + an httptest oracle that accepts `alg:none` → dispatch runs and yields a finding; `RequestsUsed()>0`.
  - `TestTestJWT_NonJWTTokenNoOp`: opaque bearer token → no-op nil, no finding.
  - `TestTestJWT_ClassIsToolDerived`: a `class`/`method` arg in the model payload cannot change the gate's class or authorize a different approval.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** the tool, gate, extraction, and the plan-class registration. Follow the `test_sqli`/`injectionGate` wiring already in `tools.go`.
- [ ] **Step 4: Run `go test ./internal/agent/ ./internal/plan/ -v`; gofmt; vet.**
- [ ] **Step 5: Commit** (`feat: test_jwt tool gated on allow_destructive + jwt-forgery class`).

---

### Task 4: Discover proposal, execute wiring, and report flow

**Files:**
- Modify: `cmd/aipentest/phases.go`
- Test: `cmd/aipentest/phases_test.go`

**Interfaces:**
- Consumes: Task 3's tool + class; `report.partition` (already routes `Verification=="concern"` to the review tier); the existing proposal/approve/execute flow used by injection.

- **Behavior:**
  - **Discover:** when the switch is on **and** an account carries a JWT (bearer or cookie), propose one `jwt-forgery` plan item per JWT account, `target` = a protected endpoint from the discovered surface (or the configured app root if none). With the switch off, propose nothing (the tool would refuse anyway) — a one-line note that A07/JWT needs `allow_destructive`.
  - **Execute:** offer `test_jwt` only when the switch is on and a JWT account exists; run approved items; `store.Add` the finding or concern.
  - **Report:** a finding renders in the proven tier with its proof; a concern renders in the review tier via `partition` (already implemented); verify no concern is counted as proven.

- [ ] **Step 1: Write failing test** `TestPhases_JWTForgeryProposedAndGated`:
  - switch **on** + JWT account → a `jwt-forgery` item is proposed; after approval, execute runs `test_jwt`.
  - switch **off** → no `jwt-forgery` item proposed.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** the discover proposal + execute wiring; ensure findings/concerns reach the store and report.
- [ ] **Step 4: Run the whole suite** `go build ./... && go vet ./... && go test ./...`; gofmt.
- [ ] **Step 5: Commit** (`feat: wire JWT forgery into discover/execute + report`).

---

## Self-Review

1. **Spec coverage:** JWT forgery variants (alg:none/weak-secret/claim-tamper) → Task 1+2; oracle body/shape validation → Task 2; GET-only + switch gate + tool-derived class → Task 2/3; concern for crack-but-not-accepted → Task 2; report routing → Task 4. Session (v1b) and rate-limit (v1.1) are explicitly out of this plan. ✓
2. **Review Focus:** SPA shell, public endpoint, strict server, opaque token, malformed JWT, switch-off — each has a named test in the owning task. ✓
3. **Type consistency:** `jwt`/`parseJWT`/`isJWT`/`signHS256`/`tokenLocation`/`CheckJWTForgery`/`bodyShapeEquivalent` used consistently across Tasks 1–3. ✓
4. **Proportion:** four tasks, code blocks are signatures + test names/assertions, bodies left to the implementer. ✓
