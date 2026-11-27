# Network / Infrastructure Scan Capability Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** From an in-scope web hostname, discover the real network attack surface — DNS records, wildcard-aware subdomains, subdomain-takeover, and genuinely-exposed services on resolved IPs — adapting to wildcard-DNS and k8s/edge noise so the report carries only real findings.

**Architecture:** A new leaf package `internal/netscan` holds DNS logic (behind an injectable `Resolver`), the passive-CT source (behind an injectable HTTP doer), the nmap orchestration (via the existing `toolexec.Runner`), the takeover check (fetching through the existing `httpengine`), and the fingerprint/service tables. Two agent tools (`enumerate_dns`, `scan_ports`) dispatch them. Policy gains IP/CIDR scope matching so port scanning is authorized by scope, not just by hostname resolution. All external tools degrade gracefully; all tests are offline.

**Tech Stack:** Go 1.25, stdlib (`net`, `net/netip`, `os/exec` via toolexec, `encoding/xml`, `embed`), testify. External CLI: `nmap` (install on the host). Module `github.com/lamcao/aipentest`.

**Spec:** `docs/superpowers/specs/2026-11-28-network-scan-design.md`.

## Global Constraints
- **Authorization:** port/UDP scanning targets ONLY IPs that are either (a) the resolution of an in-scope hostname/subdomain or (b) inside an operator-supplied in-scope CIDR. Every IP is checked against the policy engine before it is scanned; out-of-scope IPs are dropped. Never scan an arbitrary IP.
- **Non-destructive, detection-only:** NO exploitation of any kind — no claiming a takeover, no login/bruteforce, no data extraction, no nmap NSE/`-A`/`--script`. nmap runs `-sT -sV -n` (connect scan, version detection, no nmap DNS), rate-limited (`--max-rate`), bounded ports.
- **Noise adaptation is mandatory:** (1) wildcard DNS detected and its answer set filtered out of brute results; (2) a port is a finding ONLY when `-sV` fingerprints a sensitive service from the table — a bare open port is never a finding, and a mass-open edge host downgrades its non-sensitive ports to informational.
- **Credibility first:** a takeover finding requires BOTH a dangling-CNAME provider match AND a matched body signature (fetched through `httpengine`). Service findings require a confirmed service fingerprint.
- **Privacy:** active brute (built-in wordlist) is the always-on baseline and makes only direct resolution of the target's own names. The passive CT source (crt.sh) reveals the domain to a third party, so it is OPT-IN (config flag, default off) and uses its own HTTP client, NOT the target-scoped engine.
- **Graceful degradation:** nmap absent → port scan returns skipped (no error). CT disabled → skipped. No crash on malformed tool output.
- **Findings are native-verified** (`Unverified=false`); they are added directly by the tools (not via `record_finding`). Offline deterministic tests: fake `Resolver`, stubbed `toolexec.Runner` (canned nmap XML), stubbed HTTP doer (CT), `httptest` (takeover).

## Review Focus
- Wildcard DNS: every random label resolving to the wildcard IP set must NOT produce phantom subdomain findings; only a genuinely distinct answer survives. → Task 1 test.
- An edge/k8s host with many open ports must NOT yield a finding per open port; only `-sV`-confirmed sensitive services become findings. → Task 4 test.
- An out-of-scope resolved IP (or a CIDR not in scope) must never be passed to nmap. → Task 4/5 test (assert argv excludes it).
- nmap absent → graceful skip, not a crash or error. → Task 4 test.
- A takeover check must flag ONLY on a matched unclaimed-service signature, never on a live/claimed site or a non-provider CNAME. → Task 2 test.
- The CT source must be OFF by default and never called unless the flag is set (no domain leak to crt.sh otherwise). → Task 3 test.

---

## Task 1: DNS resolution + wildcard-aware active brute

**Files:** Create `internal/netscan/dns.go`, `internal/netscan/dns_test.go`, `internal/netscan/wordlist.txt` (+ `//go:embed`)

**Interfaces:**
- `type Resolver interface { LookupHost(ctx, host) ([]string, error); LookupCNAME(ctx, host) (string, error); LookupNS(ctx, host) ([]string, error); LookupMX(ctx, host) ([]string, error); LookupTXT(ctx, host) ([]string, error) }`
- `type NetResolver struct{ *net.Resolver }` implementing it (production). A `FakeResolver` (maps host→answers) lives beside it for tests in this and later packages.
- `type DNSResult struct { Records map[string][]string; Subdomains []Subdomain; WildcardDetected bool }`, `type Subdomain struct { Name string; IPs []string; CNAME string }`
- `func DNSEnumerate(ctx context.Context, r Resolver, host string, words []string) (DNSResult, error)`:
  1. **Direct-record pass:** resolve `host` A/AAAA (LookupHost), CNAME, NS, MX, TXT into `Records`. Seed the candidate set with any in-zone names observed (e.g. a CNAME target ending in `host`).
  2. **Wildcard detection:** LookupHost 3 random `<rand>.host` labels; the union of IPs that resolve is the wildcard set; `WildcardDetected = len(set)>0`.
  3. **Brute:** for each `word`, LookupHost `<word>.host`; keep it as a `Subdomain` only if it resolves AND (`!WildcardDetected` OR its IP set ⊄ the wildcard set OR its CNAME differs). Capture its IPs + CNAME.
- `//go:embed wordlist.txt` → `defaultWordlist []string` (builder fills ~150–300 common labels: www, api, dev, staging, admin, mail, vpn, …); export `func DefaultWordlist() []string`.

- [ ] Step 1: failing tests — `TestDNSEnumerate_FiltersWildcard` (fake: random labels + `junk.host` all resolve to W; `api.host`→distinct IP → only `api` kept, WildcardDetected true); `TestDNSEnumerate_NoWildcardKeepsResolving` (no wildcard; `www`/`api` resolve, `nope` NXDOMAIN → 2 subdomains); `TestDNSEnumerate_CollectsRecords` (CNAME/NS/MX/TXT populated); `TestDNSEnumerate_CNAMESeedsCandidate`.
- [ ] Step 2: run, verify fail. Step 3: implement. Step 4: `go vet ./...`. Step 5: commit `feat: wildcard-aware DNS enumeration`.

---

## Task 2: Subdomain-takeover check

**Files:** Create `internal/netscan/takeover.go`, `internal/netscan/takeover_test.go`

**Interfaces:**
- Consumes `*httpengine.Engine` (`DoAnonymous`), `finding`.
- `type takeoverSig struct { provider string; cnameMatch *regexp.Regexp; bodyMatch *regexp.Regexp }` — a table of starters: S3 (`\.s3[.-].*amazonaws\.com` / `NoSuchBucket`), GitHub Pages (`\.github\.io` / `There isn't a GitHub Pages site here`), Heroku (`\.herokudns\.com|herokuapp\.com` / `No such app`), plus a few more (Fastly, Shopify, Surge) — builder extends.
- `func CheckTakeover(eng *httpengine.Engine, sub netscan.Subdomain) (*finding.Finding, error)`:
  - Return nil unless `sub.CNAME` matches a signature's `cnameMatch`.
  - Fetch `http(s)://sub.Name` via the engine; if the response body matches that signature's `bodyMatch`, return a `class:"subdomain-takeover"`, severity high finding (`Endpoint=sub.Name`, Consequence/Remediation filled, Evidence = the CNAME note + the matched response). Else nil. Surface engine errors (ErrBlocked/ErrBudget).

- [ ] Step 1: failing tests (httptest apps) — `TestCheckTakeover_FlagsUnclaimedS3` (CNAME to s3 target + body `NoSuchBucket` → finding); `TestCheckTakeover_NoFindingOnClaimedSite` (same CNAME, normal 200 body → nil); `TestCheckTakeover_NoFindingForNonProviderCNAME` (CNAME to `internal.corp` → nil, no fetch); `TestCheckTakeover_PropagatesEngineError`.
- [ ] Step 2–5: implement; commit `feat: subdomain-takeover detection`.

---

## Task 3: Passive CT source (opt-in)

**Files:** Create `internal/netscan/ct.go`, `internal/netscan/ct_test.go`

**Interfaces:**
- `type HTTPDoer interface { Do(*http.Request) (*http.Response, error) }` (so tests stub crt.sh; production passes `http.DefaultClient` with a timeout).
- `func CTSubdomains(ctx context.Context, doer HTTPDoer, domain string) ([]string, error)` — GET `https://crt.sh/?q=%25.<domain>&output=json`, parse the JSON array, extract `name_value` (split multi-line, strip `*.`), dedup, return names under `domain`. Never called by the agent unless the CT flag is set (gating lives in the agent tool, Task 6). A non-200 / parse error returns `(nil, err)` — the caller treats CT as best-effort.

- [ ] Step 1: failing tests — `TestCTSubdomains_ParsesNameValues` (stub doer returns canned crt.sh JSON with `*.x`, `a.x\nb.x` → deduped {a.x,b.x,x}); `TestCTSubdomains_HandlesHTTPError` (stub 500 → err, no panic); `TestCTSubdomains_FiltersOtherDomains`.
- [ ] Step 2–5: implement; commit `feat: opt-in certificate-transparency subdomain source`.

---

## Task 4: nmap port/service scan + edge-aware findings

**Files:** Create `internal/netscan/ports.go`, `internal/netscan/ports_test.go`

**Interfaces:**
- Consumes `toolexec.Runner`, `*policy.Engine`, `finding`.
- `type ScanOpts struct { FullTCP bool; UDP bool }` (default both false → top-ports TCP + the sensitive-port list).
- `func PortScan(ctx context.Context, r toolexec.Runner, pol *policy.Engine, ips []string, opts ScanOpts) (findings []finding.Finding, skipped bool, err error)`:
  1. If `!r.Available("nmap")` → skipped. Filter `ips` to those `pol.CheckIP(ip)` allows (Task 5); if none → skipped.
  2. Invoke nmap: base args `-sT -sV -n -oX - --max-rate 100 -T3`, ports = `--top-ports 1000` plus the sensitive TCP list (or `-p-` when `opts.FullTCP`); add `-sU -p <curated UDP set>` when `opts.UDP` (note: `-sU` needs privilege — if unprivileged, degrade/skip the UDP portion, don't fail). Pass only the in-scope IPs.
  3. Parse the `-oX` XML (`encoding/xml`) to `{ip, port, proto, state=open, service, product, version}`.
  4. **Edge detection:** a host with `> edgePortThreshold` (=20) open ports is `edgeFronted`.
  5. **Findings:** emit a `class:"exposed-service"`, severity by table, finding ONLY when an open port's service/product matches the **sensitiveServices** table (mysql/postgresql/redis/mongodb/elasticsearch/memcached/couchdb; kube-apiserver:6443/kubelet:10250/etcd:2379; docker:2375-2376; and admin/management where fingerprinted). Endpoint = `ip:port`, Evidence = the nmap service detail. A bare/unknown-service open port is NEVER a finding; on an `edgeFronted` host the non-sensitive opens are omitted (informational only). Malformed XML → skip, no crash; non-zero nmap exit with parseable XML still parsed.

- [ ] Step 1: failing tests (FakeRunner, canned nmap XML) — `TestPortScan_FlagsSensitiveService` (XML with postgres on 5432 → 1 exposed-service finding); `TestPortScan_BareOpenPortNotFlagged` (open 8080 unknown service → 0 findings); `TestPortScan_EdgeHostDowngradesNonSensitive` (25 open ports incl. one redis → only the redis finding); `TestPortScan_SkipsWhenNmapAbsent`; `TestPortScan_RefusesOutOfScopeIP` (pol allows ipA not ipB → argv has ipA not ipB); `TestPortScan_MalformedXMLIgnored`; `TestPortScan_UDPFlagsWhenRequested` (opts.UDP → argv contains `-sU`).
- [ ] Step 2–5: implement; commit `feat: edge-aware nmap service scan`.

---

## Task 5: IP/CIDR scope matching + resolve-to-in-scope-IPs

**Files:** Modify `internal/policy/policy.go`, `internal/policy/policy_test.go`; create `internal/netscan/resolve.go`, `internal/netscan/resolve_test.go`

**Interfaces:**
- Policy: add `func (e *Engine) CheckIP(ip string) bool` — true when `ip` parses and is covered by scope: it is the resolution of an in-scope host OR falls inside an in-scope CIDR entry. Add CIDR scope support — extend the scope config parse so include/exclude entries that are CIDRs (`net/netip` `ParsePrefix`) are matched against the IP; non-CIDR host entries don't match a bare IP. (Confirm the existing `config.Scope` shape; add a CIDR list field if one isn't already derivable.)
- netscan: `func ResolveInScopeIPs(ctx context.Context, r Resolver, pol *policy.Engine, hosts []string) []string` — resolve each host, keep each IP where `pol.CheckIP(ip)`, dedup. Used by the `scan_ports` tool to turn in-scope hostnames/subdomains into the IP list for Task 4.

- [ ] Step 1: failing tests — `TestCheckIP_InScopeCIDR` (IP inside an in-scope `10.0.0.0/24` → true; outside → false); `TestCheckIP_ExcludedCIDR`; `TestCheckIP_RejectsBareIPWhenOnlyHostScope` (host-only scope, random IP → false); `TestResolveInScopeIPs_DropsOutOfScope` (fake resolver: hostA→in-scope IP, hostB→out-of-scope IP → only the in-scope IP).
- [ ] Step 2–5: implement; commit `feat: IP/CIDR scope matching for network scanning`.

---

## Task 6: Agent tools `enumerate_dns` + `scan_ports` + wiring

**Files:** Modify `internal/agent/agent.go` (New + Agent struct), `internal/agent/tools.go` (toolDefs + dispatch), `internal/agent/agent_test.go`, `internal/config/config.go`, `cmd/aipentest/run.go`

**Interfaces:**
- `config`: add network options — `EnableCT bool` (`yaml:"enable_ct"`), `FullPortScan bool`, `UDPScan bool` (under a `network:` block or flat — builder's call), plus allow CIDR entries in the existing scope config (Task 5).
- `agent.New(...)`: add `resolver netscan.Resolver` (nil → `netscan.NewNetResolver()`), `ctDoer netscan.HTTPDoer` (nil → a default `http.Client` with timeout), and the network opts; store on the Agent. (The Agent already carries `pol`, `targets`, `runner`.) Update run.go + the test helper.
- `enumerate_dns` tool (no args): for each in-scope hostname in `a.targets`, run `netscan.DNSEnumerate` (+ `CTSubdomains` when `EnableCT`), then `CheckTakeover` on each discovered subdomain; add takeover findings to the store native-verified; return a compact summary to the model (records, subdomains with IPs, wildcardDetected, takeover findings count — NO raw secrets; these carry none).
- `scan_ports` tool (no args): `ips := netscan.ResolveInScopeIPs(ctx, a.resolver, a.pol, hostsFromDNSOrTargets)`; `findings, skipped, _ := netscan.PortScan(ctx, a.runner, a.pol, ips, ScanOpts{FullTCP:a.fullPortScan, UDP:a.udpScan})`; add findings native-verified; return a compact summary (services found, edge-fronted?, finding count). Register both in `toolDefs` with clear descriptions; extend the `record_finding` class list (Task 3 of hardening) with `subdomain-takeover` and `exposed-service`.

- [ ] Step 1: failing tests (FakeProvider + FakeResolver + FakeRunner injected via New) — `TestRun_EnumerateDNSRecordsTakeover` (fake resolver with a dangling-CNAME sub + httptest-less stub → takeover finding in store, verified); `TestRun_ScanPortsRecordsSensitiveService` (fake resolver → in-scope IP, FakeRunner canned nmap XML with redis → exposed-service finding verified); `TestRun_NetworkToolsSkipGracefully` (nmap absent / CT off → skipped summaries, no crash); keep ALL existing agent tests green (the `New` signature change ripples — update every caller incl. run.go + helper).
- [ ] Step 2–5: implement; commit `feat: enumerate_dns and scan_ports agent tools`.

---

## Notes
- The `New` signature change (Task 6) is the main integration risk — update all callers and the e2e test.
- Confirm exact nmap flags + XML element/attr names against the installed nmap during Task 4 (tests use canned XML).
- Wordlist, sensitive-service table, and takeover-signature table are starter sets meant to be extended; keep each in one place.
- Deferred to a later pass: passive-DNS beyond CT, IPv6-primary scanning, UDP when unprivileged (currently degrades).
