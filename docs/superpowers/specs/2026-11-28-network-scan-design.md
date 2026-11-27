# Network / Infrastructure Scan Capability — Design

**Status:** Proposed (brainstorming output; awaiting approval before planning)
**Date:** 2026-11-28
**Builds on:** the external-tool orchestration spine (`internal/toolexec`, nuclei/gitleaks/trufflehog pattern), the policy engine, the httpengine, and the finding/agent/report pipeline.

## Intent & Why

The agent currently tests the web application (access control, injection, XSS, secrets) and known CVEs/misconfigs. It has no view of the **network/infrastructure attack surface** underneath a target. A client hands us a web hostname; real exposure often lives one layer down — forgotten subdomains, a database port left open to the internet, a dangling CNAME pointing at an unclaimed cloud bucket.

This capability adds that layer, driven **from a web hostname** (not raw IP ranges). Its defining requirement is **noise adaptation**: modern deployments (k8s, edge load balancers, wildcard DNS) produce enormous false-positive volume for naive scanners — every random subdomain "resolves," every backend port "looks open." A report full of phantom findings destroys credibility with the client. So the capability must adapt to both bare-metal hosts and edge-fronted ones, and surface only what is real.

## Goals

- From an in-scope hostname: resolve DNS (A/AAAA/CNAME), discover subdomains, detect subdomain-takeover, and port/service-scan the resolved in-scope IPs.
- **Wildcard-aware DNS:** detect wildcard DNS and filter phantom subdomains out of the results, so only genuinely distinct hosts are reported.
- **Edge/k8s-aware ports:** a bare open port is NEVER a finding; a port finding requires the service *fingerprint* to confirm a genuinely sensitive service (database, orchestration, admin/management). A host showing the mass-open edge signature downgrades its non-sensitive ports to informational.
- **Subdomain-takeover** as a flagged, high-signal finding (dangling CNAME → matched unclaimed-service signature).
- **Passive subdomain discovery (CT logs) as an opt-in source** — certificate-transparency (crt.sh) queried only when an engagement flag enables it (default off, since it reveals the client domain to a third party); active brute stays the always-on baseline.
- **UDP scanning for a curated sensitive set** (SNMP 161, DNS 53, NTP 123, memcached 11211, …) and **full-TCP-range scanning as a config option** (default stays top-ports + the sensitive list for speed/noise).
- **Raw IP/CIDR as an additional scope input**, gated by the policy engine — the operator must explicitly place the range in scope; it is scanned under the same credibility/edge rules as resolved IPs.
- Fits the existing spine: nmap orchestrated via `toolexec.Runner` with graceful degradation, findings native-verified, offline deterministic tests, scope/authorization enforced, no secret leakage to third parties.

## Non-Goals (v1)

- **Exploitation of any kind** — no destructive or weaponized actions: no claiming a takeover, no service login/bruteforce, no data extraction, no nmap NSE exploit scripts. The tool detects and *safely proves*; it never exploits. (Confirmed scope decision — preserves the product's non-destructive, point-and-walk-away guarantee.)
- masscan.
- IPv6-primary scanning (AAAA is parsed; IPv4 is the primary scan target).
- Authenticated network checks.

## Anti-Goals (failure even if it "works")

- Reporting phantom wildcard subdomains as findings.
- Reporting every edge/LB open port as a vulnerability.
- Scanning any IP that is neither an in-scope resolved host's address nor an operator-supplied in-scope CIDR.
- Any destructive or state-changing action on the target.
- Sending the client's domain to a third-party service **without the operator explicitly enabling** the CT source.

## Constraints

- **Authorization by resolution:** port scanning targets ONLY the IPs that in-scope hostnames/subdomains resolve to. Each resolved IP and each discovered host is checked against the policy engine; out-of-scope ones are skipped. Never an operator-supplied raw IP range in v1.
- **Invasive-but-read-only:** port scanning is louder than web testing but does not modify data, so it is permitted under read-only engagements (unlike nuclei). The binding guardrail is **scope**, plus rate limiting and non-aggressive flags.
- **nmap flags:** TCP connect scan `-sT` (works unprivileged, no root), service/version detection `-sV`, `-n` (we already resolved — no nmap DNS), a bounded port set (a curated sensitive-port list + `--top-ports` for breadth), rate control (`--max-rate` / `-T2`/`-T3`), XML output (`-oX -`) for robust parsing. **No** `-A`, **no** `--script`/NSE, **no** `-sU`. Graceful skip (no error) if nmap is absent.
- **DNS:** Go stdlib `net.Resolver` behind an injectable interface (tests use a fake resolver — no real DNS). Built-in subdomain wordlist embedded via `go:embed`.
- **Takeover credibility:** a takeover finding requires BOTH a dangling/unclaimed-CNAME pattern AND a matched body signature, and the confirming HTTP fetch goes **through the httpengine** (scope/budget/evidence/redaction all apply) — the check builds no HTTP client of its own.
- **Offline deterministic tests:** fake `Resolver` for DNS/wildcard/takeover-CNAME; stubbed `toolexec.Runner` returning canned nmap XML for ports; `httptest` for takeover body fingerprints. No network in any test.

## Approaches Considered

**Port scanning engine**
- **nmap (chosen).** Its `-sV` service/version fingerprinting is exactly the signal the edge/k8s adaptation needs — it tells a real Postgres from an LB that merely answers on 5432. Already matches the orchestration spine.
- Go-native TCP dialer (rejected): can tell open/closed but cannot fingerprint the service, so it cannot distinguish edge noise from real exposure — it would defeat the core requirement.
- masscan (rejected): fast but no service detection, louder, overkill at single-host scale.

**Subdomain discovery**
- **Active brute via stdlib resolver + built-in wordlist (chosen).** No dependencies, no third-party calls, fully offline-testable, never leaks the client domain. Limitation: misses subdomains not in the wordlist.
- Passive (CT logs / passive-DNS / subfinder) (rejected for v1): broader coverage but third-party network calls, possible API keys, not offline-testable, leaks the domain. A clean later add.
- Both (rejected for v1): best coverage, but inherits the passive caveats.

**DNS resolution**
- **stdlib `net.Resolver` behind an interface (chosen).** Enough for resolution, wildcard detection, and brute; trivially fakeable in tests.
- Orchestrate dnsx/massdns (rejected): extra dependency with no benefit at this scale.

## How It Works (decided)

New package `internal/netscan` (DNS logic + port parsing + the fingerprint tables), consumed by two new agent tools, wired like `run_nuclei`/`scan_source_secrets`.

1. **DNS enumeration** — `DNSEnumerate(ctx, r Resolver, host string, words []string) (Result, error)`:
   - **Direct-record pass first (privacy-safe):** resolve the apex host's A/AAAA and its **CNAME chain**, plus the zone's informative records (NS, MX, TXT) via the resolver. This is direct resolution of the target's own records against its authoritative DNS — NOT a third-party aggregator query — so it carries none of the passive-CT/API privacy concerns, and it is the cheap first source of real infrastructure signal (CNAME targets, mail/txt hints) and directly feeds the takeover check in step 2. Any subdomain/host names observed in this pass (e.g. CNAME targets within the in-scope zone) seed the candidate set before brute.
   - **Wildcard detection:** resolve K (≈3) random non-existent labels under `host`; if they resolve, record the union of their IPs as the *wildcard answer set*.
   - **Brute:** resolve `<word>.host` for each word (merged with the names seeded from the direct-record pass); keep a subdomain only if it resolves AND (no wildcard detected OR its IP set is not a subset of the wildcard set / its CNAME differs) — this is the wildcard filter.
   - Return records (A/AAAA/CNAME/NS/MX/TXT), the kept subdomains (each with its IPs/CNAME), and `wildcardDetected`.
2. **Subdomain-takeover** — for each resolved name whose CNAME points to an external provider target matching a dangling pattern, fetch the name over HTTP **via the httpengine** and match the response against an unclaimed-service signature table (e.g. S3 `NoSuchBucket`, GitHub Pages "There isn't a GitHub Pages site here", Heroku "No such app", etc.). A match → `class:"subdomain-takeover"`, severity high, evidence = the CNAME + the matched response.
3. **Port/service scan** — `PortScan(ctx, runner toolexec.Runner, pol *policy.Engine, ips []string) (Result, error)`:
   - Skip (no error) if nmap is absent or no in-scope IP remains after policy filtering.
   - Run nmap with the constrained flags above against the in-scope IPs; parse the XML to `{ip, port, state, service, product, version}`.
   - **Edge detection:** if a host exposes more than an edge threshold of open ports (≈20), mark it edge-fronted.
   - **Finding rule (credibility + edge adaptation):** emit an `exposed-service` finding ONLY when a port's `-sV` fingerprint confirms a **sensitive service** from a curated table (databases: mysql/postgres/redis/mongodb/elasticsearch/memcached/couchdb; orchestration: kube-apiserver 6443/kubelet 10250/etcd 2379; container: docker 2375-2376; management/admin where fingerprinted). A bare open port with no/unknown service is never a finding. On an edge-fronted host, non-sensitive ports are recorded as informational surface, not findings.
4. **Agent tools** — `enumerate_dns` (runs DNS + takeover from the in-scope hostname) and `scan_ports` (resolves + nmap scans the in-scope IPs), both adding native-verified findings and returning compact summaries to the model. The Agent gains an injectable `Resolver` (defaulting to the real stdlib one) alongside the existing `runner`/`pol`/`targets`.

## What's Left to the Builder

- The curated subdomain **wordlist** contents (starter ~150–300 common labels; embedded).
- Exact nmap flag string confirmed against the installed nmap version (XML field names for the parser).
- The **sensitive-service table** and the **takeover-signature table** (starter sets above; structured so they're easy to extend).
- The **edge threshold** value and the **K** random-label count for wildcard detection (starting points above; tunable consts).

## Rollout

Sized as a project (4–5 tasks): (1) DNS resolve + wildcard-aware brute; (2) subdomain-takeover check; (3) nmap port scan + edge-aware sensitive-service findings; (4) agent-tool wiring + Resolver threading; (5) a small hardening/whole-branch pass. Executed via subagent-driven-development after the plan, on branch `feat/network-scan`, after the in-flight hardening pass merges.
