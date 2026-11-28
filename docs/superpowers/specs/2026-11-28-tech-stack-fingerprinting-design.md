# Tech-Stack Fingerprinting & Targeted Patterns — Design

**Status:** Proposed (brainstorming output; awaiting approval before planning)
**Date:** 2026-11-28
**Project:** A standalone capability. Order relative to Project 2 (browser-recon) to be decided with the operator — both are designed; this one directly lifts the ceiling the live pipeline test just hit.
**Builds on:** `internal/recon` (the signals it already fetches), `internal/checks/nuclei.go` (the untargeted nuclei run), the phased pipeline's **discover** phase and `plan.Item` model (Project 1), `internal/httpengine`/`internal/policy` (scope/budget), `internal/finding`.

## Intent & Why

The tool currently runs the same checks and the full non-excluded nuclei template set against every target, regardless of what the target is built with. That wastes work and generates noise: a Go API gets WordPress templates thrown at it; a Spring app never gets its actuator probed. Real pentesters fingerprint first — server, backend language, frontend framework, CMS — then apply only the patterns that fit.

The live pipeline test made the payoff concrete in two ways: the 9B driver spent ~1M tokens and hit its iteration cap partly flailing without stack context, and nuclei (when run) has thousands of templates with no targeting. Fingerprinting first does two things: **cuts workload** (skip irrelevant templates/checks) and **raises signal** (apply framework-specific patterns that generic checks miss).

This capability produces a `TechProfile` in the **discover** phase and drives two consumers: it narrows the nuclei/CVE template set to the detected stack, and it both steers the discover model and fires our own stack-specific checks (Django `DEBUG`, Spring actuator, PHP LFI, exposed `.git`/`.env`, etc.) as proposed plan items.

## Goals

- In the discover phase, build a `TechProfile{server, backend_langs, frameworks, cms, js_libs, confidence}` from fingerprint signals, written to the workspace and surfaced to the model.
- **Detection = A + B.** (A) Our own curated **signature tables** matched against signals recon already fetches — response headers, `Set-Cookie` names, `<meta generator>`, JS bundle paths, favicon hash — plus a small curated set of **light active GET probes**. (B) When `nuclei` is present, enrich the profile with nuclei's **tech-detection templates** (`-tags tech`); A is the always-on baseline, B adds breadth.
- **Consumer 1 — targeted CVE/nuclei run:** a deterministic `tech → nuclei-tags` map filters the nuclei pass to relevant templates (the workload win). Falls back to the current untargeted run only if no tech is detected.
- **Consumer 2 — stack-specific checks + model steering:** the `TechProfile` is surfaced to the discover model so it proposes stack-appropriate tests, and a `tech → stack-check` table produces stack-specific checks as proposed `plan.Item`s (approved and run in execute like any other).
- **SQLite knowledge base (`patterns.db`):** the signature tables and the `tech → nuclei-tags` / `tech → stack-check` maps live in SQLite, not Go source, so they grow to thousands of rows and update independently of code.
- **SQLite engagement history (`history.db`):** at the `report` step, append the engagement + its `TechProfile` + findings to a durable cross-run history DB, enabling queries across engagements — **without** moving live run-state off the workspace JSON.
- Fits the existing spine: non-destructive, scope-gated, budget-counted, offline-deterministic tests, graceful degradation when nuclei is absent.

## Non-Goals (v1)

- **Replacing the pipeline's live run-state persistence.** The running engagement stays on Project 1's atomic workspace JSON (`state/surface/plan/results`); SQLite is additive (knowledge base + history). (Operator-confirmed.)
- **An exhaustive Wappalyzer-grade signature set.** v1 ships a solid curated starter set in `patterns.db`, structured to extend; completeness grows over time.
- **A full local CVE database / version-to-CVE correlation.** The `tech → nuclei-tags` map is the CVE-targeting mechanism in v1; a `cve_index` table is a later add.
- **Aggressive active fingerprinting.** Probing is passive-first plus a small, bounded, scope-gated set of light GET probes — no brute, no intrusive requests.
- **Exploitation of anything detected** (unchanged product guarantee).

## Anti-Goals (failure even if it "works")

- A fingerprint **false positive that narrows nuclei/checks wrongly**, causing a real vuln class to be skipped — detection must fail **open for coverage**: when unsure, do NOT suppress a template set (under-targeting beats missing a bug).
- A probe sent to an **out-of-scope host**, or a non-idempotent/active probe (the probes are scope-gated GETs only).
- Secrets or client-identifying data written to `history.db` unredacted, or the DB placed somewhere it leaks across engagements it shouldn't.
- A new **cgo build dependency** (keep builds hermetic — pure-Go driver only).
- `patterns.db` shipped as an opaque binary that can't be code-reviewed (signatures must be diffable).

## Constraints

- **Driver: `modernc.org/sqlite` (pure Go, cgo-free).** No C toolchain; hermetic, cross-platform builds. Not `mattn/go-sqlite3`.
- **Knowledge base is seeded from committed, diffable source.** The signatures/maps live in a `go:embed`'d `.sql` (or structured text) seed, reviewed in git; `patterns.db` is built from it on first run (or an in-repo build step). A binary `.db` is never the source of truth.
- **Detection fails open for coverage:** targeting only ever *narrows* when confidence is adequate; low/zero confidence falls back to the broad run. A wrong fingerprint must not hide a vulnerability.
- **Probes are passive-first + bounded active GETs**, every one checked against `policy.Engine` and counted against the engagement budget; non-idempotent probes are never sent.
- **Redaction parity for history:** anything written to `history.db` follows the same masking as findings/evidence today; raw secret values are never stored in the cross-run history.
- **Offline-deterministic tests:** SQLite on `:memory:` seeded from the embedded data; a `FakeRunner` for nuclei tech-detect; signals from `httptest`. No network, no fixture `.db` files.
- **Graceful degradation:** nuclei absent → A-only detection; `history.db` unwritable → warn, don't fail the run.

## Approaches Considered (detection engine)

- **A — own curated signature tables (chosen, baseline).** Match recon's already-fetched signals + light probes against SQLite-backed tables. No new dependency, offline-testable, works without nuclei, we own the signal. Cost: we maintain the tables; less exhaustive than Wappalyzer.
- **B — reuse nuclei tech-detection templates (chosen, enrichment).** Run `-tags tech`, parse detected technologies, merge into the profile. Broad data, little maintenance. Cost: needs nuclei present; coupling. Used as enrichment on top of A, never the sole source.
- **A + B (chosen):** A is always-on and testable; B adds breadth when nuclei exists. Operator-selected.
- **C — external fingerprinter (whatweb/Wappalyzer) (rejected):** a Ruby/Node dependency against the Go + curated-table grain; another tool to install and stub.

## How It Works (decided)

New package `internal/techfp` (profile type + signature matching + the SQLite knowledge-base access), consumed by the discover phase.

1. **Signal capture (recon):** recon is extended to retain the fingerprint signals it already fetches but currently discards — response headers, `Set-Cookie` names, `<meta name=generator>`, script `src` paths, and a favicon hash — into the `Surface` (or a sibling structure). No new requests for the passive signals.
2. **Light active probes:** a small curated, scope-gated GET set (`/favicon.ico`, and a handful of framework-telltale paths) through the httpengine, bounded and budget-counted.
3. **Detection (A):** `Detect(signals) → TechProfile` matches signals against `patterns.db` `tech_signatures`, accumulating per-tech confidence.
4. **Detection (B):** when `nuclei` is available, run its tech-detection templates via the `toolexec.Runner`, parse the detected technologies, merge into the profile (raising confidence / adding techs).
5. **Consumer 1 (nuclei targeting):** `RunNuclei` gains a `TechProfile` input; it maps detected techs → nuclei tags via `patterns.db` `tech_nuclei_tags` and runs the targeted set. Empty/low-confidence profile → the current broad run (fail open).
6. **Consumer 2 (stack checks + steering):** `patterns.db` `tech_checks` yields stack-specific checks for the detected techs, emitted as proposed `plan.Item`s; the `TechProfile` summary is included in what the discover model sees so its own proposals are stack-aware.
7. **History (`history.db`):** at `report`, append `engagements` + `tech_profiles` + `findings` (redacted) for cross-run queries.

### Knowledge base schema (`patterns.db`)
```
tech_signatures(id, tech, category, source, match_type, match_value, confidence)
tech_nuclei_tags(tech, nuclei_tag)
tech_checks(tech, check_id, description)
-- cve_index(...)  -- later
```
### History schema (`history.db`)
```
engagements(id, name, target, started_at, outcome)
tech_profiles(engagement_id, server, backend_langs, frameworks, cms, js_libs, confidence)
findings(engagement_id, class, severity, endpoint, verification, active, title, ...)
```

## Resolved during builder check

- **Narrowing excludes only confidently-ruled-out peer stacks; fail OPEN (REVISED after Task 5 exposed a flaw).** nuclei's `-tags` is an INCLUDE filter and its default run already runs every template — so "always run the full baseline and ADD `-tags`" is redundant (re-scans what already ran) and delivers no workload reduction. Instead Consumer 1 narrows via **`-exclude-tags`**: a tech detected at adequate confidence that belongs to a mutually-exclusive group (CMS: wordpress/drupal/joomla/magento…; backend-language: php/java/dotnet/ruby/python/nodejs/go) causes the OTHER members of that group to be excluded (confident WordPress ⇒ `-exclude-tags drupal,joomla,magento`; confident PHP ⇒ exclude java/dotnet/ruby). Agnostic templates and the detected stack ALWAYS run; a tech that was NOT confidently excluded is never skipped. A wrong/low-confidence fingerprint, nil KB, or nil profile ⇒ the full untargeted run (fail open). This is coverage-safe (only mutually-exclusive peers of a confident detection are skipped) and delivers real workload reduction. Operator decision (chose "narrow on confident fingerprint" over keeping the full run).
- **`TechProfile` is per-host, aggregated per engagement.** A multi-target engagement (a PHP/WordPress site + a Go API) has no single stack. Detection keys signals by host; `techfp` produces one profile per in-scope host; nuclei targeting is per-host; a stack-check `plan.Item`'s `Target` is the specific host's endpoint; `history.db.tech_profiles` has one row per (engagement, host).
- **Detection B gets its own non-destructive, GET-only tech-detect path, not behind nuclei's POST gate.** `RunNuclei` today refuses on read-only engagements (it is treated as mutating). The `-tags tech` detection pass is read-only, so it runs through a separate invocation that is NOT POST-gated — read-only engagements still get B enrichment. It stays scope-gated and budget-counted.
- **Stack-specific checks are NATIVE-verified execute-phase checks (operator decision — credibility).** Each `check_id` is a real deterministic check (like the existing `test_*` checks) that runs in execute, is hard-gated against its approved `plan.Item`, and registers a native candidate so its finding is `Unverified=false` — NOT a plain model GET that would land unverified. This requires: `plan.Item` gains a `CheckID`/probe identifier (so two stack checks sharing class+target don't collapse in `Merge`/`Matches`), a small stack-check framework behind a `class → check` mapping, and handling so the new check classes flow through `approve`/`Classify`/the `ModelVerifier` correctly. The lighter "approval-ticket + model GET" alternative was rejected: it weakens the native-verified credibility guarantee the product protects everywhere.
- **`history.db` is a single local, operator-owned store; secret VALUES masked, operator's own target/endpoint metadata retained.** The anti-goal's "client-identifying data" concern is about not transmitting data to third parties and not leaking across the boundary it shouldn't — not about the operator's own local records. `history.db` lives on the operator's machine, is never transmitted, and legitimately holds the operator's own engagement targets/endpoints (their data). Secret *values* are masked before any row is written (same rule as findings today); raw secrets never enter it.

## What's Left to the Builder

- The starter contents of `tech_signatures` / `tech_nuclei_tags` / `tech_checks` (a curated set across the common stacks; structured to extend).
- The curated light-active-probe path list and the favicon-hash → tech mapping.
- The confidence model and the threshold at which targeting is allowed to narrow (vs. fail open).
- The exact stack-specific check implementations behind the `tech_checks` `check_id`s (v1 starter: Spring actuator, Django `DEBUG`, PHP LFI param, exposed `/.git/`, `/.env`).
- Where `patterns.db` and `history.db` live on disk and how `patterns.db` is (re)built from the embedded seed; the seed format.
- The precise nuclei tech-detect parse and the merge/confidence rules between A and B.

## Rollout

A project of ~6–7 tasks after its plan, via subagent-driven-development:
1. SQLite access layer (`modernc.org/sqlite`) + embedded seed → `patterns.db` build + `:memory:` test harness.
2. `techfp` profile type + signature matching (A) against the knowledge base.
3. recon signal capture (headers/cookies/meta/JS/favicon) + light active probes.
4. nuclei tech-detect enrichment (B) + A/B merge.
5. Consumer 1: `TechProfile → nuclei-tags` targeting in `RunNuclei` (fail-open fallback).
6. Consumer 2: `plan.Item` gains a `CheckID`; a native stack-check framework (`class → check`, gated + native-verified in execute); `tech_checks → plan.Item` proposals + profile surfaced to the discover model; the starter stack-specific checks. (Larger than it reads — see the native-verified resolution.)
7. `history.db` append at report + hardening/whole-branch pass (fail-open audit, redaction-to-history audit, degradation).
