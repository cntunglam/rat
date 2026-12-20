// Package plan models the proposed-test plan that discover emits and
// approve/execute act on. It is a low-level package and must not import agent.
package plan

import (
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"strings"
)

// Status is the lifecycle state of a plan item.
type Status string

const (
	StatusProposed Status = "proposed"
	StatusApproved Status = "approved"
	StatusRejected Status = "rejected"
	StatusExecuted Status = "executed"
)

// Item is one proposed test: a vulnerability class against a target (and
// optionally a single parameter).
type Item struct {
	ID        string `json:"id"`
	Class     string `json:"class"`
	Target    string `json:"target"`
	Param     string `json:"param,omitempty"`
	Rationale string `json:"rationale,omitempty"`
	Mutating  bool   `json:"mutating"`
	Status    Status `json:"status"`
	ResultID  string `json:"result_id,omitempty"`
	// CheckID names the native stack check this item authorises (Consumer 2).
	// Empty for every ordinary (non-stack) item, which therefore behaves exactly
	// as before. Two stack checks that share class+target but differ by CheckID
	// are distinct items: one's approval never gates the other.
	CheckID string `json:"check_id,omitempty"`
	// AccountID is the identity the check must act as ("" = anonymous). The
	// deterministic injection sweep sets it to the primary account for an
	// endpoint it OBSERVED answering 401 to an anonymous request, so the planned
	// probe reaches the authenticated surface; every other proposal leaves it
	// empty, which keeps the historical anonymous behavior byte-identical.
	AccountID string `json:"account_id,omitempty"`
}

// readClasses are the classes whose checks are read-only when issued with a
// safe method. Anything outside this set is treated as mutating.
var readClasses = map[string]bool{
	"broken-access-control": true,
	"sql-injection":         true,
	"reflected-xss":         true,
	// "ssti": the SSTI active check injects two arithmetic canaries into a query
	// parameter and only READS whether the product was evaluated; it is
	// non-destructive and GET-only, so an ssti proposal is accepted by
	// `approve --all-safe` and the default-safe model gate.
	"ssti": true,
	// "open-redirect": the open-redirect active check injects an off-scope marker
	// URL into a query parameter and only READS whether the 3xx Location points at
	// it (the engine never follows the off-scope target); it is non-destructive and
	// GET-only, so an open-redirect proposal is accepted by `approve --all-safe`
	// and the default-safe model gate.
	"open-redirect": true,
	// "crlf": the CRLF / HTTP-response-splitting active check appends a CRLF and a
	// unique marker header to a query parameter and only READS whether the server
	// split it into a real response header; it is non-destructive and GET-only, so
	// a crlf proposal is accepted by `approve --all-safe` and the default-safe
	// model gate.
	"crlf": true,
	// "nosql-injection": the NoSQL operator-injection active check rewrites a query
	// parameter into a Mongo-style operator object (param[$ne]=orig) and only READS
	// whether the response stably changes (a bypassed filter); it is non-destructive
	// and GET-only, so a nosql-injection proposal is accepted by `approve --all-safe`
	// and the default-safe model gate.
	"nosql-injection":        true,
	"missing-authentication": true,
	"exposed-secret":         true,
	"exposed-service":        true,
	"cve":                    true,
	"misconfig":              true,
	// "form": a form is read-safe only at GET; POST/other methods are
	// classified mutating by method in Classify.
	"form": true,
	// "dom-xss": a DOM-XSS check injects a uniquely-marked, non-destructive
	// marker payload and only READS whether it executed in a sink; it mutates
	// nothing, so a dom-xss proposal is accepted by `approve --all-safe` and the
	// default-safe model gate.
	"dom-xss": true,
	// "session-fixation": logs in with the engagement's own account and only
	// COMPARES the pre- and post-login session cookie (no network request); it is
	// non-destructive, so a session-fixation proposal is accepted by `approve
	// --all-safe` and the default-safe model gate.
	"session-fixation": true,
	// "session-invalidation": logs in and out with the engagement's own account
	// and only READS whether the captured session still authenticates via safe GET
	// probes; it is non-destructive, so a session-invalidation proposal is accepted
	// by `approve --all-safe` and the default-safe model gate.
	"session-invalidation": true,
	// "ssrf": the SSRF active check injects a uniquely-marked OAST collaborator
	// URL into a query parameter with a single GET probe and only READS whether
	// the collaborator records a DNS/HTTP interaction; the target-state is
	// untouched (the callback is the proof channel), so an ssrf proposal is
	// accepted by `approve --all-safe` and the default-safe model gate. It is
	// proposed ONLY when the oast collaborator is configured.
	"ssrf": true,
	// "command-injection": the GET command-injection active check injects
	// unique-nonce out-of-band callback payloads (plus an exact-nonce echo
	// variant) into a query parameter and only READS the collaborator/response
	// for proof; the callback is the proof channel, so a GET command-injection
	// proposal is accepted by `approve --all-safe` and the default-safe model
	// gate. Proposed ONLY when the oast collaborator is configured. Its
	// body-field/sleep-timing siblings are mutating (non-GET method) and
	// destructive-gated exactly like the SQLi/SSTI body paths.
	"command-injection": true,
}

// switchGatedClasses are recognized read-only (GET-replay) classes whose checks
// are nonetheless governed by the allow_destructive master kill-switch, so they
// must NEVER be auto-approved by `approve --all-safe`: they run only on an item
// an operator explicitly approved AND with the switch on. "jwt-forgery" is one —
// its forgery-replay check sends only safe GET probes (Classify treats it as
// non-mutating), but minting forged tokens is sensitive enough to stay behind
// the switch, so it is deliberately kept out of the safe sweep. Being a known
// class, it is also treated as non-mutating by Classify (via AutoApprovable the
// sweep still excludes it), which is the single source of truth for both.
var switchGatedClasses = map[string]bool{
	"jwt-forgery": true,
	// "missing-rate-limit": the login rate-limit check replays the captured
	// login POST many times to probe for a lockout threshold. Classify treats it
	// as non-mutating (the switch, not the method, governs it), but hammering an
	// auth endpoint is sensitive enough to stay behind allow_destructive, so like
	// jwt-forgery it is kept out of the `approve --all-safe` sweep.
	"missing-rate-limit": true,
	// "missing-rate-limit-reset": the password-reset rate-limit check is the reset
	// sibling of missing-rate-limit. It has its OWN class because plan.CanonTarget
	// strips the URL fragment+query, so on a hash-routed SPA the login (/#/login)
	// and reset (/#/forgot-password) pages canonicalise to the same key; sharing a
	// class would let plan.Merge silently drop the reset proposal and let an
	// approved login item arm the reset tool (and vice versa). It is switch-gated
	// and kept out of the safe sweep exactly like missing-rate-limit.
	"missing-rate-limit-reset": true,
	// "missing-rate-limit-registration": the registration rate-limit check is the
	// signup sibling of missing-rate-limit. It has its OWN class for the same reason
	// as the reset sibling: plan.CanonTarget strips the URL fragment+query, so on a
	// hash-routed SPA the login (/#/login), reset (/#/forgot-password) and
	// registration (/#/register) pages all canonicalise to the same key; a shared
	// class would let plan.Merge silently drop the registration proposal and let an
	// approved login/reset item arm the registration tool (and vice versa). It is
	// switch-gated and kept out of the safe sweep exactly like missing-rate-limit.
	"missing-rate-limit-registration": true,
	// "csrf": the active CSRF proof performs a state-changing cross-origin replay,
	// so it is gated like jwt-forgery/rate-limit and kept out of the safe sweep.
	"csrf": true,
	// "sql-injection-time": the time-based SQL injection oracle makes the target's
	// database pause on purpose (WAITFOR DELAY / pg_sleep / SLEEP) to prove the
	// injection from response time alone. It is switch-gated and kept out of the
	// safe sweep exactly like missing-rate-limit.
	"sql-injection-time": true,
	// "stored-xss": the stored-XSS oracle SUBMITS a marked payload through a
	// captured form and re-fetches the sinks that render it, so the target persists
	// attacker content. Switch-gated and kept out of the safe sweep.
	"stored-xss": true,
}

// mutatingSwitchGatedClasses are switch-gated classes that are ALSO mutating:
// unlike jwt-forgery and the rate-limit family (which replay only safe GETs and
// are non-mutating by method), these deliberately change server-side state or
// stall the target's own workers — a time-based SQL probe holds a database
// connection for the configured delay, and a stored-XSS probe writes content the
// target keeps. A proposal for one of them is therefore Mutating:true whatever
// method it names, so it needs BOTH an explicit operator approval and the
// allow_destructive switch (AutoApprovable is false twice over).
var mutatingSwitchGatedClasses = map[string]bool{
	"sql-injection-time": true,
	"stored-xss":         true,
}

// IsSwitchGated reports whether class is governed by the allow_destructive
// master switch and so must never be auto-approved — neither by the CLI
// `approve --all-safe` sweep nor by the ModelVerifier's blanket approval. It is
// the single source of truth both auto-approval paths consult (via
// AutoApprovable and directly), so a switch-gated class runs only on an item an
// operator explicitly approved.
func IsSwitchGated(class string) bool {
	return switchGatedClasses[CanonClass(class)]
}

// AutoApprovable reports whether a proposed item may be swept up by
// `approve --all-safe`. It must be non-mutating AND not switch-gated: a
// switch-gated class (e.g. jwt-forgery) is GET-safe yet runs only on an
// explicitly approved item, so it is excluded from the safe sweep.
func AutoApprovable(it Item) bool {
	return !it.Mutating && !IsSwitchGated(it.Class)
}

// Classify reports whether a test is mutating. It is non-mutating only when
// the method is empty/GET/HEAD AND the class is a known read-oriented class.
// Safety property: it defaults to mutating when uncertain (unknown class or
// unknown/unsafe method), so an unrecognised test always requires approval.
func Classify(class, method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "", "GET", "HEAD":
	default:
		return true
	}
	c := CanonClass(class)
	// A mutating switch-gated class is mutating whatever its method: the switch and
	// an explicit approval govern it, and marking the item Mutating keeps it out of
	// every auto-approval path as well.
	if mutatingSwitchGatedClasses[c] {
		return true
	}
	// A switch-gated class (jwt-forgery) replays only GET probes, so it is
	// non-mutating by method exactly like a read class; the allow_destructive
	// switch and the safe-sweep exclusion (AutoApprovable) govern it instead.
	return !readClasses[c] && !switchGatedClasses[c]
}

// CanonTarget reduces a URL to lowercase scheme+host plus path, dropping the
// query, fragment and a single trailing slash.
func CanonTarget(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		s := strings.TrimSpace(raw)
		if i := strings.IndexAny(s, "?#"); i >= 0 {
			s = s[:i]
		}
		return strings.TrimSuffix(s, "/")
	}
	p := strings.TrimSuffix(u.EscapedPath(), "/")
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + p
}

// CanonClass normalizes a vulnerability-class string and maps common synonyms
// to the canonical class the native checks emit. Unknown classes pass through
// in normalized form. Mirrors the agent's mapping; exported so the execute
// gate shares one implementation.
func CanonClass(s string) string {
	n := strings.ToLower(strings.TrimSpace(s))
	n = strings.ReplaceAll(n, "_", "-")
	n = strings.ReplaceAll(n, " ", "-")
	switch n {
	case "idor", "bola", "bfla":
		return "broken-access-control"
	case "missing-authentication", "missing-auth", "unauthenticated-access", "unauthenticated", "no-authentication", "no-auth":
		return "missing-authentication"
	case "sqli", "sql-injection":
		return "sql-injection"
	case "xss", "reflected-xss":
		return "reflected-xss"
	case "ssti", "template-injection", "server-side-template-injection":
		return "ssti"
	case "open-redirect", "open-redirection", "open-url-redirect", "unvalidated-redirect":
		return "open-redirect"
	case "crlf", "crlf-injection", "http-response-splitting", "response-splitting":
		return "crlf"
	case "nosqli", "nosql", "nosql-injection", "no-sql-injection", "mongodb-injection":
		return "nosql-injection"
	case "jwt", "jwt-forgery", "jwt-forgery-replay", "jwt-token-forgery":
		return "jwt-forgery"
	case "rate-limit", "rate-limiting", "missing-rate-limit", "missing-rate-limiting", "no-rate-limit":
		return "missing-rate-limit"
	// The password-reset rate-limit class is distinct from the login class so the
	// two never collide after CanonTarget drops a hash-routed SPA's fragment.
	case "missing-rate-limit-reset", "reset-rate-limit", "missing-reset-rate-limit", "password-reset-rate-limit":
		return "missing-rate-limit-reset"
	// The registration rate-limit class is distinct from the login and reset classes
	// so none collide after CanonTarget drops a hash-routed SPA's fragment.
	case "missing-rate-limit-registration", "registration-rate-limit", "missing-registration-rate-limit", "signup-rate-limit", "missing-signup-rate-limit":
		return "missing-rate-limit-registration"
	// The underscore spellings are already normalised to hyphens above; the
	// explicit cases document the two canonical session-lifecycle classes.
	case "session-fixation", "session-fixation-attack":
		return "session-fixation"
	case "session-invalidation", "broken-session-invalidation", "session-not-invalidated":
		return "session-invalidation"
	// The time-based SQL injection class is distinct from the read-class
	// sql-injection: its probes deliberately stall the database, so it is
	// switch-gated and mutating and must never ride an ordinary sql-injection
	// approval.
	case "sql-injection-time", "time-based-sql-injection", "time-based-sqli", "time-sql-injection", "sqli-time":
		return "sql-injection-time"
	// Stored (persistent) XSS is distinct from reflected-xss: proving it writes
	// content to the target, so it is switch-gated and mutating.
	case "stored-xss", "persistent-xss", "stored-cross-site-scripting", "second-order-xss":
		return "stored-xss"
	// "ssrf": the out-of-band collaborator SSRF class (PR-3). Not switch-gated:
	// its GET probe is read-class (see readClasses), and it is only ever
	// PROPOSED when the oast collaborator is configured.
	case "ssrf", "server-side-request-forgery":
		return "ssrf"
	// "command-injection": the active oracle class the passive concern surfacer
	// already names (checks.ClassCommandInjection). Its GET probes are
	// read-class; body/sleep variants are mutating by method.
	case "command-injection", "cmdi", "os-command-injection", "command-execution":
		return "command-injection"
	// "xxe": deliberately NOT in readClasses — the XXE check POSTs an XML body
	// (in-band file-read proof + out-of-band DTD-fetch proof), so Classify keeps
	// every xxe item MUTATING: never `--all-safe`-approvable, runs only under
	// allow_destructive with an explicitly approved mutating item.
	case "xxe", "xml-external-entity", "xxe-injection", "xml-injection":
		return "xxe"
	default:
		return n
	}
}

// Matches reports whether a requested (class, target, param, checkID) is
// covered by the plan item. Payloads in the query string are ignored; a
// param-bound item only matches its own param. The requested checkID must equal
// the item's CheckID: an ordinary intrusive check requests checkID=="" and so
// matches only the ordinary (CheckID=="") items, while a stack check requests
// its registry CheckID and matches only the item that authorises exactly it.
func Matches(item Item, class, target, param, checkID string) bool {
	return CanonClass(class) == CanonClass(item.Class) &&
		CanonTarget(target) == CanonTarget(item.Target) &&
		(item.Param == "" || item.Param == param) &&
		item.CheckID == checkID
}

// Merge appends proposed items whose (Class,Target,Param) is not already
// present, preserving existing items and their Status.
func Merge(existing, proposed []Item) []Item {
	key := func(i Item) string {
		return CanonClass(i.Class) + "\x00" + CanonTarget(i.Target) + "\x00" + i.Param + "\x00" + i.CheckID
	}
	seen := make(map[string]bool, len(existing)+len(proposed))
	out := make([]Item, 0, len(existing)+len(proposed))
	for _, e := range existing {
		seen[key(e)] = true
		out = append(out, e)
	}
	for _, p := range proposed {
		if seen[key(p)] {
			continue
		}
		seen[key(p)] = true
		out = append(out, p)
	}
	return out
}

// SweepBudgetRequests reports how many target requests the deterministic
// injection sweep may spend out of a phase budget with `remaining` requests
// left: at most 40% of them, rounded DOWN so the reservation can never exceed
// its share. The arithmetic is exact integer math — the sweep is a coverage
// floor, not the main event, so it must leave the larger share of the budget to
// the agent loop and the other deterministic checks. Zero (or negative)
// remaining yields zero, which the sweep reads as "propose nothing": no budget
// is no error.
func SweepBudgetRequests(remaining int) int {
	if remaining <= 0 {
		return 0
	}
	return remaining * 2 / 5 // 40%, floored
}

// NewID returns a random id (16 hex chars, 64 bits) usable as an approval
// reference; collisions within a plan are negligible.
func NewID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic("plan: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}
