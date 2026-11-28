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
	return !readClasses[CanonClass(class)]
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

// NewID returns a random id (16 hex chars, 64 bits) usable as an approval
// reference; collisions within a plan are negligible.
func NewID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic("plan: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}
