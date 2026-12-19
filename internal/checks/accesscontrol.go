// Package checks holds verification checks that become agent tools. Each check
// only returns a Finding when the evidence supports it; ambiguity yields nil.
package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/llm"
)

// CompareAccess tests for broken access control / IDOR on a resource that
// ownerID legitimately owns. It GETs resourceURL as ownerID, then as otherID.
//
// Returns a finding only when otherID receives a successful response that is
// equivalent to the owner's AND the resource is not public-by-design.
//
// Heuristics (deliberately conservative: a missed IDOR is better than a false one):
//   - Owner fetch must succeed with a 2xx and non-empty body. An auth failure
//     on the owner (dead/expired token) is returned as a wrapped
//     httpengine.ErrAuthFailed error, never a finding. Any other owner
//     non-success (e.g. 404) means there is nothing to compare: nil, nil.
//   - Equivalent: other is 2xx with the same status, and bodies are equal after
//     whitespace normalisation (or are JSON-equal). Auth failures, forbidden
//     statuses, empty bodies and differing bodies are "properly scoped".
//   - Shared/public: if the responses are equivalent but the body contains no
//     owner-specific marker, the resource is treated as public and no finding
//     is produced. A marker is the owner's ID as the value of an owner-ish JSON
//     key (owner, user, account, author, customer, email, created_by, ...), or,
//     for non-JSON bodies, the ID as a whole token (not inside a longer word).
//   - A 2xx body that looks like a login page or an error/denial envelope is
//     not data: for the owner it is an auth failure (wrapped error), for the
//     other account it is a denial (no finding).
//   - ownerID and otherID must be non-empty and different (else error).
func CompareAccess(ctx context.Context, eng *httpengine.Engine, ownerID, otherID, resourceURL string) (*finding.Finding, error) {
	// By default the owner marker is the account id itself — correct when responses
	// identify the owner by that id/username (e.g. an email that contains it).
	return CompareAccessMarked(ctx, eng, ownerID, otherID, resourceURL, ownerID)
}

// CompareAccessMarked is CompareAccess with an explicit ownerMarker: the value
// that identifies the owner INSIDE the resource body, used when the credential
// account id does not itself appear in responses — an app that scopes objects by
// a numeric user id (Juice Shop's basket carries "UserId": 26, never "eval-a").
// The owner-specificity gate looks for ownerMarker, not ownerID; everything else
// (two-fetch differential, equivalence, denial handling) is identical.
func CompareAccessMarked(ctx context.Context, eng *httpengine.Engine, ownerID, otherID, resourceURL, ownerMarker string) (*finding.Finding, error) {
	if ownerID == "" || otherID == "" {
		return nil, errors.New("CompareAccess requires non-empty ownerID and otherID")
	}
	if ownerID == otherID {
		return nil, fmt.Errorf("CompareAccess requires two different accounts, got %q for both", ownerID)
	}
	req := httpengine.Request{Method: "GET", URL: resourceURL}

	ownerEv, err := eng.Do(ctx, ownerID, req)
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return nil, fmt.Errorf("owner account %q failed authentication fetching %s (token dead or expired?): %w", ownerID, resourceURL, err)
		}
		return nil, fmt.Errorf("owner fetch of %s: %w", resourceURL, err)
	}
	if !isSuccess(ownerEv) {
		return nil, nil
	}
	if notData(ownerEv.Response.Body) {
		return nil, fmt.Errorf("owner account %q got a login/error page (session dead?) for %s: %w", ownerID, resourceURL, httpengine.ErrAuthFailed)
	}

	otherEv, err := eng.Do(ctx, otherID, req)
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return nil, nil // access denied: properly scoped
		}
		return nil, fmt.Errorf("other-account fetch of %s: %w", resourceURL, err)
	}
	if !isSuccess(otherEv) || notData(otherEv.Response.Body) || !equivalent(ownerEv, otherEv) {
		return nil, nil
	}
	if !hasOwnerMarker(ownerEv.Response.Body, ownerMarker) {
		return nil, nil // identical, non-owner-specific content: public by design
	}

	ownerEv.Note = fmt.Sprintf("request as owner account %q", ownerID)
	otherEv.Note = fmt.Sprintf("request as non-owner account %q returned the owner's resource", otherID)
	return &finding.Finding{
		Title:       fmt.Sprintf("Broken access control: %q can read %q's resource", otherID, ownerID),
		Class:       "broken-access-control",
		Severity:    "high",
		Endpoint:    resourceURL,
		Consequence: fmt.Sprintf("Account %q retrieved data belonging to account %q, so any authenticated user can read other users' data by requesting this resource.", otherID, ownerID),
		Remediation: "Enforce object-level authorization on the server: verify the authenticated user owns or is permitted to access the requested object before returning it.",
		Evidence:    []finding.Evidence{ownerEv, otherEv},
	}, nil
}

// CheckUnauthenticatedAccess GETs resourceURL with no credentials. A 2xx
// response with a non-empty body that is neither a login/error page nor a
// soft-404 shape yields a missing-authentication finding; 401/403/login
// redirects yield nil, nil.
//
// A sibling-path canary guards catch-all hosts: when a finding is imminent, a
// random path in the target's own directory is fetched, and a 2xx canary of the
// same media type as the seed — or with a body equal after un-reflecting each
// request's own echoed URI/path — identifies the answer as the catch-all body
// and suppresses the finding. Verdicts memoize per (host, sibling directory);
// a canary that cannot run for budget skips the candidate with a logged
// warning; any other canary error propagates.
func CheckUnauthenticatedAccess(ctx context.Context, eng *httpengine.Engine, resourceURL string) (*finding.Finding, error) {
	ev, err := eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: resourceURL})
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return nil, nil
		}
		return nil, fmt.Errorf("anonymous fetch of %s: %w", resourceURL, err)
	}
	if !isSuccess(ev) || notData(ev.Response.Body) || looksLikeSoft404(ev.Response.Body) {
		return nil, nil
	}
	v, err := catchAllCanary(ctx, eng, resourceURL, ev.Response)
	if err != nil {
		return nil, err
	}
	if v != canaryProceed {
		return nil, nil // catch-all body, or a budget-skipped candidate (warning logged)
	}
	ev.Note = "request sent with no credentials"
	return &finding.Finding{
		Title:       "Missing authentication on " + resourceURL,
		Class:       "missing-authentication",
		Severity:    "high",
		Endpoint:    resourceURL,
		Consequence: "The endpoint returned data to an unauthenticated client, so anyone on the network can read it without logging in.",
		Remediation: "Require authentication on this endpoint and reject unauthenticated requests with 401.",
		Evidence:    []finding.Evidence{ev},
	}, nil
}

func isSuccess(ev finding.Evidence) bool {
	s := ev.Response.Status
	return s >= 200 && s < 300 && strings.TrimSpace(ev.Response.Body) != ""
}

func equivalent(a, b finding.Evidence) bool {
	if a.Response.Status != b.Response.Status {
		return false
	}
	// Body-shape equivalence is shared with the JWT-forgery check (jwtforgery.go);
	// keep the comparison logic in exactly one place.
	return bodyShapeEquivalent(a.Response, b.Response)
}

func normalize(s string) string { return strings.Join(strings.Fields(s), " ") }

var ownerKeyRe = regexp.MustCompile(`(?i)owner|user|account|author|customer|member|email|created_?by|uid`)

// hasOwnerMarker reports whether body carries ownerID as an owner-specific value.
func hasOwnerMarker(body, ownerID string) bool {
	var v any
	if json.Unmarshal([]byte(body), &v) == nil {
		return jsonHasOwner(v, "", strings.ToLower(ownerID))
	}
	re := regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_-])` + regexp.QuoteMeta(ownerID) + `($|[^A-Za-z0-9_-])`)
	return re.MatchString(body)
}

func jsonHasOwner(v any, key, owner string) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, c := range t {
			if jsonHasOwner(c, k, owner) {
				return true
			}
		}
	case []any:
		for _, c := range t {
			if jsonHasOwner(c, key, owner) {
				return true
			}
		}
	case string:
		return ownerKeyRe.MatchString(key) && strings.ToLower(t) == owner
	case float64:
		return ownerKeyRe.MatchString(key) && fmt.Sprint(t) == owner
	}
	return false
}

var (
	denialRe = regexp.MustCompile(`(?i)unauthori[sz]ed|unauthenticated|not authenticated|forbidden|access denied|permission denied|login required|please (log|sign) ?in|invalid token|token expired|session expired`)
	loginRe  = regexp.MustCompile(`(?i)sign[ -]?in|log[ -]?in|single sign-on|\bsso\b`)
	// SPA bootstrap shells: a div mount point (React/Vue/Next/Nuxt) OR a
	// framework custom-element root (Angular's <app-root>, and renamed variants
	// like <my-app-root>). A soft-404 SPA serves this same shell for unknown
	// paths, so treating it as data would flag every probed path as exposed.
	spaRe = regexp.MustCompile(`(?i)<div[^>]+id=["'](root|app|__next|__nuxt)["']|<[a-z][a-z0-9]*-root[\s/>]`)
	// soft-404 wording, scoped by looksLikeSoft404 to <title>/<h1> text, short
	// bodies and JSON msg/code envelope values — wording deeper inside a longer
	// document ("404 Elm Street", "replaces invoice #404", a queue status) is
	// content, not a denial.
	notFoundRe  = regexp.MustCompile(`(?i)\b404\b|not[ _-]?found`)
	titleTextRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	h1TextRe    = regexp.MustCompile(`(?is)<h1[^>]*>(.*?)</h1>`)
)

// soft404ShortBodyBytes bounds the short-body soft-404 rule: a small answer
// carrying 404/not-found wording is a catch-all stub; the same wording inside a
// larger document is content.
const soft404ShortBodyBytes = 512

// notData reports whether a 2xx body is clearly not application data: a login
// page (password field, or HTML mentioning sign in/login/SSO), a SPA shell, or
// a JSON error/denial envelope. Intentionally conservative: when unsure it
// says "not data" so no finding is raised.
func notData(body string) bool {
	if looksLikeLoginPage(body) {
		return true
	}
	lb := strings.ToLower(body)
	if strings.Contains(lb, "<html") || strings.Contains(lb, "<!doctype html") || strings.Contains(lb, "<form") {
		return loginRe.MatchString(body) || spaRe.MatchString(body)
	}
	var m map[string]any
	if json.Unmarshal([]byte(body), &m) == nil {
		if e, ok := m["error"]; ok && e != nil && e != "" && e != false {
			return true
		}
		if e, ok := m["errors"]; ok && e != nil {
			return true
		}
		if m["success"] == false {
			return true
		}
		for _, k := range []string{"message", "detail", "status", "error_description"} {
			if sv, ok := m[k].(string); ok && denialRe.MatchString(sv) {
				return true
			}
		}
	}
	return false
}

// looksLikeSoft404 is the exposure-path companion to notData: it reports
// whether a 2xx body is shaped like a catch-all host's "nothing here" answer —
// a JSON envelope whose msg/code value carries denial or 404/not-found text, or
// 404/not-found wording in an HTML <title>/<h1> or in a short body. Only
// CheckUnauthenticatedAccess consults it; CompareAccess and the CSRF checks
// keep notData alone, so data that merely mentions a 404 stays provable there.
func looksLikeSoft404(body string) bool {
	var m map[string]any
	if json.Unmarshal([]byte(body), &m) == nil {
		for _, k := range []string{"msg", "code"} {
			if sv, ok := m[k].(string); ok && (denialRe.MatchString(sv) || notFoundRe.MatchString(sv)) {
				return true
			}
		}
		return false
	}
	for _, re := range []*regexp.Regexp{titleTextRe, h1TextRe} {
		for _, mm := range re.FindAllStringSubmatch(body, -1) {
			if notFoundRe.MatchString(mm[1]) {
				return true
			}
		}
	}
	return len(body) <= soft404ShortBodyBytes && notFoundRe.MatchString(body)
}

func looksLikeLoginPage(body string) bool {
	b := strings.ToLower(body)
	return strings.Contains(b, `type="password"`) || strings.Contains(b, `type='password'`)
}

// canaryVerdict is the outcome of the soft-404 canary probe in
// CheckUnauthenticatedAccess.
type canaryVerdict int

const (
	canaryProceed  canaryVerdict = iota // not a catch-all: report the candidate
	canarySuppress                      // catch-all: the seed answer is the catch-all body
	canarySkip                          // canary could not run (budget): skip the candidate, warning logged
)

// Canary verdicts memoize per (host root, sibling directory) for the process
// lifetime: a host's catch-all behavior is stable within a run, and memoizing
// keeps the exposure sweep from paying a canary per candidate path.
var (
	canaryMu       sync.Mutex
	canaryVerdicts = map[string]canaryVerdict{}
)

// catchAllCanary probes a random sibling of resourceURL's path — a path in the
// same directory, where prefix catch-alls (/rest/admin/* handlers, SPA
// fallbacks) answer too — and decides whether the host serves the seed answer
// to anything. A 2xx canary of the same media type as the seed, or with a body
// equal after un-reflecting each request's own echoed URI/path, identifies a
// catch-all. ErrAuthFailed on the canary means the host gates unknown paths
// (not a catch-all); an exhausted request budget skips the candidate with a
// logged warning so the drop is never silent; any other engine error
// propagates.
func catchAllCanary(ctx context.Context, eng *httpengine.Engine, resourceURL string, seed finding.CapturedResponse) (canaryVerdict, error) {
	u, err := url.Parse(strings.TrimSpace(resourceURL))
	if err != nil || u.Host == "" {
		return canaryProceed, nil
	}
	dir := path.Dir(u.Path)
	key := u.Scheme + "://" + u.Host + "|" + dir
	canaryMu.Lock()
	v, ok := canaryVerdicts[key]
	canaryMu.Unlock()
	if ok {
		return v, nil
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	canaryPath := path.Join(dir, hex.EncodeToString(rnd[:]))
	if !strings.HasPrefix(canaryPath, "/") {
		canaryPath = "/" + canaryPath
	}
	ev, err := eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: u.Scheme + "://" + u.Host + canaryPath})
	if err != nil {
		switch {
		case errors.Is(err, httpengine.ErrAuthFailed):
			return rememberCanaryVerdict(key, canaryProceed), nil // host gates unknown paths: not a catch-all
		case errors.Is(err, httpengine.ErrBudget):
			log.Printf("WARNING: unauth-exposure: soft-404 canary for %s could not run (request budget exhausted); candidate exposure NOT reported", llm.RedactURL(resourceURL))
			return canarySkip, nil
		default:
			return canaryProceed, fmt.Errorf("soft-404 canary for %s: %w", resourceURL, err)
		}
	}
	v = canaryProceed
	if ev.Response.Status >= 200 && ev.Response.Status < 300 &&
		(mediaType(ev.Response) == mediaType(seed) ||
			catchAllBody(ev.Response, seed, canaryPath, u.RequestURI(), u.Path)) {
		v = canarySuppress
	}
	return rememberCanaryVerdict(key, v), nil
}

func rememberCanaryVerdict(key string, v canaryVerdict) canaryVerdict {
	canaryMu.Lock()
	canaryVerdicts[key] = v
	canaryMu.Unlock()
	return v
}

// mediaType returns the response's Content-Type without parameters
// ("text/html" for "text/html; charset=utf-8"), lowercased; "" when the
// response carries no Content-Type.
func mediaType(r finding.CapturedResponse) string {
	for k, v := range r.Headers {
		if strings.EqualFold(k, "Content-Type") {
			if i := strings.IndexByte(v, ';'); i >= 0 {
				v = v[:i]
			}
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return ""
}

// catchAllPathPlaceholder stands in for each request's own URI/path when a
// canary body is compared against a seed body, so a catch-all page echoing the
// requested resource still compares equal across the two requests.
const catchAllPathPlaceholder = "__rat_path__"

// unreflectRequestEcho replaces the request's own URI and path — in raw and
// HTML-escaped spellings — with a shared placeholder. The longer URI goes
// first so the path substitution cannot leave a query remnant behind; strings
// of one character or less are never substituted (a lone "/" occurs in
// ordinary bodies and would mangle the comparison).
func unreflectRequestEcho(body, requestURI, requestPath string) string {
	for _, s := range []string{requestURI, requestPath, html.EscapeString(requestURI), html.EscapeString(requestPath)} {
		if len(s) > 1 {
			body = strings.ReplaceAll(body, s, catchAllPathPlaceholder)
		}
	}
	return body
}

// catchAllBody reports whether the canary response body equals the seed body
// under the shared body-shape comparison (jwtforgery.go) after each request's
// own echoed URI/path is un-reflected.
func catchAllBody(canary, seed finding.CapturedResponse, canaryPath, seedURI, seedPath string) bool {
	c, s := canary, seed
	c.Body = unreflectRequestEcho(canary.Body, canaryPath, canaryPath)
	s.Body = unreflectRequestEcho(seed.Body, seedURI, seedPath)
	return bodyShapeEquivalent(c, s)
}
