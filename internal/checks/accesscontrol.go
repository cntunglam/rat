// Package checks holds verification checks that become agent tools. Each check
// only returns a Finding when the evidence supports it; ambiguity yields nil.
package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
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
// response with a non-empty body that is not a login page yields a
// missing-authentication finding; 401/403/login redirects yield nil, nil.
func CheckUnauthenticatedAccess(ctx context.Context, eng *httpengine.Engine, resourceURL string) (*finding.Finding, error) {
	ev, err := eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: resourceURL})
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return nil, nil
		}
		return nil, fmt.Errorf("anonymous fetch of %s: %w", resourceURL, err)
	}
	if !isSuccess(ev) || notData(ev.Response.Body) {
		return nil, nil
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
	// soft-404 wording: a catch-all host answers 2xx with a custom HTML page or
	// a JSON envelope (msg/code keys, not just error/message) whose text says the
	// resource does not exist. Only ever applied to HTML bodies and to JSON
	// envelope message/code VALUES — never to a whole raw body — so genuine data
	// that mentions 404s (e.g. a /metrics counter of 404 responses) still counts
	// as data.
	notFoundRe = regexp.MustCompile(`(?i)\b404\b|not[ _-]?found`)
)

// notData reports whether a 2xx body is clearly not application data: a login
// page (password field, or HTML mentioning sign in/login/SSO), a SPA shell, an
// HTML page carrying 404/not-found wording (a custom soft-404 page), or a JSON
// error/denial envelope — including soft-404 envelopes that use msg/code keys or
// say "not found". Intentionally conservative: when unsure it says "not data"
// so no finding is raised.
func notData(body string) bool {
	if looksLikeLoginPage(body) {
		return true
	}
	lb := strings.ToLower(body)
	if strings.Contains(lb, "<html") || strings.Contains(lb, "<!doctype html") || strings.Contains(lb, "<form") {
		return loginRe.MatchString(body) || spaRe.MatchString(body) || notFoundRe.MatchString(body)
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
		for _, k := range []string{"message", "detail", "status", "error_description", "msg", "code"} {
			if sv, ok := m[k].(string); ok && (denialRe.MatchString(sv) || notFoundRe.MatchString(sv)) {
				return true
			}
		}
	}
	return false
}

func looksLikeLoginPage(body string) bool {
	b := strings.ToLower(body)
	return strings.Contains(b, `type="password"`) || strings.Contains(b, `type='password'`)
}
