// Package checks holds verification checks that become agent tools. Each check
// only returns a Finding when the evidence supports it; ambiguity yields nil.
package checks

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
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
//     owner-specific marker (the owner's account ID, case-insensitive), the
//     resource is treated as public and no finding is produced.
func CompareAccess(eng *httpengine.Engine, ownerID, otherID, resourceURL string) (*finding.Finding, error) {
	req := httpengine.Request{Method: "GET", URL: resourceURL}

	ownerEv, err := eng.Do(ownerID, req)
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return nil, fmt.Errorf("owner account %q failed authentication fetching %s (token dead or expired?): %w", ownerID, resourceURL, err)
		}
		return nil, fmt.Errorf("owner fetch of %s: %w", resourceURL, err)
	}
	if !isSuccess(ownerEv) {
		return nil, nil
	}

	otherEv, err := eng.Do(otherID, req)
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return nil, nil // access denied: properly scoped
		}
		return nil, fmt.Errorf("other-account fetch of %s: %w", resourceURL, err)
	}
	if !isSuccess(otherEv) || !equivalent(ownerEv, otherEv) {
		return nil, nil
	}
	if !hasOwnerMarker(ownerEv.Response.Body, ownerID) {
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
func CheckUnauthenticatedAccess(eng *httpengine.Engine, resourceURL string) (*finding.Finding, error) {
	ev, err := eng.DoAnonymous(httpengine.Request{Method: "GET", URL: resourceURL})
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return nil, nil
		}
		return nil, fmt.Errorf("anonymous fetch of %s: %w", resourceURL, err)
	}
	if !isSuccess(ev) || looksLikeLoginPage(ev.Response.Body) {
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
	var ja, jb any
	if json.Unmarshal([]byte(a.Response.Body), &ja) == nil && json.Unmarshal([]byte(b.Response.Body), &jb) == nil {
		return reflect.DeepEqual(ja, jb)
	}
	return normalize(a.Response.Body) == normalize(b.Response.Body)
}

func normalize(s string) string { return strings.Join(strings.Fields(s), " ") }

func hasOwnerMarker(body, ownerID string) bool {
	return ownerID != "" && strings.Contains(strings.ToLower(body), strings.ToLower(ownerID))
}

func looksLikeLoginPage(body string) bool {
	b := strings.ToLower(body)
	return strings.Contains(b, `type="password"`) || strings.Contains(b, `type='password'`)
}
