package checks

import (
	"fmt"
	"math"
	"net/url"
	"strings"

	"github.com/lamcao/aipentest/internal/config"
)

// IDORCheckID is the CheckID carried by a deterministic broken-object-access
// (IDOR/BOLA) plan item, so its approval gates exactly this comparison.
const IDORCheckID = "idor-compare"

// ownerResourceTemplate maps a JWT claim to the path of an object that claim
// identifies as belonging to the token's account. The claim value is substituted
// for %s. The actual access comparison is done by CompareAccess, which only
// reports when a NON-owner account retrieves the same owner-marked object — so
// this table only needs to name plausibly owner-scoped, id-addressed resources;
// a wrong guess (owner can't read it, or it's public) yields no finding.
type ownerResourceTemplate struct {
	claim string // claim name, dotted for nested ("bid", "data.id")
	path  string // path with a single %s where the claim value goes
}

var ownerResourceTemplates = []ownerResourceTemplate{
	{claim: "bid", path: "/rest/basket/%s"}, // Juice Shop basket IDOR
}

// IDORResource is one owner-scoped object to test: the account that owns it and
// the absolute URL that returns it.
type IDORResource struct {
	OwnerID string
	URL     string
}

// IDORTargets derives the owner-scoped object URLs to test for broken object-level
// access: for each account carrying a JWT, each template whose claim the token
// holds yields one URL (template path with the claim value) resolved against the
// first parseable base target. Accounts without a JWT, or without the claim, are
// skipped; an empty accounts list or base yields nothing.
func IDORTargets(accounts []config.Account, bases []string) []IDORResource {
	var base *url.URL
	for _, b := range bases {
		if base = parseBase(b); base != nil {
			break
		}
	}
	if base == nil {
		return nil
	}
	var out []IDORResource
	for _, acct := range accounts {
		if acct.ID == "" || !IsJWT(acct.BearerToken) {
			continue
		}
		j, err := parseJWT(acct.BearerToken)
		if err != nil {
			continue
		}
		for _, tmpl := range ownerResourceTemplates {
			v, ok := claimValue(j.payload, tmpl.claim)
			if !ok {
				continue
			}
			ref, err := url.Parse(fmt.Sprintf(tmpl.path, v))
			if err != nil {
				continue
			}
			out = append(out, IDORResource{OwnerID: acct.ID, URL: base.ResolveReference(ref).String()})
		}
	}
	return out
}

// ownerMarkerClaims are the JWT claim paths that may hold the account's user id —
// the value that marks an object as belonging to this account inside a response
// body (Juice Shop nests it at data.id; other apps use a top-level id/sub/uid).
var ownerMarkerClaims = []string{"data.id", "sub", "uid", "user_id", "userId", "id"}

// AccountOwnerMarker returns the identifier that marks acct as the owner inside a
// resource body — the user id decoded from its JWT. It falls back to the account
// ID when no uid-like claim is present, preserving the id/username-based default.
func AccountOwnerMarker(acct config.Account) string {
	if IsJWT(acct.BearerToken) {
		if j, err := parseJWT(acct.BearerToken); err == nil {
			for _, c := range ownerMarkerClaims {
				if v, ok := claimValue(j.payload, c); ok {
					return v
				}
			}
		}
	}
	return acct.ID
}

// claimValue reads a claim from a decoded JWT payload, following a dotted path
// through nested objects ("data.id"). An integral float64 (how encoding/json
// decodes a JSON number) is rendered without a decimal point so an id becomes
// "26", not "26.000000". Returns ok=false for a missing claim, a path that
// descends into a non-object, or a value that is not a string or number.
func claimValue(payload map[string]any, claimPath string) (string, bool) {
	parts := strings.Split(claimPath, ".")
	var cur any = payload
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = m[p]
		if !ok {
			return "", false
		}
	}
	switch v := cur.(type) {
	case string:
		return v, true
	case float64:
		if v == math.Trunc(v) {
			return fmt.Sprintf("%d", int64(v)), true
		}
		return fmt.Sprintf("%g", v), true
	default:
		return "", false
	}
}
