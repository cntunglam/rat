package checks

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/llm"
)

// TokenLocation says how a JWT is carried on a request: as a bearer token in the
// Authorization header (the default), or as a named cookie. It is constructed
// outside this package, so it and its fields are exported.
type TokenLocation struct {
	InCookie   bool
	CookieName string
}

// header returns the request header carrying tok at this location, or nil for an
// empty token (an unauthenticated probe).
func (loc TokenLocation) header(tok string) map[string]string {
	if tok == "" {
		return nil
	}
	if loc.InCookie {
		return map[string]string{"Cookie": loc.CookieName + "=" + tok}
	}
	return map[string]string{"Authorization": "Bearer " + tok}
}

// junkToken is a deliberately malformed token used to prove the endpoint
// rejects garbage credentials (part of the oracle check).
const junkToken = "not.a.valid.jwt"

// bodyShapeEquivalent reports whether two response bodies carry the same shape:
// JSON-equal (order-insensitive) when both parse as JSON, otherwise equal after
// whitespace normalisation. It compares bodies only, not status. accesscontrol.go
// reuses this via equivalent(), so the logic lives in exactly one place.
func bodyShapeEquivalent(a, b finding.CapturedResponse) bool {
	var ja, jb any
	if json.Unmarshal([]byte(a.Body), &ja) == nil && json.Unmarshal([]byte(b.Body), &jb) == nil {
		return reflect.DeepEqual(ja, jb)
	}
	return normalize(a.Body) == normalize(b.Body)
}

// forgeryAttempt is one forged token to replay plus how a successful replay is
// classified.
type forgeryAttempt struct {
	token    string
	class    string // "alg:none", "claim-tamper", or "resign"
	severity string
}

// CheckJWTForgery probes whether target accepts a FORGED JWT, which is an
// authentication-bypass / privilege-escalation weakness. It sends only safe GET
// requests.
//
// It first establishes an oracle: the real token must return success-shaped data
// that differs (in body shape) from both the unauthenticated response and a
// junk-token response. Without that contrast the endpoint cannot distinguish a
// forgery from normal behaviour, so no claim is made (an SPA that returns the
// same 200 HTML shell for everything is deliberately NOT an oracle).
//
// With a valid oracle it replays, in order: the alg:none spellings, a
// tampered-claims-with-stale-signature token, and — if the HS256 secret cracks
// against the weak-secret list — a token resigned with that secret. The FIRST
// forged response whose body is equivalent to the authed response yields a
// finding (Critical for an identity/claim bypass or weak-secret resign, High for
// alg:none). If the secret cracked but no replay was accepted, it returns an
// Unverified concern instead. It never places the token value in the finding.
func CheckJWTForgery(ctx context.Context, eng *httpengine.Engine, target, realToken string, loc TokenLocation) (finding.Finding, error) {
	parsed, err := parseJWT(realToken)
	if err != nil {
		return finding.Finding{}, nil // nothing to forge from a non-JWT credential
	}

	authed, err := probe(ctx, eng, target, loc.header(realToken))
	if err != nil {
		return finding.Finding{}, err
	}
	unauth, err := probe(ctx, eng, target, loc.header(""))
	if err != nil {
		return finding.Finding{}, err
	}
	junk, err := probe(ctx, eng, target, loc.header(junkToken))
	if err != nil {
		return finding.Finding{}, err
	}

	// Oracle: authed must be success-shaped and distinguishable from both the
	// unauthenticated and junk-token responses, else we cannot prove anything.
	if !isSuccess(authed) ||
		bodyShapeEquivalent(authed.Response, unauth.Response) ||
		bodyShapeEquivalent(authed.Response, junk.Response) {
		return finding.Finding{}, nil
	}

	edit := privilegeEdit(parsed.payload)

	var attempts []forgeryAttempt
	for _, tok := range parsed.forgeAlgNone() {
		attempts = append(attempts, forgeryAttempt{token: tok, class: "alg:none", severity: "high"})
	}
	if tampered, err := parsed.forgeClaimKeepSig(edit); err == nil {
		attempts = append(attempts, forgeryAttempt{token: tampered, class: "claim-tamper", severity: "critical"})
	}
	secret, cracked := parsed.crackHS256(defaultWeakSecrets)
	if cracked {
		if resigned, err := parsed.forgeHS256Resign(secret, edit); err == nil {
			attempts = append(attempts, forgeryAttempt{token: resigned, class: "resign", severity: "critical"})
		}
	}

	for _, a := range attempts {
		forged, err := probe(ctx, eng, target, loc.header(a.token))
		if err != nil {
			return finding.Finding{}, err
		}
		if bodyShapeEquivalent(authed.Response, forged.Response) {
			return forgeryFinding(target, realToken, a, authed, unauth, junk, forged), nil
		}
	}

	if cracked {
		return weakSecretConcern(target), nil
	}
	return finding.Finding{}, nil
}

// probe sends one GET to target with the given headers (nil for no credential).
// A rejection — ErrAuthFailed or a non-2xx status — is NOT a hard error: the
// evidence is returned so the caller can treat it as "rejected". Only transport
// or policy errors propagate.
func probe(ctx context.Context, eng *httpengine.Engine, target string, headers map[string]string) (finding.Evidence, error) {
	ev, err := eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: target, Headers: headers})
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return ev, nil
		}
		return finding.Evidence{}, err
	}
	return ev, nil
}

// privilegeEdit chooses one claim edit that asserts higher privilege or a
// different identity: flip "role" to admin when present, else bump the first
// identity claim found. It never edits "jti" or other session-binding claims.
func privilegeEdit(payload map[string]any) map[string]any {
	if _, ok := payload["role"]; ok {
		return map[string]any{"role": "admin"}
	}
	for _, k := range []string{"sub", "id", "user_id", "uid", "username"} {
		if v, ok := payload[k]; ok {
			return map[string]any{k: bumpClaim(v)}
		}
	}
	// No identity claim to bump: assert an admin role anyway.
	return map[string]any{"role": "admin"}
}

// bumpClaim returns a changed value for an identity claim: incremented when it is
// (or looks like) a number, otherwise a distinct string.
func bumpClaim(v any) any {
	switch t := v.(type) {
	case float64:
		return t + 1
	case string:
		if n, err := strconv.Atoi(t); err == nil {
			return strconv.Itoa(n + 1)
		}
		return t + "-forged"
	default:
		return v
	}
}

// forgeryFinding builds the Critical/High finding for an accepted forgery. It
// records the proof (authed vs forged match, unauth + junk rejected) WITHOUT the
// token value: evidence carries only method, redacted URL, and response status +
// body.
func forgeryFinding(target, realToken string, a forgeryAttempt, authed, unauth, junk, forged finding.Evidence) finding.Finding {
	red := llm.RedactURL(target)
	// A target may reflect the submitted or a canonical token in its response body
	// (an echo/debug endpoint, or a profile that returns the user's session token).
	// Scrub the real and the accepted forged token from every stored body so no
	// token value is persisted in evidence.
	toks := []string{realToken, a.token}
	return finding.Finding{
		Title:       forgeryTitle(a.class),
		Class:       "jwt-forgery",
		Severity:    a.severity,
		Endpoint:    red,
		Consequence: forgeryConsequence(a.class),
		Remediation: "Verify the JWT signature with a strong secret or asymmetric key on every request, reject the \"none\" algorithm, and pin the expected algorithm. Treat any token whose signature does not verify as unauthenticated.",
		Evidence: []finding.Evidence{
			redactedEvidence("authenticated probe with the real token returned success-shaped data", red, authed, toks...),
			redactedEvidence("unauthenticated probe (no token) was rejected", red, unauth, toks...),
			redactedEvidence("junk-token probe was rejected", red, junk, toks...),
			redactedEvidence("forged token ("+a.class+") was accepted: response is body-shape-equivalent to the authenticated response", red, forged, toks...),
		},
	}
}

// weakSecretConcern reports a cracked HS256 secret whose forgery replay was not
// accepted: strong evidence of a weak signing key, but unproven as an active
// bypass, so it is surfaced as a concern for manual verification.
func weakSecretConcern(target string) finding.Finding {
	red := llm.RedactURL(target)
	return finding.Finding{
		Title:        "JWT signed with a weak/guessable secret",
		Class:        "jwt-forgery",
		Severity:     "high",
		Endpoint:     red,
		Unverified:   true,
		Verification: "concern",
		Consequence:  "The JWT's HMAC signature matched a secret from a common weak-secret list, so an attacker who guesses the same secret can mint valid tokens for any identity.",
		Remediation:  "Rotate the signing key to a long, random, high-entropy secret (or an asymmetric key) and invalidate tokens signed with the old secret.",
		Evidence: []finding.Evidence{{
			Note: "JWT signed with a weak secret; forgery replay not accepted — manually verify whether token forgery grants access at " + red,
		}},
	}
}

// redactedEvidence captures a probe's outcome without leaking the token: the
// request is reduced to method + redacted URL (no Authorization/Cookie header),
// and only the response status and body are kept — with any of the sensitive
// token values scrubbed from the body, since a reflecting endpoint can echo a
// token into the response.
func redactedEvidence(note, redactedURL string, ev finding.Evidence, scrub ...string) finding.Evidence {
	return finding.Evidence{
		Request:  finding.CapturedRequest{Method: "GET", URL: redactedURL},
		Response: finding.CapturedResponse{Status: ev.Response.Status, Body: scrubTokens(ev.Response.Body, scrub)},
		Note:     note,
	}
}

// scrubTokens replaces every non-empty token value in s with a marker, so a
// reflected real or forged JWT is never persisted in stored evidence.
func scrubTokens(s string, toks []string) string {
	for _, t := range toks {
		if t != "" {
			s = strings.ReplaceAll(s, t, "[REDACTED jwt]")
		}
	}
	return s
}

func forgeryTitle(class string) string {
	switch class {
	case "alg:none":
		return "JWT forgery accepted: alg:none (unsigned token)"
	case "claim-tamper":
		return "JWT forgery accepted: tampered claims with an unverified signature"
	case "resign":
		return "JWT forgery accepted: token resigned with a weak secret"
	default:
		return "JWT forgery accepted"
	}
}

func forgeryConsequence(class string) string {
	switch class {
	case "alg:none":
		return "The endpoint accepted an unsigned (alg:none) JWT, so anyone can mint a token with arbitrary claims and bypass authentication."
	case "claim-tamper":
		return "The endpoint accepted a JWT whose claims were tampered with while keeping a now-invalid signature, so its signature is not verified and any identity or privilege can be forged."
	case "resign":
		return "The endpoint accepted a JWT resigned with a guessed weak secret and a modified identity/privilege claim, so an attacker can forge tokens for any user, including administrators."
	default:
		return "The endpoint accepted a forged JWT, allowing authentication bypass or privilege escalation."
	}
}
