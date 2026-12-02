package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// strongSecret is a long secret that is NOT in the embedded weak-secret
// wordlist, so crackHS256(defaultWeakSecrets) must fail against it.
const strongSecret = "this-is-a-very-strong-signing-secret-not-in-any-wordlist-9f3a7b2c1d4e"

// --- test helpers ------------------------------------------------------------

// makeHS256 builds a real HS256 JWT for the given payload, signed with secret.
func makeHS256(payload map[string]any, secret string) string {
	hdr, _ := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
	pl, _ := json.Marshal(payload)
	return signHS256(b64urlEncode(hdr), b64urlEncode(pl), secret)
}

// tokenFrom extracts the bearer token (Authorization: Bearer <tok>) or, failing
// that, the "session" cookie value from a request.
func tokenFrom(r *http.Request) string {
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		return strings.TrimPrefix(a, "Bearer ")
	}
	if c, err := r.Cookie("session"); err == nil {
		return c.Value
	}
	return ""
}

func authedOK(w http.ResponseWriter) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("TOP SECRET DASHBOARD DATA for the signed-in user"))
}

func reject(w http.ResponseWriter) {
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte("unauthorized"))
}

func isAlgNone(j *jwt) bool {
	alg, _ := j.header["alg"].(string)
	switch alg {
	case "none", "None", "NONE":
		return true
	}
	return false
}

func validHS256(j *jwt, secret string) bool {
	return sigSegOf(signHS256(j.headerSeg, j.payloadSeg, secret)) == j.sigSeg
}

// engineForServer serves h on an httptest server and returns an engine whose
// scope permits that host (mirrors engineFor in accesscontrol_test.go).
func engineForServer(t *testing.T, h http.HandlerFunc) (*httpengine.Engine, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	return httpengine.New(nil, pol, 100), srv.URL
}

var headerLoc = TokenLocation{InCookie: false}

// --- tests -------------------------------------------------------------------

func TestJWTForgery_AlgNoneAccepted(t *testing.T) {
	// Server honours alg:none (trusts claims, no signature), otherwise verifies
	// HS256 with a strong secret. alg:none forgery must be the first accepted.
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		j, err := parseJWT(tokenFrom(r))
		if err != nil {
			reject(w)
			return
		}
		if isAlgNone(j) || validHS256(j, strongSecret) {
			authedOK(w)
			return
		}
		reject(w)
	})
	real := makeHS256(map[string]any{"sub": "alice", "role": "user"}, strongSecret)

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc)
	require.NoError(t, err)
	assert.Equal(t, "jwt-forgery", f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.False(t, f.Unverified)
	assert.Contains(t, strings.ToLower(f.Title), "none")
	require.NotEmpty(t, f.Evidence)
	assertNoToken(t, f, real)
}

func TestJWTForgery_NoVerifyClaimTamper(t *testing.T) {
	// Server decodes claims but never verifies the signature, yet does not honour
	// alg:none. The tampered-claims-with-stale-signature forgery is accepted.
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		j, err := parseJWT(tokenFrom(r))
		if err != nil || isAlgNone(j) {
			reject(w)
			return
		}
		authedOK(w)
	})
	real := makeHS256(map[string]any{"sub": "alice", "role": "user"}, strongSecret)

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc)
	require.NoError(t, err)
	assert.Equal(t, "jwt-forgery", f.Class)
	assert.Equal(t, "critical", f.Severity)
	assert.False(t, f.Unverified)
	assertNoToken(t, f, real)
}

func TestJWTForgery_WeakSecretResign(t *testing.T) {
	// Server validates HS256 with the weak secret "secret"; crack + resign with an
	// identity edit must be accepted.
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		j, err := parseJWT(tokenFrom(r))
		if err != nil || isAlgNone(j) {
			reject(w)
			return
		}
		if validHS256(j, "secret") {
			authedOK(w)
			return
		}
		reject(w)
	})
	real := makeHS256(map[string]any{"sub": "alice", "role": "user"}, "secret")

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc)
	require.NoError(t, err)
	assert.Equal(t, "jwt-forgery", f.Class)
	assert.Equal(t, "critical", f.Severity)
	assert.False(t, f.Unverified)
	assertNoToken(t, f, real)
}

func TestJWTForgery_StrictServerNoFinding(t *testing.T) {
	// Server verifies HS256 with a strong random secret and rejects alg:none.
	// No forgery is accepted and the secret does not crack: no finding, no concern.
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		j, err := parseJWT(tokenFrom(r))
		if err != nil || isAlgNone(j) || !validHS256(j, strongSecret) {
			reject(w)
			return
		}
		authedOK(w)
	})
	real := makeHS256(map[string]any{"sub": "alice", "role": "user"}, strongSecret)

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc)
	require.NoError(t, err)
	assert.Empty(t, f.Class)
	assert.Empty(t, f.Verification)
	assert.False(t, f.Unverified)
}

func TestJWTForgery_SPAShellNoOracle(t *testing.T) {
	// Identical 200 + HTML shell for authed/unauth/junk: not an oracle, no finding.
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><body><div id="root"></div></body></html>`))
	})
	real := makeHS256(map[string]any{"sub": "alice"}, "secret")

	f, err := CheckJWTForgery(context.Background(), eng, base+"/", real, headerLoc)
	require.NoError(t, err)
	assert.Empty(t, f.Class)
	assert.Empty(t, f.Verification)
}

func TestJWTForgery_PublicEndpointNoOracle(t *testing.T) {
	// Authed response equals the unauthenticated response: public endpoint, not an
	// oracle, no finding.
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"public":true,"items":[1,2,3]}`))
	})
	real := makeHS256(map[string]any{"sub": "alice"}, "secret")

	f, err := CheckJWTForgery(context.Background(), eng, base+"/public", real, headerLoc)
	require.NoError(t, err)
	assert.Empty(t, f.Class)
	assert.Empty(t, f.Verification)
}

func TestJWTForgery_WeakSecretButRejectedReplay_Concern(t *testing.T) {
	// Weak secret "secret" cracks, but the server pins the original jti to a single
	// use, so every forged replay is rejected: a concern, not a finding.
	var mu sync.Mutex
	usedJTI := map[string]bool{}
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		j, err := parseJWT(tokenFrom(r))
		if err != nil || isAlgNone(j) || !validHS256(j, "secret") {
			reject(w)
			return
		}
		jti, _ := j.payload["jti"].(string)
		mu.Lock()
		defer mu.Unlock()
		if jti == "" || usedJTI[jti] {
			reject(w)
			return
		}
		usedJTI[jti] = true
		authedOK(w)
	})
	real := makeHS256(map[string]any{"sub": "alice", "jti": "J1"}, "secret")

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc)
	require.NoError(t, err)
	assert.True(t, f.Unverified)
	assert.Equal(t, "concern", f.Verification)
	assert.Equal(t, "jwt-forgery", f.Class)
	require.NotEmpty(t, f.Evidence)
	assert.Contains(t, strings.ToLower(f.Evidence[0].Note), "weak secret")
	assertNoToken(t, f, real)
}

func TestJWTForgery_CookieLocation(t *testing.T) {
	// Token carried in a cookie. The server never verifies the signature (but
	// rejects alg:none); forgeries replayed in the cookie are detected.
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil {
			reject(w)
			return
		}
		j, err := parseJWT(c.Value)
		if err != nil || isAlgNone(j) {
			reject(w)
			return
		}
		authedOK(w)
	})
	real := makeHS256(map[string]any{"sub": "alice", "role": "user"}, strongSecret)
	loc := TokenLocation{InCookie: true, CookieName: "session"}

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, loc)
	require.NoError(t, err)
	assert.Equal(t, "jwt-forgery", f.Class)
	assert.Equal(t, "critical", f.Severity)
	assert.False(t, f.Unverified)
	assertNoToken(t, f, real)
}

func TestBodyShapeEquivalent(t *testing.T) {
	// JSON order-insensitive equality and whitespace-normalised equality.
	a := captured(`{"a":1,"b":2}`)
	b := captured(`{"b":2,"a":1}`)
	assert.True(t, bodyShapeEquivalent(a, b))

	assert.True(t, bodyShapeEquivalent(captured("hello   world\n"), captured("hello world")))
	assert.False(t, bodyShapeEquivalent(captured("hello"), captured("goodbye")))
}

// --- assertion helpers -------------------------------------------------------

func captured(body string) finding.CapturedResponse {
	return finding.CapturedResponse{Body: body}
}

// assertNoToken fails if the real token (or its signature segment) leaks into any
// finding field or evidence entry.
// TestJWTForgery_ReflectedTokenScrubbed pins the v1a residual fix: a target that
// echoes the submitted token in its response body must not leak the real or forged
// token into the stored evidence. The scrub replaces every known token value, so
// no JWT (all start with the base64 header "eyJ") survives in any evidence body.
func TestJWTForgery_ReflectedTokenScrubbed(t *testing.T) {
	real := makeHS256(map[string]any{"sub": "alice", "role": "user"}, strongSecret)
	// The endpoint echoes the user's canonical (real) session token in its body,
	// identically for the real and the alg:none-forged token (same alice claims),
	// so the oracle still matches and a finding fires — with the real token in the
	// stored body unless it is scrubbed.
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		tok := tokenFrom(r)
		j, err := parseJWT(tok)
		if err != nil {
			reject(w)
			return
		}
		if isAlgNone(j) || validHS256(j, strongSecret) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"user":"alice","sessionToken":"` + real + `"}`))
			return
		}
		reject(w)
	})

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc)
	require.NoError(t, err)
	require.Equal(t, "jwt-forgery", f.Class)
	assertNoToken(t, f, real)
	for _, ev := range f.Evidence {
		assert.NotContains(t, ev.Response.Body, "eyJ", "no reflected JWT (real or forged) may survive in an evidence body")
	}
}

func assertNoToken(t *testing.T, f finding.Finding, token string) {
	t.Helper()
	sig := sigSegOf(token)
	blob := f.Title + " " + f.Consequence + " " + f.Remediation + " " + f.Endpoint
	for _, ev := range f.Evidence {
		blob += " " + ev.Note + " " + ev.Request.URL + " " + ev.Response.Body
		for _, v := range ev.Request.Headers {
			blob += " " + v
		}
		for _, v := range ev.Response.Headers {
			blob += " " + v
		}
	}
	assert.NotContains(t, blob, token)
	if sig != "" {
		assert.NotContains(t, blob, sig)
	}
}
