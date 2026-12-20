package agent

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file pins the wiring of the engagement's `jwt_public_key` (config ->
// PhaseOptions.JWTPublicKey -> the test_jwt call -> checks.CheckJWTForgery). The
// forgery itself is covered by internal/checks; here the target's ONLY
// misconfiguration is one that needs the configured key, so a recorded finding
// proves the value reached the check.

// keyConfusionPEM returns a fresh RSA public key in the PKIX PEM form an
// operator pastes into jwt_public_key.
func keyConfusionPEM(t *testing.T) (priv *rsa.PrivateKey, pemBytes []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	return priv, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// makeRS256Token mints the RS256 credential the target issued to the account.
func makeRS256Token(t *testing.T, priv *rsa.PrivateKey, payload map[string]any) string {
	t.Helper()
	hdr, err := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	require.NoError(t, err)
	pl, err := json.Marshal(payload)
	require.NoError(t, err)
	h := base64.RawURLEncoding.EncodeToString(hdr)
	p := base64.RawURLEncoding.EncodeToString(pl)
	digest := sha256.Sum256([]byte(h + "." + p))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	require.NoError(t, err)
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// keyConfusionServer answers /me with the authenticated body for a token whose
// RS256 signature verifies with priv and — only when keyPEM is non-nil — for an
// HS256 token signed with those bytes (the key-confusion misconfiguration).
// Everything else is 401, so the check's replay differential holds. It publishes
// NO JWKS, so the configured key is the only possible key source.
func keyConfusionServer(t *testing.T, priv *rsa.PrivateKey, keyPEM []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/jwks.json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			rejectJWT(w)
			return
		}
		rawHdr, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			rejectJWT(w)
			return
		}
		var hdr map[string]any
		if json.Unmarshal(rawHdr, &hdr) != nil {
			rejectJWT(w)
			return
		}
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			rejectJWT(w)
			return
		}
		switch hdr["alg"] {
		case "RS256":
			digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			if rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, digest[:], sig) == nil {
				acceptJWT(w)
				return
			}
		case "HS256":
			if keyPEM != nil {
				mac := hmac.New(sha256.New, keyPEM)
				mac.Write([]byte(parts[0] + "." + parts[1]))
				if hmac.Equal(mac.Sum(nil), sig) {
					acceptJWT(w)
					return
				}
			}
		}
		rejectJWT(w)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func acceptJWT(w http.ResponseWriter) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("TOP SECRET DASHBOARD DATA for the signed-in user"))
}

func rejectJWT(w http.ResponseWriter) {
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte("unauthorized"))
}

// runTestJWT builds an execute-phase agent whose engagement carries
// jwtPublicKey, dispatches one approved test_jwt call and returns the dispatch
// output plus the recorded findings.
func runTestJWT(t *testing.T, srv *httptest.Server, realToken, jwtPublicKey string) (string, []finding.Finding) {
	t.Helper()
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 30)
	store := finding.NewStore()
	item := plan.Item{Class: "jwt-forgery", Target: srv.URL + "/me", Status: plan.StatusApproved}
	ag := New(nil, eng, store, recon.Surface{}, []config.Account{{ID: "alice", BearerToken: realToken}}, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{},
		PhaseOptions{Phase: "execute", Plan: []plan.Item{item}, AllowDestructive: true, JWTPublicKey: jwtPublicKey})

	out, err := ag.dispatch(context.Background(), call("1", "test_jwt", map[string]string{"target": srv.URL + "/me"}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused", "the approved switch-gated check must run")
	assert.Greater(t, eng.RequestsUsed(), 0)
	return out, store.List()
}

// TestTestJWT_ConfiguredPublicKeyReachesCheck pins the wiring end to end: with
// jwt_public_key set, the key-confusion forgery is proven Critical; with the
// SAME target and no configured key (and no JWKS published) nothing is recorded,
// so the finding can only have come from the configured value.
func TestTestJWT_ConfiguredPublicKeyReachesCheck(t *testing.T) {
	priv, pemBytes := keyConfusionPEM(t)
	real := makeRS256Token(t, priv, map[string]any{"sub": "alice", "role": "user"})

	t.Run("configured", func(t *testing.T) {
		srv := keyConfusionServer(t, priv, pemBytes)
		out, findings := runTestJWT(t, srv, real, string(pemBytes))
		require.Len(t, findings, 1, "the configured public key must reach the check and prove the forgery")
		assert.Equal(t, "jwt-forgery", findings[0].Class)
		assert.Equal(t, "critical", findings[0].Severity)
		assert.False(t, findings[0].Unverified)
		assert.Contains(t, strings.ToLower(findings[0].Title), "confusion")
		assert.Contains(t, out, "recorded")
	})

	t.Run("not configured", func(t *testing.T) {
		srv := keyConfusionServer(t, priv, pemBytes)
		_, findings := runTestJWT(t, srv, real, "")
		assert.Empty(t, findings, "with no key source the forgery is skipped, so nothing may be recorded")
	})
}
