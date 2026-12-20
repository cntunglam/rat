package checks

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the two advanced forgery families of CheckJWTForgery:
// RS256->HS256 key confusion (key material from a mined JWKS or from the
// configured jwt_public_key) and "kid" injection (an empty-key read, then the
// known bytes of an in-scope static asset). Both are proven by the SAME replay
// differential as the existing families — authed differs from unauth AND from
// junk, and the forged response matches authed — and both stay inside the
// switch-gated jwt-forgery class.

// --- RSA / key helpers -------------------------------------------------------

// newRSAKey generates a target's signing key for a test.
func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return priv
}

// makeRS256 mints a real RS256 JWT for payload carrying kid, signed by priv.
func makeRS256(t *testing.T, priv *rsa.PrivateKey, kid string, payload map[string]any) string {
	t.Helper()
	hdr, err := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	require.NoError(t, err)
	pl, err := json.Marshal(payload)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte(b64urlEncode(hdr) + "." + b64urlEncode(pl)))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	require.NoError(t, err)
	return b64urlEncode(hdr) + "." + b64urlEncode(pl) + "." + b64urlEncode(sig)
}

// publicPEM returns the PKIX PEM bytes of priv's public key: exactly the bytes
// rsaPublicKeyPEM rebuilds from the JWK members, and therefore the HMAC key a
// key-confusion forgery signs with.
func publicPEM(t *testing.T, priv *rsa.PrivateKey) []byte {
	t.Helper()
	pemBytes, err := rsaPublicKeyPEM(b64urlEncode(priv.N.Bytes()), b64urlEncode(big.NewInt(int64(priv.E)).Bytes()))
	require.NoError(t, err)
	return pemBytes
}

// jwksBody renders the JWKS document publishing pub under kid.
func jwksBody(pub *rsa.PublicKey, kid string) string {
	doc := jwksDoc{Keys: []jwkEntry{{
		Kty: "RSA", Kid: kid, Use: "sig", Alg: "RS256",
		N: b64urlEncode(pub.N.Bytes()),
		E: b64urlEncode(big.NewInt(int64(pub.E)).Bytes()),
	}}}
	b, err := json.Marshal(doc)
	if err != nil {
		return ""
	}
	return string(b)
}

// validRS256 reports whether j carries a signature made by priv over its own
// header/payload segments (what a correct RS256 verifier checks).
func validRS256(j *jwt, priv *rsa.PrivateKey) bool {
	sig, err := b64urlDecode(j.sigSeg)
	if err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(j.headerSeg + "." + j.payloadSeg))
	return rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, digest[:], sig) == nil
}

// validHS256Key reports whether j is an HS256 token whose signature was made
// with the raw key bytes (what a key-confused verifier computes).
func validHS256Key(j *jwt, key []byte) bool {
	alg, _ := j.header["alg"].(string)
	return alg == "HS256" && sigSegOf(signHS256Bytes(j.headerSeg, j.payloadSeg, key)) == j.sigSeg
}

// kidNames reports whether the token's "kid" names path (by suffix), which is how
// a vulnerable verifier resolves a kid to the file it reads.
func kidNames(j *jwt, path string) bool {
	kid, _ := j.header["kid"].(string)
	return strings.HasSuffix(kid, path)
}

// kidOf returns the "kid" header of a token ("" when absent).
func kidOf(token string) string {
	j, err := parseJWT(token)
	if err != nil {
		return ""
	}
	kid, _ := j.header["kid"].(string)
	return kid
}

// --- observation helpers (mutex-guarded: handlers run on server goroutines) ---

// counter counts how often a fake endpoint was hit.
type counter struct {
	mu sync.Mutex
	n  int
}

func (c *counter) inc() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
}

func (c *counter) get() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// acceptedToken records what the last ACCEPTED token looked like, so a test can
// assert the winning forgery's shape (alg, kid, edited claim) even though the
// finding itself carries no token value.
type acceptedToken struct {
	mu    sync.Mutex
	alg   string
	kid   string
	role  string
	count counter
}

func (a *acceptedToken) record(j *jwt) {
	a.mu.Lock()
	a.alg, _ = j.header["alg"].(string)
	a.kid, _ = j.header["kid"].(string)
	a.role, _ = j.payload["role"].(string)
	a.mu.Unlock()
	a.count.inc()
}

func (a *acceptedToken) last() (alg, kid, role string, count int) {
	a.mu.Lock()
	alg, kid, role = a.alg, a.kid, a.role
	a.mu.Unlock()
	return alg, kid, role, a.count.get()
}

// offeredTokens records the (alg, kid) of every token a fake verifier was
// offered, so a test can assert which forgery families were attempted — or that
// one was skipped without a single probe. A key-confusion forgery is the HS256
// token that KEPT the original kid; a kid-injection forgery is the HS256 token
// carrying an injected kid.
type offeredTokens struct {
	mu   sync.Mutex
	algs []string
	kids []string
}

func (s *offeredTokens) record(j *jwt) {
	alg, _ := j.header["alg"].(string)
	kid, _ := j.header["kid"].(string)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.algs = append(s.algs, alg)
	s.kids = append(s.kids, kid)
}

func (s *offeredTokens) hasAlg(alg string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.algs {
		if a == alg {
			return true
		}
	}
	return false
}

func (s *offeredTokens) has(alg, kid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.algs {
		if s.algs[i] == alg && s.kids[i] == kid {
			return true
		}
	}
	return false
}

// --- fake target -------------------------------------------------------------

// fakeJWTVerifier is a fake target for the advanced forgery families. It always
// verifies RS256 with priv and always answers a rejected request with loginBody
// (401), so the replay differential holds. Each optional field models exactly one
// misconfiguration:
//
//	serveJWKS  publish the key set at /.well-known/jwks.json (else 404)
//	hs256Key   accept an HS256 token signed with these bytes (key confusion)
//	kidKey     resolve an injected "kid" to key bytes (kid injection)
//	assetPath  serve a static asset (assetBody), counting its fetches
type fakeJWTVerifier struct {
	priv *rsa.PrivateKey
	kid  string

	serveJWKS bool
	hs256Key  []byte
	kidKey    func(j *jwt) ([]byte, bool)
	assetPath string
	assetBody string
	loginBody string

	seen        offeredTokens
	accepted    acceptedToken
	jwksFetches counter
	assetHits   counter
}

func (v *fakeJWTVerifier) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == jwksPath {
			v.jwksFetches.inc()
			if !v.serveJWKS {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(jwksBody(&v.priv.PublicKey, v.kid)))
			return
		}
		if v.assetPath != "" && r.URL.Path == v.assetPath {
			v.assetHits.inc()
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(v.assetBody))
			return
		}
		j, err := parseJWT(tokenFrom(r))
		if err != nil {
			rejectLogin(w, v.loginBody)
			return
		}
		v.seen.record(j)
		if v.kidKey != nil && kidOf(tokenFrom(r)) != "" {
			if key, ok := v.kidKey(j); ok && validHS256Key(j, key) {
				v.accepted.record(j)
				authedOK(w)
				return
			}
		}
		if validRS256(j, v.priv) {
			v.accepted.record(j)
			authedOK(w)
			return
		}
		if v.hs256Key != nil && validHS256Key(j, v.hs256Key) {
			v.accepted.record(j)
			authedOK(w)
			return
		}
		rejectLogin(w, v.loginBody)
	}
}

// rejectLogin answers 401 with the login-page body, which may reference the
// static assets the check mines for a known-bytes kid target.
func rejectLogin(w http.ResponseWriter, body string) {
	w.WriteHeader(http.StatusUnauthorized)
	if body == "" {
		body = "unauthorized"
	}
	_, _ = w.Write([]byte(body))
}

// --- D1: RS256->HS256 key confusion ------------------------------------------

// TestJWTForgery_KeyConfusionFromMinedJWKS pins the classic misconfiguration:
// the target publishes its RS256 key at /.well-known/jwks.json, verifies RS256
// properly, but ALSO accepts an HS256 token signed with that same public key.
// The check mines the JWKS through the engine (matched by kid), forges HS256,
// and the existing replay differential proves it Critical.
func TestJWTForgery_KeyConfusionFromMinedJWKS(t *testing.T) {
	priv := newRSAKey(t)
	v := &fakeJWTVerifier{priv: priv, kid: "k1", serveJWKS: true, hs256Key: publicPEM(t, priv)}
	eng, base := engineForServer(t, v.handler())
	real := makeRS256(t, priv, "k1", map[string]any{"sub": "alice", "role": "user"})

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc)
	require.NoError(t, err)
	assert.Equal(t, "jwt-forgery", f.Class, "the key-confusion forgery stays in the existing switch-gated class")
	assert.Equal(t, "critical", f.Severity)
	assert.False(t, f.Unverified)
	assert.Empty(t, f.Verification)
	assert.Contains(t, strings.ToLower(f.Title), "confusion")
	assert.Contains(t, f.Consequence, "public key")

	// The winning forgery is an HS256 token that kept the original kid and
	// carried the privilege edit: accepted, not merely sent.
	alg, kid, role, count := v.accepted.last()
	assert.Equal(t, "HS256", alg)
	assert.Equal(t, "k1", kid, "the forged header must keep the kid the verifier selects its key by")
	assert.Equal(t, "admin", role)
	assert.Equal(t, 2, count, "exactly the real token and the forgery were accepted")

	// The JWKS was mined through the engine exactly once, and the evidence keeps
	// the full differential without any token value.
	assert.Equal(t, 1, v.jwksFetches.get(), "the JWKS must be fetched exactly once, through the engine")
	assert.True(t, v.seen.has("HS256", "k1"), "an HS256 forgery keeping the original kid must have been attempted")
	require.Len(t, f.Evidence, 4)
	assert.Contains(t, f.Evidence[3].Note, "key-confusion")
	assert.Contains(t, f.Evidence[3].Note, jwksPath)
	assertNoToken(t, f, real)
}

// TestJWTForgery_KeyConfusionFromConfigKey pins the configured key source: the
// target publishes NO usable JWKS, so the key material comes from the operator's
// jwt_public_key. Inline PEM and a file:// path must both work.
func TestJWTForgery_KeyConfusionFromConfigKey(t *testing.T) {
	priv := newRSAKey(t)
	pemBytes := publicPEM(t, priv)

	for _, tc := range []struct {
		name string
		// ref builds the config value from the PEM bytes: inline text, or a
		// file:// reference to a file holding them.
		ref func(t *testing.T, pemBytes []byte) PublicKeyRef
	}{
		{name: "inline PEM", ref: func(t *testing.T, p []byte) PublicKeyRef { return PublicKeyRef(p) }},
		{name: "file:// path", ref: func(t *testing.T, p []byte) PublicKeyRef {
			path := filepath.Join(t.TempDir(), "jwt.pem")
			require.NoError(t, os.WriteFile(path, p, 0o600))
			return PublicKeyRef("file://" + path)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := &fakeJWTVerifier{priv: priv, kid: "k1", serveJWKS: false, hs256Key: pemBytes}
			eng, base := engineForServer(t, v.handler())
			real := makeRS256(t, priv, "k1", map[string]any{"sub": "alice", "role": "user"})

			f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc, tc.ref(t, pemBytes))
			require.NoError(t, err)
			assert.Equal(t, "jwt-forgery", f.Class)
			assert.Equal(t, "critical", f.Severity)
			assert.False(t, f.Unverified)
			assert.Contains(t, strings.ToLower(f.Title), "confusion")
			require.Len(t, f.Evidence, 4)
			assert.Contains(t, f.Evidence[3].Note, "jwt_public_key", "the evidence must name the configured key source")
			alg, _, role, _ := v.accepted.last()
			assert.Equal(t, "HS256", alg)
			assert.Equal(t, "admin", role)
			assertNoToken(t, f, real)
		})
	}
}

// TestJWTForgery_KeyConfusionRejectedByCorrectVerifier pins the negative: a
// verifier that publishes its JWKS but pins the asymmetric algorithm rejects the
// HS256 forgery. The forgery is attempted (an HS256 token was offered) and no
// finding is produced — and no concern either, since nothing cracked.
func TestJWTForgery_KeyConfusionRejectedByCorrectVerifier(t *testing.T) {
	priv := newRSAKey(t)
	v := &fakeJWTVerifier{priv: priv, kid: "k1", serveJWKS: true, hs256Key: nil}
	eng, base := engineForServer(t, v.handler())
	real := makeRS256(t, priv, "k1", map[string]any{"sub": "alice", "role": "user"})

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc, PublicKeyRef(publicPEM(t, priv)))
	require.NoError(t, err)
	assert.Empty(t, f.Class)
	assert.Empty(t, f.Verification)
	assert.False(t, f.Unverified)
	assert.True(t, v.seen.has("HS256", "k1"), "the key-confusion forgery must still be attempted")
	assert.Equal(t, 1, v.accepted.count.get(), "only the real token may be accepted")
}

// TestJWTForgery_KeyConfusionNoKeySourceSkipped pins the skip path: no JWKS is
// published and no key is configured, so there is no key material to forge with
// and NOT ONE HS256 probe is sent. No finding, no concern, no crash — the
// existing (empty) outcome is unchanged.
func TestJWTForgery_KeyConfusionNoKeySourceSkipped(t *testing.T) {
	priv := newRSAKey(t)
	v := &fakeJWTVerifier{priv: priv, kid: "k1", serveJWKS: false}
	eng, base := engineForServer(t, v.handler())
	real := makeRS256(t, priv, "k1", map[string]any{"sub": "alice", "role": "user"})

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc)
	require.NoError(t, err)
	assert.Empty(t, f.Class)
	assert.Empty(t, f.Verification)
	assert.Equal(t, 1, v.jwksFetches.get(), "the JWKS is looked for once, through the engine")
	assert.False(t, v.seen.has("HS256", "k1"), "with no key source no key-confusion forgery may be attempted")
	assert.True(t, v.seen.hasAlg("HS256"), "the kid-injection family still runs (its HS256 tokens carry an injected kid)")
	assert.Equal(t, 1, v.accepted.count.get(), "only the real token may be accepted")
}

// TestJWTForgery_MalformedConfigKeySkipped pins that an unusable configured key
// (a malformed PEM, a missing file — e.g. a promptable engagement whose config
// was never validated) is skipped: the check neither errors nor crashes, and the
// remaining families still run.
func TestJWTForgery_MalformedConfigKeySkipped(t *testing.T) {
	priv := newRSAKey(t)
	v := &fakeJWTVerifier{priv: priv, kid: "k1", serveJWKS: false}
	eng, base := engineForServer(t, v.handler())
	real := makeRS256(t, priv, "k1", map[string]any{"sub": "alice", "role": "user"})

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc,
		PublicKeyRef("-----BEGIN PUBLIC KEY-----\nbm90LWEta2V5\n-----END PUBLIC KEY-----"),
		PublicKeyRef("file:///nonexistent-rat-test/does-not-exist.pem"),
		PublicKeyRef("not a PEM block at all"),
		PublicKeyRef("   "))
	require.NoError(t, err, "an unusable configured key must never fail the check")
	assert.Empty(t, f.Class)
	assert.False(t, v.seen.has("HS256", "k1"), "no usable key material means no key-confusion forgery")
	assert.True(t, v.seen.hasAlg("none"), "the other forgery families must still run")
}

// TestJWTForgery_SymmetricTokenSkipsKeyConfusion pins that key confusion is only
// attempted for an asymmetric token: an HS256 credential has no public-key
// verifier to confuse, so the JWKS is never even fetched.
func TestJWTForgery_SymmetricTokenSkipsKeyConfusion(t *testing.T) {
	v := &fakeJWTVerifier{priv: newRSAKey(t), kid: "k1", serveJWKS: true}
	eng, base := engineForServer(t, v.handler())
	real := makeHS256(map[string]any{"sub": "alice", "role": "user"}, strongSecret)

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc)
	require.NoError(t, err)
	assert.Empty(t, f.Class)
	assert.Equal(t, 0, v.jwksFetches.get(), "a symmetric token must not trigger a JWKS fetch")
}

// TestSelectJWKSKey pins the deterministic key selection: an exact kid match
// wins, an unmatched kid yields nothing, and a token without a kid only resolves
// when the set holds exactly one RSA signing key (never a guess).
func TestSelectJWKSKey(t *testing.T) {
	sigKey := jwkEntry{Kty: "RSA", Kid: "k1", Use: "sig", Alg: "RS256", N: "ww", E: "AQAB"}
	other := jwkEntry{Kty: "RSA", Kid: "k2", Use: "sig", Alg: "RS256", N: "xA", E: "AQAB"}
	encKey := jwkEntry{Kty: "RSA", Kid: "k3", Use: "enc", N: "xB", E: "AQAB"}
	ecKey := jwkEntry{Kty: "EC", Kid: "k4", Use: "sig", N: "xC", E: "AQAB"}

	assert.Equal(t, &sigKey, selectJWKSKey([]jwkEntry{sigKey, other, encKey, ecKey}, "k1"))
	assert.Nil(t, selectJWKSKey([]jwkEntry{sigKey, other}, "nope"), "an unmatched kid yields no key")
	assert.Nil(t, selectJWKSKey([]jwkEntry{sigKey, other}, ""), "an ambiguous set is refused, never guessed")
	assert.Equal(t, &sigKey, selectJWKSKey([]jwkEntry{sigKey, encKey, ecKey}, ""), "exactly one RSA signing key is deterministic")
	assert.Nil(t, selectJWKSKey(nil, "k1"))
}

// TestRSAPublicKeyPEM pins the JWK->PEM rebuild: the bytes must equal the
// standard PKIX PEM encoding of the same key, since a key-confused verifier
// computes its HMAC over exactly those bytes.
func TestRSAPublicKeyPEM(t *testing.T) {
	priv := newRSAKey(t)
	got, err := rsaPublicKeyPEM(b64urlEncode(priv.N.Bytes()), b64urlEncode(big.NewInt(int64(priv.E)).Bytes()))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(got), "-----BEGIN PUBLIC KEY-----"))
	assert.True(t, strings.HasSuffix(string(got), "-----END PUBLIC KEY-----\n"))

	// The PEM parses back to the same public key.
	block, _ := pem.Decode(got)
	require.NotNil(t, block)
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, &priv.PublicKey, pub)

	_, err = rsaPublicKeyPEM("!!!not-base64url!!!", "AQAB")
	assert.Error(t, err)
	_, err = rsaPublicKeyPEM(b64urlEncode(priv.N.Bytes()), "")
	assert.Error(t, err)
}

// --- D2: kid injection -------------------------------------------------------

// TestJWTForgery_KidInjectionEmptyKey pins the /dev/null family: the verifier
// reads the file its "kid" names, so a kid resolving to an empty read makes it
// verify with an empty HMAC key — which the forged empty-key signature matches.
func TestJWTForgery_KidInjectionEmptyKey(t *testing.T) {
	priv := newRSAKey(t)
	v := &fakeJWTVerifier{priv: priv, kid: "k1", serveJWKS: false, kidKey: func(j *jwt) ([]byte, bool) {
		if kidNames(j, "dev/null") {
			return nil, true // an empty read: /dev/null yields zero bytes
		}
		return nil, false
	}}
	eng, base := engineForServer(t, v.handler())
	real := makeRS256(t, priv, "k1", map[string]any{"sub": "alice", "role": "user"})

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc)
	require.NoError(t, err)
	assert.Equal(t, "jwt-forgery", f.Class)
	assert.Equal(t, "critical", f.Severity)
	assert.False(t, f.Unverified)
	assert.Contains(t, strings.ToLower(f.Title), "kid")
	assert.Contains(t, f.Consequence, "kid")

	alg, kid, role, count := v.accepted.last()
	assert.Equal(t, "HS256", alg)
	assert.True(t, strings.HasSuffix(kid, "dev/null"), "the accepted forgery must carry the injected kid, got %q", kid)
	assert.Equal(t, "admin", role)
	assert.Equal(t, 2, count, "exactly the real token and the forgery were accepted")

	require.Len(t, f.Evidence, 4)
	assert.Contains(t, f.Evidence[3].Note, "kid-injection")
	assert.Contains(t, f.Evidence[3].Note, "dev/null")
	assertNoToken(t, f, real)
}

// TestJWTForgery_KidInjectionStaticAsset pins the known-bytes family: the
// verifier reads the file its "kid" names, and the check learns the bytes of an
// in-scope static asset by fetching it THROUGH the engine (the asset is
// referenced by the login page the rejected probes return).
func TestJWTForgery_KidInjectionStaticAsset(t *testing.T) {
	priv := newRSAKey(t)
	const assetPath = "/assets/app.js"
	assetBody := "console.log('static and byte-stable');\n"
	v := &fakeJWTVerifier{
		priv: priv, kid: "k1", serveJWKS: false,
		assetPath: assetPath, assetBody: assetBody,
		loginBody: `<html><head><script src="/assets/app.js"></script></head><body>please sign in</body></html>`,
		kidKey: func(j *jwt) ([]byte, bool) {
			if kidNames(j, "assets/app.js") {
				return []byte(assetBody), true
			}
			return nil, false
		},
	}
	eng, base := engineForServer(t, v.handler())
	real := makeRS256(t, priv, "k1", map[string]any{"sub": "alice", "role": "user"})

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc)
	require.NoError(t, err)
	assert.Equal(t, "jwt-forgery", f.Class)
	assert.Equal(t, "critical", f.Severity)
	assert.False(t, f.Unverified)
	assert.Contains(t, strings.ToLower(f.Title), "kid")

	alg, kid, role, _ := v.accepted.last()
	assert.Equal(t, "HS256", alg)
	assert.Equal(t, "admin", role)
	assert.True(t, kid == assetPath || kid == kidTraversal+"assets/app.js",
		"the accepted forgery must carry the asset path as kid (plain or traversal spelling), got %q", kid)
	assert.GreaterOrEqual(t, v.assetHits.get(), 1, "the asset bytes must be fetched through the engine")

	require.Len(t, f.Evidence, 4)
	assert.Contains(t, f.Evidence[3].Note, assetPath, "the evidence names where the key material came from")
	assertNoToken(t, f, real)
}

// TestJWTForgery_KidInjectionOffOriginRefusedBeforeFetch pins the scope guard on
// key acquisition: an asset referenced on ANOTHER origin is refused before any
// fetch, so the off-origin server never sees a request. (The engine's own scope
// check is host-based and would also refuse it; the origin guard keeps the
// refusal explicit and costs no request.)
func TestJWTForgery_KidInjectionOffOriginRefusedBeforeFetch(t *testing.T) {
	offOrigin := &counter{}
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offOrigin.inc()
		t.Errorf("the off-origin kid target must never be fetched, got %s", r.URL.Path)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("attacker bytes"))
	}))
	t.Cleanup(evil.Close)

	priv := newRSAKey(t)
	v := &fakeJWTVerifier{
		priv: priv, kid: "k1", serveJWKS: false,
		loginBody: `<html><head><script src="` + evil.URL + `/evil.js"></script></head><body>please sign in</body></html>`,
		kidKey: func(j *jwt) ([]byte, bool) {
			if kidNames(j, "evil.js") {
				return []byte("attacker bytes"), true
			}
			return nil, false
		},
	}
	eng, base := engineForServer(t, v.handler())
	real := makeRS256(t, priv, "k1", map[string]any{"sub": "alice", "role": "user"})

	f, err := CheckJWTForgery(context.Background(), eng, base+"/me", real, headerLoc)
	require.NoError(t, err)
	assert.Empty(t, f.Class, "no forgery may be proven from key material the check refused to fetch")
	assert.Equal(t, 0, offOrigin.get(), "zero requests may reach the off-origin host")
	assert.Equal(t, 0, eng.BlockedOutOfScope(), "the refusal happens before the engine is even asked")
}

// TestKidInjectionAttemptsNoAsset pins that the kid family still runs (empty-key
// spellings only) when no static asset is referenced, and that it never invents
// one: exactly two attempts, both signed with an empty key, no fetch.
func TestKidInjectionAttemptsNoAsset(t *testing.T) {
	priv := newRSAKey(t)
	parsed, err := parseJWT(makeRS256(t, priv, "k1", map[string]any{"sub": "alice", "role": "user"}))
	require.NoError(t, err)
	v := &fakeJWTVerifier{priv: priv, kid: "k1"}
	eng, base := engineForServer(t, v.handler())

	attempts := kidInjectionAttempts(context.Background(), eng, base+"/me", parsed, map[string]any{"role": "admin"}, "no asset references here")
	require.Len(t, attempts, 2)
	for _, a := range attempts {
		assert.Equal(t, "kid-injection", a.class)
		assert.Equal(t, "critical", a.severity)
		j, err := parseJWT(a.token)
		require.NoError(t, err)
		assert.True(t, validHS256Key(j, nil), "an empty-key kid forgery must verify with an empty key")
		assert.Equal(t, "admin", j.payload["role"], "the privilege edit must survive the algorithm switch")
	}
	assert.Equal(t, "/dev/null", kidOf(attempts[0].token))
	assert.Equal(t, kidTraversal+"dev/null", kidOf(attempts[1].token))
	assert.Equal(t, 0, v.assetHits.get())
	assert.Equal(t, 0, eng.RequestsUsed(), "building the empty-key attempts must send no request")
}

// TestMineStaticAsset pins the asset miner's scope guard and its bounds: only the
// target's own origin is fetched, a non-static reference is ignored, and an
// unreadable asset yields nothing.
func TestMineStaticAsset(t *testing.T) {
	fetched := &counter{}
	var servedMu sync.Mutex
	var servedURL string
	setServed := func(u string) { servedMu.Lock(); defer servedMu.Unlock(); servedURL = u }
	getServed := func() string { servedMu.Lock(); defer servedMu.Unlock(); return servedURL }
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		fetched.inc()
		setServed(r.URL.String())
		if r.URL.Path == "/assets/app.js" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("asset bytes"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	ctx := context.Background()

	// An in-scope relative reference is resolved against the target and fetched.
	asset, ok := mineStaticAsset(ctx, eng, base+"/api/me", []string{`<script src="../assets/app.js"></script>`})
	require.True(t, ok)
	assert.Equal(t, "/assets/app.js", asset.path)
	assert.Equal(t, []byte("asset bytes"), asset.bytes)
	assert.Equal(t, 1, fetched.get())
	assert.Equal(t, "/assets/app.js", getServed())

	// An off-origin reference is refused before any fetch.
	asset, ok = mineStaticAsset(ctx, eng, base+"/api/me", []string{`<script src="https://cdn.example.com/a.js"></script>`})
	assert.False(t, ok)
	assert.Empty(t, asset.bytes)
	assert.Equal(t, 1, fetched.get(), "an off-origin reference must cost no request")

	// A non-static reference and an unreadable asset yield nothing.
	_, ok = mineStaticAsset(ctx, eng, base+"/api/me", []string{`<a href="/api/other">x</a>`})
	assert.False(t, ok)
	_, ok = mineStaticAsset(ctx, eng, base+"/api/me", []string{`<script src="/missing.js"></script>`})
	assert.False(t, ok)
	assert.Equal(t, 2, fetched.get())
}

// An asset whose body sits at the engine's 1 MiB evidence cap may be truncated;
// truncated bytes can never match as known-key HMAC material, so the miner must
// skip the candidate instead of building a guaranteed-failed forgery.
func TestMineStaticAsset_SkipsAssetAtEvidenceCap(t *testing.T) {
	fetched := &counter{}
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		fetched.inc()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 1<<20)) // exactly at maxAssetBytes
	})
	asset, ok := mineStaticAsset(context.Background(), eng, base+"/api/me", []string{`<script src="/assets/big.js"></script>`})
	assert.False(t, ok, "an asset at the evidence cap must be skipped")
	assert.Empty(t, asset.bytes)
	assert.Equal(t, 1, fetched.get(), "the candidate is fetched once, then rejected at the cap")
}
