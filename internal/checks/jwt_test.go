package checks

import (
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

// Fixed JWT building blocks reused across tests. These are the literal
// base64url segments for header {"alg":"HS256","typ":"JWT"} and payload
// {"sub":"1234567890","name":"John Doe","iat":1516239022}.
const (
	testHeaderSeg  = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
	testPayloadSeg = "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
	// HMAC-SHA256(secret="secret", testHeaderSeg+"."+testPayloadSeg), RawURLEncoding.
	testSigSeg = "XbPfbIHMI6arZ3Y922BhjWgQzWXcXNrz0ogtVhfEd2o"
	testToken  = testHeaderSeg + "." + testPayloadSeg + "." + testSigSeg
)

func TestParseJWT_RoundTrip(t *testing.T) {
	j, err := parseJWT(testToken)
	if err != nil {
		t.Fatalf("parseJWT returned error: %v", err)
	}
	if j.headerSeg != testHeaderSeg || j.payloadSeg != testPayloadSeg || j.sigSeg != testSigSeg {
		t.Fatalf("segments mismatch: got %q.%q.%q", j.headerSeg, j.payloadSeg, j.sigSeg)
	}
	if got := j.headerSeg + "." + j.payloadSeg + "." + j.sigSeg; got != testToken {
		t.Fatalf("recombined token mismatch: %q", got)
	}
	if alg, _ := j.header["alg"].(string); alg != "HS256" {
		t.Fatalf("header alg = %v, want HS256", j.header["alg"])
	}
	if sub, _ := j.payload["sub"].(string); sub != "1234567890" {
		t.Fatalf("payload sub = %v, want 1234567890", j.payload["sub"])
	}
}

func TestParseJWT_Malformed(t *testing.T) {
	for _, tok := range []string{"a.b", "a.b.c.d", "!!.!!.x", ""} {
		if _, err := parseJWT(tok); err == nil {
			t.Errorf("parseJWT(%q) = nil error, want error", tok)
		}
	}
}

func TestIsJWT(t *testing.T) {
	if !isJWT(testToken) {
		t.Errorf("isJWT(real HS256 token) = false, want true")
	}
	for _, s := range []string{
		"opaque-token",
		"550e8400-e29b-41d4-a716-446655440000",
		"a.b.c", // 3 segments but header is not JSON with alg
	} {
		if isJWT(s) {
			t.Errorf("isJWT(%q) = true, want false", s)
		}
	}
}

func TestForgeAlgNone(t *testing.T) {
	j, err := parseJWT(testToken)
	if err != nil {
		t.Fatalf("parseJWT: %v", err)
	}
	toks := j.forgeAlgNone()
	if len(toks) != 3 {
		t.Fatalf("forgeAlgNone returned %d tokens, want 3", len(toks))
	}
	wantAlgs := map[string]bool{"none": false, "None": false, "NONE": false}
	for _, tok := range toks {
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			t.Fatalf("token %q does not have 3 segments", tok)
		}
		if parts[2] != "" {
			t.Errorf("token %q signature segment not empty: %q", tok, parts[2])
		}
		if parts[1] != testPayloadSeg {
			t.Errorf("token %q payload segment = %q, want original %q", tok, parts[1], testPayloadSeg)
		}
		hdr, err := b64urlDecode(parts[0])
		if err != nil {
			t.Fatalf("decode header of %q: %v", tok, err)
		}
		var m map[string]any
		if err := json.Unmarshal(hdr, &m); err != nil {
			t.Fatalf("header not JSON: %v", err)
		}
		alg, _ := m["alg"].(string)
		if _, ok := wantAlgs[alg]; !ok {
			t.Errorf("unexpected alg %q", alg)
		}
		wantAlgs[alg] = true
		if typ, _ := m["typ"].(string); typ != "JWT" {
			t.Errorf("typ not preserved in %q: %v", tok, m["typ"])
		}
	}
	for alg, seen := range wantAlgs {
		if !seen {
			t.Errorf("alg %q not produced", alg)
		}
	}
}

func TestForgeClaimKeepSig(t *testing.T) {
	j, err := parseJWT(testToken)
	if err != nil {
		t.Fatalf("parseJWT: %v", err)
	}
	tok, err := j.forgeClaimKeepSig(map[string]any{"role": "admin"})
	if err != nil {
		t.Fatalf("forgeClaimKeepSig: %v", err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q does not have 3 segments", tok)
	}
	if parts[0] != testHeaderSeg {
		t.Errorf("header segment changed: %q", parts[0])
	}
	if parts[2] != testSigSeg {
		t.Errorf("sig segment changed: got %q, want %q", parts[2], testSigSeg)
	}
	payload, err := b64urlDecode(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		t.Fatalf("payload not valid JSON: %v", err)
	}
	if role, _ := m["role"].(string); role != "admin" {
		t.Errorf("role = %v, want admin", m["role"])
	}
	if sub, _ := m["sub"].(string); sub != "1234567890" {
		t.Errorf("original claim sub lost: %v", m["sub"])
	}
}

func TestSignHS256_KnownVector(t *testing.T) {
	got := signHS256(testHeaderSeg, testPayloadSeg, "secret")
	if got != testToken {
		t.Fatalf("signHS256 = %q, want %q", got, testToken)
	}
}

func TestCrackHS256_FindsWeak(t *testing.T) {
	// Token signed with the weak secret "secret".
	j, err := parseJWT(testToken)
	if err != nil {
		t.Fatalf("parseJWT: %v", err)
	}
	secret, ok := j.crackHS256(defaultWeakSecrets)
	if !ok {
		t.Fatalf("crackHS256 failed to crack token signed with weak secret")
	}
	if secret != "secret" {
		t.Errorf("cracked secret = %q, want %q", secret, "secret")
	}

	// Token signed with a 32-byte random secret must not be cracked.
	rnd := make([]byte, 32)
	if _, err := rand.Read(rnd); err != nil {
		t.Fatalf("rand: %v", err)
	}
	strongTok := signHS256(testHeaderSeg, testPayloadSeg, string(rnd))
	js, err := parseJWT(strongTok)
	if err != nil {
		t.Fatalf("parseJWT strong: %v", err)
	}
	if secret, ok := js.crackHS256(defaultWeakSecrets); ok {
		t.Errorf("crackHS256 unexpectedly cracked strong token with %q", secret)
	}
}

func TestForgeHS256Resign_Verifies(t *testing.T) {
	j, err := parseJWT(testToken)
	if err != nil {
		t.Fatalf("parseJWT: %v", err)
	}
	secret, ok := j.crackHS256(defaultWeakSecrets)
	if !ok {
		t.Fatalf("expected to crack secret")
	}
	tok, err := j.forgeHS256Resign(secret, map[string]any{"role": "admin"})
	if err != nil {
		t.Fatalf("forgeHS256Resign: %v", err)
	}
	// Verify signature under the cracked secret.
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q does not have 3 segments", tok)
	}
	if signHS256(parts[0], parts[1], secret) != tok {
		t.Fatalf("resigned token does not verify under secret %q", secret)
	}
	// Carries the edited claim.
	fj, err := parseJWT(tok)
	if err != nil {
		t.Fatalf("parseJWT forged: %v", err)
	}
	if role, _ := fj.payload["role"].(string); role != "admin" {
		t.Errorf("forged payload role = %v, want admin", fj.payload["role"])
	}
	if alg, _ := fj.header["alg"].(string); alg != "HS256" {
		t.Errorf("forged header alg = %v, want HS256", fj.header["alg"])
	}
}
