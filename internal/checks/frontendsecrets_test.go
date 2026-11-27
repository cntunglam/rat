package checks

import (
	"testing"

	"github.com/lamcao/aipentest/internal/recon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClassifySecret_Publishable(t *testing.T) {
	for _, v := range []string{
		"pk_live_51H8abcdefghijklmnop",
		"pk_test_51H8abcdefghijklmnop",
		"AIzaSyA1234567890abcdefghijklmnopqrstuv",
		"6LcAbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
	} {
		class, sev := ClassifySecret(recon.SecretCandidate{Value: v, Kind: "api_key"})
		assert.Equal(t, Publishable, class, v)
		assert.Empty(t, sev, v)
	}
	// Firebase web config apiKey is AIza..., covered by the value rule.
	class, _ := ClassifySecret(recon.SecretCandidate{Value: "AIzaSyA1234567890abcdefghijklmnopqrstuv", Kind: "firebase_apikey"})
	assert.Equal(t, Publishable, class)
}

func TestClassifySecret_MapboxPublicTokenPublishable(t *testing.T) {
	class, sev := ClassifySecret(recon.SecretCandidate{Value: "pk.eyJ1IjoiZXhhbXBsZSIsImEiOiJhYmMxMjMifQ.abcdEFGH", Kind: "token"})
	assert.Equal(t, Publishable, class)
	assert.Empty(t, sev)
}

func TestClassifySecret_FirebaseKindDoesNotMaskSensitiveValue(t *testing.T) {
	for _, v := range []string{"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", "AKIAIOSFODNN7EXAMPLE", "sk_live_51H8abcdefghijklmnop"} {
		class, sev := ClassifySecret(recon.SecretCandidate{Value: v, Kind: "firebase_admin"})
		assert.Equal(t, Sensitive, class, v)
		assert.Equal(t, "critical", sev, v)
	}
}

func TestClassifySecret_Sensitive(t *testing.T) {
	cases := []struct{ v, sev string }{
		{"sk_live_51H8abcdefghijklmnop", "critical"},
		{"rk_live_51H8abcdefghijklmnop", "critical"},
		{"AKIAIOSFODNN7EXAMPLE", "critical"},
		{"-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----", "critical"},
		{"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", "critical"},
		{"ghp_abcdefghijklmnopqrstuvwxyz0123456789", "high"},
		{"github_pat_11ABCDEFG0abcdefghijkl_mnop", "high"},
		{"xoxb-not-a-real-token", "high"},
		{"xoxp-not-a-real-token", "high"},
	}
	for _, tc := range cases {
		class, sev := ClassifySecret(recon.SecretCandidate{Value: tc.v, Kind: "x"})
		assert.Equal(t, Sensitive, class, tc.v)
		assert.Equal(t, tc.sev, sev, tc.v)
	}
	class, sev := ClassifySecret(recon.SecretCandidate{Value: "Zk3pQ9vL2xR8mT5wN7bY4cH1", Kind: "client_secret"})
	assert.Equal(t, Sensitive, class)
	assert.Equal(t, "high", sev)
}

func TestClassifySecret_Unknown(t *testing.T) {
	for _, c := range []recon.SecretCandidate{
		{Value: "Zk3pQ9vL2xR8mT5wN7bY4cH1", Kind: "generic"},
		{Value: "Zk3pQ9vL2xR8mT5wN7bY4cH1", Kind: ""},
		{Value: "aaaaaaaaaaaaaaaaaaaaaaaa", Kind: "password"}, // low entropy
	} {
		class, sev := ClassifySecret(c)
		assert.Equal(t, Unknown, class, c.Value)
		assert.Empty(t, sev)
	}
}

func TestFrontendSecretFindings_SplitsSensitiveFromPublishableAndUnknown(t *testing.T) {
	s := recon.Surface{FrontendSecrets: []recon.SecretCandidate{
		{Value: "pk_live_51H8abcdefghijklmnop", Kind: "stripe", SourceURL: "https://a/app.js"},
		{Value: "sk_live_51H8abcdefghijklmnop", Kind: "stripe", SourceURL: "https://a/app.js"},
		{Value: "Zk3pQ9vL2xR8mT5wN7bY4cH1", Kind: "generic", SourceURL: "https://a/b.js"},
	}}
	sens, unk := FrontendSecretFindings(s)
	require.Len(t, sens, 1)
	require.Len(t, unk, 1)
	assert.Equal(t, "exposed-secret", sens[0].Class)
	assert.Equal(t, "critical", sens[0].Severity)
	assert.Equal(t, "Zk3pQ9vL2xR8mT5wN7bY4cH1", unk[0].Value)
}

func TestFrontendSecretFindings_FindingHasSourceAndKind(t *testing.T) {
	s := recon.Surface{FrontendSecrets: []recon.SecretCandidate{
		{Value: "AKIAIOSFODNN7EXAMPLE", Kind: "aws", SourceURL: "https://a/app.js"},
	}}
	sens, _ := FrontendSecretFindings(s)
	require.Len(t, sens, 1)
	f := sens[0]
	assert.Equal(t, "https://a/app.js", f.Endpoint)
	assert.Equal(t, "Exposed aws in frontend asset", f.Title)
	assert.NotEmpty(t, f.Consequence)
	assert.NotEmpty(t, f.Remediation)
	require.Len(t, f.Evidence, 1)
	assert.Equal(t, "aws secret candidate found in served frontend asset", f.Evidence[0].Note)
	assert.Equal(t, "AKIAIOSFODNN7EXAMPLE", f.Evidence[0].Response.Body)
}
