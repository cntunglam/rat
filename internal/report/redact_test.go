package report

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// credFinding is a verified finding whose evidence carries live account
// credentials in the request/response headers and credential-named parameters
// in the URL, Endpoint and Note.
func credFinding() finding.Finding {
	return finding.Finding{
		Title: "IDOR on orders", Class: "broken-access-control", Severity: "high",
		Endpoint: "http://t/api/orders/2?api_key=LIVEKEY123", Consequence: "c", Remediation: "r",
		Active: true, Verification: "verified",
		Evidence: []finding.Evidence{{
			Request: finding.CapturedRequest{
				Method: "GET", URL: "http://t/api/orders/2?access_token=URLTOKEN999",
				Headers: map[string]string{
					"Authorization": "Bearer SECRET-TOKEN",
					"Cookie":        "session=SECRET",
					"Accept":        "application/json",
				},
				Body: "request-body",
			},
			Response: finding.CapturedResponse{
				Status:  200,
				Headers: map[string]string{"Set-Cookie": "session=SECRET; HttpOnly", "Content-Type": "application/json"},
				Body:    "response-body",
			},
			Note: "capture token=NOTETOKEN",
		}},
	}
}

// loginBypassFinding has the evidence shape CheckLoginSQLiBypass produces: the
// replayed request body carries the captured real password and the response
// body carries the session JWT the server issued.
func loginBypassFinding() finding.Finding {
	return finding.Finding{
		Title: "SQL injection authentication bypass on http://t/login", Class: "sql-injection", Severity: "critical",
		Endpoint: "http://t/login", Consequence: "c", Remediation: "r",
		Active: true, Verification: "verified",
		Evidence: []finding.Evidence{{
			Request: finding.CapturedRequest{
				Method: "POST", URL: "http://t/login",
				Headers: map[string]string{"Content-Type": "application/json"},
				Body:    `{"email":"user@example.com","password":"Pw!23456","username":"' OR 1=1--"}`,
			},
			Response: finding.CapturedResponse{
				Status:  200,
				Headers: map[string]string{"Content-Type": "application/json"},
				Body:    `{"token":"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig-value"}`,
			},
			Note: "the same request with the username replaced by a SQL tautology authenticated successfully",
		}},
	}
}

// secretFinding is a frontend-secret exposure: for this class the evidence
// body IS the raw secret value.
func secretFinding() finding.Finding {
	return finding.Finding{
		Title: "Exposed stripe key", Class: "exposed-secret", Severity: "high",
		Endpoint: "http://t/app.js#12345678", Consequence: "c", Remediation: "r",
		Active: true, Verification: "verified",
		Evidence: []finding.Evidence{{
			Note:     "stripe secret candidate found in served frontend asset",
			Response: finding.CapturedResponse{Status: 200, Body: "sk-live-SUPERSECRETVALUE"},
		}},
	}
}

func TestRedactFinding_MasksCredentialHeadersKeepsReproData(t *testing.T) {
	orig := credFinding()
	got := RedactFinding(orig)

	req := got.Evidence[0].Request
	assert.Equal(t, "Bearer [REDACTED]", req.Headers["Authorization"])
	assert.Equal(t, "[REDACTED]", req.Headers["Cookie"])
	assert.Equal(t, "[REDACTED]", got.Evidence[0].Response.Headers["Set-Cookie"])
	assert.Equal(t, "application/json", req.Headers["Accept"], "non-sensitive headers survive")

	// Credential-named parameters are masked by key name while the path stays
	// reproducible.
	assert.Equal(t, "http://t/api/orders/2?access_token=[REDACTED]", req.URL)
	assert.Equal(t, "http://t/api/orders/2?api_key=[REDACTED]", got.Endpoint)
	assert.Equal(t, "capture token=[REDACTED]", got.Evidence[0].Note)

	// Reproduction data is retained.
	assert.Equal(t, "GET", req.Method)
	assert.Equal(t, 200, got.Evidence[0].Response.Status)
	assert.Equal(t, "request-body", req.Body)
	assert.Equal(t, "response-body", got.Evidence[0].Response.Body)

	// The input is never mutated: the in-memory store keeps the raw capture.
	assert.Equal(t, "Bearer SECRET-TOKEN", orig.Evidence[0].Request.Headers["Authorization"])
	assert.Contains(t, orig.Evidence[0].Request.URL, "URLTOKEN999")
	assert.Contains(t, orig.Endpoint, "LIVEKEY123")
}

// A login-SQLi bypass capture carries the real password in the request body
// and the issued session JWT in the response body: both must be masked for
// EVERY class, not only the secret-exposure ones.
func TestRedactFinding_MasksLoginPasswordAndJWTInBodies(t *testing.T) {
	got := RedactFinding(loginBypassFinding())
	req := got.Evidence[0].Request.Body
	resp := got.Evidence[0].Response.Body

	assert.NotContains(t, req, "Pw!23456")
	assert.NotContains(t, req, "user@example.com")
	assert.Contains(t, req, "password")
	assert.Contains(t, req, "[REDACTED]")
	assert.NotContains(t, resp, "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9")
	assert.NotContains(t, resp, "sig-value")
	assert.Contains(t, resp, "[REDACTED]")
	// The injection payload is not a credential and stays reproducible.
	assert.Contains(t, req, "OR 1=1")

	// Re-redaction is byte-stable: results.json is redacted at save and
	// re-redacted at render, and the marker segments must survive both passes.
	assert.Equal(t, got, RedactFinding(got))
}

func TestRedactFinding_MasksSecretExposureBody(t *testing.T) {
	got := RedactFinding(secretFinding())
	body := got.Evidence[0].Response.Body
	assert.NotContains(t, body, "SUPERSECRET", "the usable middle of the secret must not survive")
	assert.Contains(t, body, "sk-l", "a >=24-rune value keeps the first 4 runes")
	assert.Contains(t, body, "ALUE", "a >=24-rune value keeps the last 4 runes")
	assert.Contains(t, body, "sha256:", "the fingerprint keeps a sha256 prefix")
	assert.Contains(t, body, "[REDACTED", "the mask is marked as a redaction")

	// Masking is idempotent: results.json is redacted on save and the report
	// export redacts again on render.
	assert.Equal(t, body, MaskSecretBody(body))
	assert.Equal(t, got, RedactFinding(got))

	// A non-secret-exposure class keeps a credential-free body verbatim.
	plain := credFinding()
	assert.Equal(t, "response-body", RedactFinding(plain).Evidence[0].Response.Body)
}

func TestMaskSecretBody_EdgesOnlyForLongValues(t *testing.T) {
	// Below 24 runes the edge characters plus the 32-bit hash prefix would
	// shrink a short secret's brute-force space enough to recover it: masked
	// whole, no edges.
	short := MaskSecretBody("sk-live-SUPERSECRETVALU") // 23 runes
	assert.NotContains(t, short, "sk-l")
	assert.NotContains(t, short, "ETVALU")
	assert.Contains(t, short, "sha256:")
	assert.NotContains(t, MaskSecretBody("abcd1234"), "abcd1234")
	assert.Equal(t, "", MaskSecretBody(""))

	// At 24 runes the edges are shown.
	assert.Contains(t, MaskSecretBody("sk-live-SUPERSECRETVALUE"), "sk-l")
}

func TestMaskSecretBody_RuneSafeSlicing(t *testing.T) {
	// A multi-byte rune straddling the byte-4 boundary must not be split into
	// invalid UTF-8.
	v := "abcdefghijklmnopqrstuvw秘" // 24 runes, last one multi-byte
	require.Equal(t, 24, utf8.RuneCountInString(v))
	mask := MaskSecretBody(v)
	assert.True(t, utf8.ValidString(mask), "the mask must be valid UTF-8")
	assert.Contains(t, mask, "uvw秘")
	assert.NotContains(t, mask, "efghijklmnop")

	multi := MaskSecretBody(strings.Repeat("日本語秘", 7))
	assert.True(t, utf8.ValidString(multi))
	assert.Contains(t, multi, "日本語秘")
}

func TestRender_RedactsCredentialsInAllArtifacts(t *testing.T) {
	store := finding.NewStore()
	store.Add(context.Background(), credFinding())
	store.Add(context.Background(), loginBypassFinding())
	store.Add(context.Background(), secretFinding())

	dir := filepath.Join(t.TempDir(), "report-out")
	require.NoError(t, Render(store, RunStats{}, dir))

	for _, name := range []string{"findings.json", "report.md", "report.html"} {
		body, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		for _, secret := range []string{
			"SECRET-TOKEN", "session=SECRET", "SUPERSECRETVALUE",
			"URLTOKEN999", "LIVEKEY123", "NOTETOKEN",
			"Pw!23456", "user@example.com", "eyJhbGciOiJSUzI1NiIs", "sig-value",
		} {
			assert.NotContains(t, string(body), secret, name)
		}
		assert.Contains(t, string(body), "[REDACTED", name+": the redaction marker must be visible")
	}

	js, err := os.ReadFile(filepath.Join(dir, "findings.json"))
	require.NoError(t, err)
	// The machine-readable export keeps the reproduction metadata.
	assert.Contains(t, string(js), `"method": "GET"`)
	assert.Contains(t, string(js), `"url": "http://t/api/orders/2?access_token=[REDACTED]"`)
	assert.Contains(t, string(js), `"status": 200`)
	assert.Contains(t, string(js), "request-body")
	assert.Contains(t, string(js), "response-body")
	assert.Contains(t, string(js), "OR 1=1")
}

func TestRender_ArtifactsAreOwnerOnlyReadable(t *testing.T) {
	store := finding.NewStore()
	store.Add(context.Background(), credFinding())

	dir := filepath.Join(t.TempDir(), "report-out")
	require.NoError(t, Render(store, RunStats{}, dir))

	di, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), di.Mode().Perm(), "the report dir must be owner-only")
	for _, name := range []string{"report.md", "report.html", "findings.json"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), name+" must be owner-only readable")
	}
}

// MkdirAll/WriteFile keep the mode of pre-existing paths: a loose output dir
// or artifact left over from an earlier run must be tightened, not inherited.
func TestRender_TightensPreexistingDirAndFileModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	for _, name := range []string{"report.md", "report.html", "findings.json"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("stale"), 0o644))
	}

	store := finding.NewStore()
	store.Add(context.Background(), credFinding())
	require.NoError(t, Render(store, RunStats{}, dir))

	di, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), di.Mode().Perm())
	for _, name := range []string{"report.md", "report.html", "findings.json"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), name)
		body, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.NotEqual(t, "stale", string(body), name+" must be replaced by the fresh render")
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 3, "no temp files may be left behind")
}
