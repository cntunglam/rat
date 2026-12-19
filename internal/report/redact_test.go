package report

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// credFinding is a verified finding whose evidence carries live account
// credentials in the request/response headers — exactly what the httpengine
// captures on an authenticated engagement.
func credFinding() finding.Finding {
	return finding.Finding{
		Title: "IDOR on orders", Class: "broken-access-control", Severity: "high",
		Endpoint: "http://t/api/orders/2", Consequence: "c", Remediation: "r",
		Active: true, Verification: "verified",
		Evidence: []finding.Evidence{{
			Request: finding.CapturedRequest{
				Method: "GET", URL: "http://t/api/orders/2?x=1",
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
			Note: "capture",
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

	// Reproduction data is retained.
	assert.Equal(t, "GET", req.Method)
	assert.Equal(t, "http://t/api/orders/2?x=1", req.URL)
	assert.Equal(t, 200, got.Evidence[0].Response.Status)
	assert.Equal(t, "request-body", req.Body)
	assert.Equal(t, "response-body", got.Evidence[0].Response.Body)
	assert.Equal(t, "capture", got.Evidence[0].Note)

	// The input is never mutated: the in-memory store keeps the raw capture.
	assert.Equal(t, "Bearer SECRET-TOKEN", orig.Evidence[0].Request.Headers["Authorization"])
	assert.Equal(t, "session=SECRET", orig.Evidence[0].Request.Headers["Cookie"])
}

func TestRedactFinding_MasksSecretExposureBody(t *testing.T) {
	got := RedactFinding(secretFinding())
	body := got.Evidence[0].Response.Body
	assert.NotContains(t, body, "SUPERSECRET", "the usable middle of the secret must not survive")
	assert.Contains(t, body, "sk-l", "the fingerprint keeps the first 4 chars")
	assert.Contains(t, body, "ALUE", "the fingerprint keeps the last 4 chars")
	assert.Contains(t, body, "sha256:", "the fingerprint keeps a sha256 prefix")
	assert.Contains(t, body, "[REDACTED", "the mask is marked as a redaction")

	// Masking is idempotent: results.json is redacted on save and the report
	// export redacts again on render.
	assert.Equal(t, body, MaskSecretBody(body))

	// A non-secret-exposure class keeps its body verbatim (reproduction data).
	plain := credFinding()
	assert.Equal(t, "response-body", RedactFinding(plain).Evidence[0].Response.Body)
}

func TestMaskSecretBody_ShortValuesNeverLeakEdges(t *testing.T) {
	// First/last 4 chars of an <=8-char value would reproduce it whole.
	assert.NotContains(t, MaskSecretBody("abcd1234"), "abcd1234")
	assert.Contains(t, MaskSecretBody("abcd1234"), "sha256:")
	assert.Equal(t, "", MaskSecretBody(""))
}

func TestRender_RedactsCredentialsInAllArtifacts(t *testing.T) {
	store := finding.NewStore()
	store.Add(context.Background(), credFinding())
	store.Add(context.Background(), secretFinding())

	dir := filepath.Join(t.TempDir(), "report-out")
	require.NoError(t, Render(store, RunStats{}, dir))

	for _, name := range []string{"findings.json", "report.md", "report.html"} {
		body, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.NotContains(t, string(body), "SECRET-TOKEN", name)
		assert.NotContains(t, string(body), "session=SECRET", name)
		assert.NotContains(t, string(body), "SUPERSECRETVALUE", name)
		assert.Contains(t, string(body), "[REDACTED", name+": the redaction marker must be visible")
	}

	js, err := os.ReadFile(filepath.Join(dir, "findings.json"))
	require.NoError(t, err)
	// The machine-readable export keeps the reproduction metadata.
	assert.Contains(t, string(js), `"method": "GET"`)
	assert.Contains(t, string(js), `"url": "http://t/api/orders/2?x=1"`)
	assert.Contains(t, string(js), `"status": 200`)
	assert.Contains(t, string(js), "request-body")
	assert.Contains(t, string(js), "response-body")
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
