package workspace

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/recon"
)

func TestSaveLoadTranscript_RoundTrips(t *testing.T) {
	w, err := Create(t.TempDir(), "d")
	require.NoError(t, err)
	msgs := []llm.Message{
		{Role: "system", Text: "sys"},
		{Role: "assistant", Text: "hi", ToolCalls: []llm.ToolCall{{ID: "1", Name: "recon", Args: []byte(`{}`)}}},
		{Role: "tool", Text: "out", ToolCallID: "1"},
	}
	require.NoError(t, w.SaveTranscript("discover", msgs))
	got, err := w.LoadTranscript("discover")
	require.NoError(t, err)
	assert.Equal(t, msgs, got)

	// A phase with no saved transcript loads as empty, not an error.
	none, err := w.LoadTranscript("execute")
	require.NoError(t, err)
	assert.Empty(t, none)
}

func TestRecordLoop_IncrementsAndCapsAfterMax(t *testing.T) {
	w, err := Create(t.TempDir(), "d")
	require.NoError(t, err)
	const maxLoopbacks = 3
	// The first maxLoopbacks calls succeed and accumulate history.
	for i := 1; i <= maxLoopbacks; i++ {
		require.NoError(t, w.RecordLoop("verify", PhaseExecuted, PhaseDiscovered, "note", maxLoopbacks))
		assert.Equal(t, i, w.State.Loopbacks)
	}
	// The next loop-back exceeds the cap.
	err = w.RecordLoop("verify", PhaseExecuted, PhaseDiscovered, "note", maxLoopbacks)
	assert.ErrorIs(t, err, ErrLoopCap)
	assert.Equal(t, maxLoopbacks+1, w.State.Loopbacks)
	assert.Len(t, w.State.LoopHistory, maxLoopbacks+1)
}

func TestCreateThenOpen_RoundTripsState(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(dir, "dig")
	require.NoError(t, err)
	assert.Equal(t, PhaseNew, w.State.Phase)

	w.State.Phase = PhaseDiscovered
	w.State.Consumed.Requests = 5
	require.NoError(t, w.Save())

	got, err := Open(dir)
	require.NoError(t, err)
	assert.Equal(t, PhaseDiscovered, got.State.Phase)
	assert.Equal(t, 5, got.State.Consumed.Requests)
	assert.Equal(t, "dig", got.State.ConfigDigest)
}

func TestOpen_MissingStateErrors(t *testing.T) {
	_, err := Open(t.TempDir())
	assert.Error(t, err)
}

func TestSaveLoadSurface_RoundTrips(t *testing.T) {
	w, err := Create(t.TempDir(), "d")
	require.NoError(t, err)
	s := recon.Surface{
		Endpoints:       []string{"/a", "/b"},
		FrontendSecrets: []recon.SecretCandidate{{}},
	}
	require.NoError(t, w.SaveSurface(s))
	got, err := w.LoadSurface()
	require.NoError(t, err)
	assert.Equal(t, s, got)
}

func TestConfigDigest_ChangesWithScope(t *testing.T) {
	a := &config.Engagement{Name: "x", Targets: []string{"https://a"}, Scope: config.Scope{InScope: []string{"a"}}}
	b := &config.Engagement{Name: "x", Targets: []string{"https://a"}, Scope: config.Scope{InScope: []string{"b"}}}
	assert.NotEqual(t, ConfigDigest(a), ConfigDigest(b))
	assert.Equal(t, ConfigDigest(a), ConfigDigest(a))
}

func TestCreate_RefusesExistingWorkspace(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(dir, "d1")
	require.NoError(t, err)
	w.State.Phase = PhasePlanApproved
	require.NoError(t, w.Save())

	_, err = Create(dir, "d2")
	assert.Error(t, err)
	got, err := Open(dir)
	require.NoError(t, err)
	assert.Equal(t, PhasePlanApproved, got.State.Phase)
	assert.Equal(t, "d1", got.State.ConfigDigest)
}

func TestSave_AtomicLeavesValidFileAndNoTemp(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(dir, "d")
	require.NoError(t, err)
	for i := 0; i < 3; i++ {
		w.State.Consumed.Requests = i
		require.NoError(t, w.Save())
	}
	got, err := Open(dir)
	require.NoError(t, err)
	assert.Equal(t, 2, got.State.Consumed.Requests)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}

func TestOpen_UnknownPhaseErrors(t *testing.T) {
	for _, body := range []string{`{}`, `{"Phase":"discoverd"}`} {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "state.json"), []byte(body), 0o600))
		_, err := Open(dir)
		assert.Error(t, err, body)
	}
}

func TestConfigDigest_NilEqualsEmpty(t *testing.T) {
	a := &config.Engagement{Name: "x"}
	b := &config.Engagement{Name: "x", Targets: []string{}, Scope: config.Scope{InScope: []string{}, OutOfScope: []string{}}}
	assert.Equal(t, ConfigDigest(a), ConfigDigest(b))
}

func TestWriteJSON_FileMode0600(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(dir, "d")
	require.NoError(t, err)
	require.NoError(t, w.SaveSurface(recon.Surface{}))
	for _, f := range []string{"state.json", "surface.json"} {
		fi, err := os.Stat(filepath.Join(dir, f))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), f)
	}
}

func TestSaveLoadResults_RoundTrips(t *testing.T) {
	w, err := Create(t.TempDir(), "dig")
	require.NoError(t, err)
	s := finding.NewStore()
	s.Add(context.Background(), finding.Finding{Title: "t", Class: "sqli", Endpoint: "GET /a", Active: true, Verification: "verified"})
	s.Add(context.Background(), finding.Finding{Title: "u", Class: "xss", Endpoint: "GET /b", Unverified: true})
	require.NoError(t, w.SaveResults(s))
	got, err := w.LoadResults()
	require.NoError(t, err)
	assert.Equal(t, s.List(), got.List())
}

// results.json is persisted evidence next to the shareable report artifacts:
// live Authorization/Cookie header values captured by the httpengine must
// never reach it, while the reproduction metadata (method/URL/status/body)
// is retained.
func TestSaveResults_RedactsEvidenceCredentials(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(dir, "dig")
	require.NoError(t, err)
	s := finding.NewStore()
	s.Add(context.Background(), finding.Finding{
		Title: "IDOR", Class: "broken-access-control", Severity: "high", Endpoint: "http://t/x",
		Consequence: "c", Remediation: "r", Active: true, Verification: "verified",
		Evidence: []finding.Evidence{{
			Request: finding.CapturedRequest{
				Method: "GET", URL: "http://t/x?access_token=URLTOKEN999",
				Headers: map[string]string{"Authorization": "Bearer SECRET-TOKEN", "Cookie": "session=SECRET"},
				Body:    "req-body",
			},
			Response: finding.CapturedResponse{
				Status:  200,
				Headers: map[string]string{"Set-Cookie": "session=SECRET; HttpOnly"},
				Body:    "resp-body",
			},
			Note: "capture token=NOTETOKEN",
		}},
	})
	// The login-SQLi evidence shape: the replayed request body carries the
	// captured real password, the response body the issued session JWT.
	s.Add(context.Background(), finding.Finding{
		Title: "SQL injection authentication bypass", Class: "sql-injection", Severity: "critical", Endpoint: "http://t/login",
		Consequence: "c", Remediation: "r", Active: true, Verification: "verified",
		Evidence: []finding.Evidence{{
			Request:  finding.CapturedRequest{Method: "POST", URL: "http://t/login", Body: `{"email":"user@example.com","password":"Pw!23456"}`},
			Response: finding.CapturedResponse{Status: 200, Body: `{"token":"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.sig"}`},
		}},
	})
	require.NoError(t, w.SaveResults(s))

	raw, err := os.ReadFile(filepath.Join(dir, "results.json"))
	require.NoError(t, err)
	for _, secret := range []string{"SECRET", "URLTOKEN999", "NOTETOKEN", "Pw!23456", "user@example.com", "eyJhbGciOiJSUzI1NiIs"} {
		assert.NotContains(t, string(raw), secret, "no credential value may reach results.json")
	}
	assert.Contains(t, string(raw), "[REDACTED]", "the redaction marker must be present")
	assert.Contains(t, string(raw), `"method": "GET"`)
	assert.Contains(t, string(raw), `"url": "http://t/x?access_token=[REDACTED]"`)
	assert.Contains(t, string(raw), `"status": 200`)
	assert.Contains(t, string(raw), "req-body")
	assert.Contains(t, string(raw), "resp-body")

	fi, err := os.Stat(filepath.Join(dir, "results.json"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())

	// The reload path yields the redacted copy; re-saving is idempotent.
	got, err := w.LoadResults()
	require.NoError(t, err)
	require.Len(t, got.List(), 2)
	for _, f := range got.List() {
		if f.Endpoint == "http://t/x" {
			assert.Equal(t, "Bearer [REDACTED]", f.Evidence[0].Request.Headers["Authorization"])
		}
	}
	require.NoError(t, w.SaveResults(got))
	raw2, err := os.ReadFile(filepath.Join(dir, "results.json"))
	require.NoError(t, err)
	assert.Equal(t, string(raw), string(raw2))
}

func TestSaveLoadPlan_RoundTrips(t *testing.T) {
	w, err := Create(t.TempDir(), "dig")
	require.NoError(t, err)
	items := []plan.Item{{ID: "abc12345", Class: "sql-injection", Target: "http://h/s", Param: "q", Status: plan.StatusProposed}}
	require.NoError(t, w.SavePlan(items))
	got, err := w.LoadPlan()
	require.NoError(t, err)
	assert.Equal(t, items, got)
}
