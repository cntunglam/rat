package workspace

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/llm"
	"github.com/lamcao/aipentest/internal/plan"
	"github.com/lamcao/aipentest/internal/recon"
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

func TestSaveLoadPlan_RoundTrips(t *testing.T) {
	w, err := Create(t.TempDir(), "dig")
	require.NoError(t, err)
	items := []plan.Item{{ID: "abc12345", Class: "sql-injection", Target: "http://h/s", Param: "q", Status: plan.StatusProposed}}
	require.NoError(t, w.SavePlan(items))
	got, err := w.LoadPlan()
	require.NoError(t, err)
	assert.Equal(t, items, got)
}
