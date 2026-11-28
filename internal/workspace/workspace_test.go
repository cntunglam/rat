package workspace

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/recon"
)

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
