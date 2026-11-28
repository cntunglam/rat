package verifier

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamcao/aipentest/internal/workspace"
)

func TestHumanVerifier_PauseUntilApproved(t *testing.T) {
	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	var v HumanVerifier

	// Not yet approved: the gate pauses.
	w.State.Phase = workspace.PhaseDiscovered
	dec, err := v.ReviewPlan(context.Background(), w)
	require.NoError(t, err)
	assert.Equal(t, "pause", dec.Action)

	// Once the operator has approved the plan, the gate advances.
	w.State.Phase = workspace.PhasePlanApproved
	dec, err = v.ReviewPlan(context.Background(), w)
	require.NoError(t, err)
	assert.Equal(t, "advance", dec.Action)
}

func TestHumanVerifier_ResultsReadsVerdict(t *testing.T) {
	dir := t.TempDir()
	w, err := workspace.Create(dir, "d")
	require.NoError(t, err)
	var v HumanVerifier

	// Absent verdict file: pause.
	dec, err := v.ReviewResults(context.Background(), w)
	require.NoError(t, err)
	assert.Equal(t, "pause", dec.Action)

	// A written verdict is read back faithfully.
	require.NoError(t, os.WriteFile(filepath.Join(dir, VerdictFile),
		[]byte(`{"action":"loop","to":"execute","notes":"retest after fix"}`), 0o600))
	dec, err = v.ReviewResults(context.Background(), w)
	require.NoError(t, err)
	assert.Equal(t, Decision{Action: "loop", To: "execute", Notes: "retest after fix"}, dec)
}

func TestFakeVerifier_PopsScriptedDecisions(t *testing.T) {
	v := &FakeVerifier{
		Plan:    []Decision{{Action: "advance"}},
		Results: []Decision{{Action: "loop", To: "discover"}, {Action: "advance"}},
	}
	d, err := v.ReviewPlan(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, "advance", d.Action)

	d, err = v.ReviewResults(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, "loop", d.Action)
	d, err = v.ReviewResults(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, "advance", d.Action)
}
