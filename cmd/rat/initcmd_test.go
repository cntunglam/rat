package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/verifier"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runInit(t *testing.T, args ...string) int {
	t.Helper()
	return initHandler(args)
}

func TestInit_WritesLoadableConfig(t *testing.T) {
	out := filepath.Join(t.TempDir(), "e.yaml")
	require.Equal(t, 0, runInit(t, "--target", "http://localhost:3000", "--scope", "localhost", "-o", out))
	e, err := config.Load(out)
	require.NoError(t, err)
	assert.Equal(t, []string{"http://localhost:3000"}, e.Targets)
	assert.True(t, e.Policy.ReadOnly)
	assert.False(t, e.Policy.AllowMutations)
}

func TestInit_RequiresTargetAndScope(t *testing.T) {
	out := filepath.Join(t.TempDir(), "e.yaml")
	assert.Equal(t, 2, runInit(t, "-o", out))
}

// The scaffold keeps the human gate as the default for a plain `run`, while
// carrying everything `run --auto` needs: a verifier_model block (buildVerifier
// refuses --auto without one) and an output_dir for the report step.
func TestInit_ScaffoldHumanByDefaultAutoReady(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-test-key")
	out := filepath.Join(t.TempDir(), "e.yaml")
	require.Equal(t, 0, runInit(t, "--target", "http://localhost:3000", "--scope", "localhost", "-o", out))

	body, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.NotContains(t, string(body), "verifier: model", "the scaffold must not silently make a plain `run` autonomous")
	assert.Contains(t, string(body), "verifier_model:")
	assert.Contains(t, string(body), "output_dir:")

	// No fabricated accounts: two literal "<REPLACE-TOKEN>" bearer values would be
	// sent to the target as credentials if the operator did not edit them.
	assert.NotContains(t, string(body), "REPLACE-TOKEN")
	assert.Contains(t, string(body), "accounts: []")

	cfg, err := config.Load(out)
	require.NoError(t, err)
	assert.Empty(t, cfg.Accounts, "the scaffold starts as an unauthenticated scan")
	assert.Equal(t, config.VerifierHuman, cfg.Verifier, "the default gate stays human")
	assert.Equal(t, cfg.Provider, cfg.VerifierModel)
	assert.Equal(t, "./out", cfg.OutputDir)

	hv, err := buildVerifier(cfg, false)
	require.NoError(t, err)
	_, isHuman := hv.(verifier.HumanVerifier)
	assert.True(t, isHuman, "a plain `run` on the scaffold keeps the human gate")

	mv, err := buildVerifier(cfg, true /*auto*/)
	require.NoError(t, err, "the printed `run --auto` command must not be rejected by the scaffold")
	_, isModel := mv.(verifier.ModelVerifier)
	assert.True(t, isModel, "`run --auto` gets the model gate from the scaffolded verifier_model")
}

// A --target that config.Load would refuse must not be scaffolded.
func TestInit_RejectsInvalidTarget(t *testing.T) {
	out := filepath.Join(t.TempDir(), "e.yaml")
	assert.Equal(t, 2, runInit(t, "--target", "localhost:3000", "--scope", "localhost", "-o", out))
	_, err := os.Stat(out)
	assert.True(t, os.IsNotExist(err), "no config may be written for an invalid target")
}
