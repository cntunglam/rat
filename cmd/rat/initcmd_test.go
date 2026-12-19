package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cntunglam/rat/internal/config"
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

// The scaffold must satisfy the command init itself prints (`run --auto`):
// a model verifier with its verifier_model block (buildVerifier refuses
// --auto without one) and an output_dir for the final report step.
func TestInit_ScaffoldSupportsPrintedAutoRun(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-test-key")
	out := filepath.Join(t.TempDir(), "e.yaml")
	require.Equal(t, 0, runInit(t, "--target", "http://localhost:3000", "--scope", "localhost", "-o", out))

	body, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Contains(t, string(body), "verifier: model")
	assert.Contains(t, string(body), "verifier_model:")
	assert.Contains(t, string(body), "output_dir:")

	cfg, err := config.Load(out)
	require.NoError(t, err)
	assert.Equal(t, config.VerifierModelName, cfg.Verifier)
	assert.Equal(t, cfg.Provider, cfg.VerifierModel, "verifier_model must mirror the provider block")
	assert.Equal(t, "./out", cfg.OutputDir)

	v, err := buildVerifier(cfg, true /*auto*/)
	require.NoError(t, err, "the printed `run --auto` command must not be rejected by the scaffold")
	assert.NotNil(t, v)
}
