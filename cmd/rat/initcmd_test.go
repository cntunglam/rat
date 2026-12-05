package main

import (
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
