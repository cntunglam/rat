package policy

import (
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/stretchr/testify/require"
)

func newEngine(pc config.PolicyConfig) *Engine {
	return New(config.Scope{
		InScope:    []string{"app.example.com", "*.example.com/api/*"},
		OutOfScope: []string{"admin.example.com", "app.example.com/internal/*"},
	}, pc)
}

func TestCheck_InScopeGetAllowed(t *testing.T) {
	d := newEngine(config.PolicyConfig{ReadOnly: true}).Check("GET", "https://app.example.com/home")
	require.True(t, d.Allowed, d.Reason)
}

func TestCheck_OutOfScopeBlocked(t *testing.T) {
	d := newEngine(config.PolicyConfig{}).Check("GET", "https://evil.com/")
	require.False(t, d.Allowed)
	require.Contains(t, d.Reason, "out of scope")
}

func TestCheck_OutOfScopeListBeatsInScope(t *testing.T) {
	e := newEngine(config.PolicyConfig{})
	d := e.Check("GET", "https://admin.example.com/api/x")
	require.False(t, d.Allowed)
	require.Contains(t, d.Reason, "out of scope")
	d = e.Check("GET", "https://app.example.com/internal/secret")
	require.False(t, d.Allowed)
	require.Contains(t, d.Reason, "out of scope")
}

func TestCheck_BlockedPathBlocked(t *testing.T) {
	d := newEngine(config.PolicyConfig{BlockedPaths: []string{"/logout"}}).Check("GET", "https://app.example.com/logout")
	require.False(t, d.Allowed)
	require.Contains(t, d.Reason, "blocked path")
}

func TestCheck_MutationBlockedWhenReadOnly(t *testing.T) {
	d := newEngine(config.PolicyConfig{ReadOnly: true}).Check("POST", "https://app.example.com/home")
	require.False(t, d.Allowed)
	require.Contains(t, d.Reason, "read-only")
}

func TestCheck_MutationAllowedWhenPermitted(t *testing.T) {
	d := newEngine(config.PolicyConfig{ReadOnly: true, AllowMutations: true}).Check("POST", "https://app.example.com/home")
	require.True(t, d.Allowed, d.Reason)
}

func TestCheck_InvalidURLBlocked(t *testing.T) {
	d := newEngine(config.PolicyConfig{}).Check("GET", "://bad")
	require.False(t, d.Allowed)
}
