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

func denyEngine(oos []string, blocked []string) *Engine {
	return New(config.Scope{InScope: []string{"*.example.com"}, OutOfScope: oos},
		config.PolicyConfig{BlockedPaths: blocked})
}

func TestCheck_DenyListCaseInsensitive(t *testing.T) {
	e := denyEngine([]string{"app.example.com/Admin/*"}, []string{"/LogOut"})
	for _, u := range []string{"https://app.example.com/Admin/x", "https://app.example.com/admin/x", "https://APP.example.com/ADMIN/x"} {
		require.False(t, e.Check("GET", u).Allowed, u)
	}
	require.False(t, e.Check("GET", "https://app.example.com/logout").Allowed)
	require.False(t, e.Check("GET", "https://app.example.com/LOGOUT").Allowed)
}

func TestCheck_MalformedDenyPatternFailsClosed(t *testing.T) {
	require.False(t, denyEngine([]string{"app.example.com/[x"}, nil).Check("GET", "https://app.example.com/a").Allowed)
	require.False(t, denyEngine(nil, []string{"[bad"}).Check("GET", "https://app.example.com/a").Allowed)
}

func TestCheck_MalformedInScopeDenies(t *testing.T) {
	e := New(config.Scope{InScope: []string{"[bad"}}, config.PolicyConfig{})
	require.False(t, e.Check("GET", "https://app.example.com/").Allowed)
}

func TestCheck_DenyDirGlobMatchesBareDir(t *testing.T) {
	e := denyEngine([]string{"app.example.com/internal/*"}, nil)
	require.False(t, e.Check("GET", "https://app.example.com/internal").Allowed)
	require.False(t, e.Check("GET", "https://app.example.com/internal/").Allowed)
	require.True(t, e.Check("GET", "https://app.example.com/internals").Allowed)
}

func TestCheck_TrailingDotHost(t *testing.T) {
	e := denyEngine([]string{"admin.example.com"}, nil)
	require.False(t, e.Check("GET", "https://admin.example.com./x").Allowed)
	require.True(t, e.Check("GET", "https://app.example.com./x").Allowed)
}

func TestCheck_SafeMethodsAllowedReadOnly(t *testing.T) {
	e := newEngine(config.PolicyConfig{ReadOnly: true})
	for _, m := range []string{"HEAD", "OPTIONS", "get"} {
		require.True(t, e.Check(m, "https://app.example.com/home").Allowed, m)
	}
}

func TestCheck_PostAllowedWhenNotReadOnly(t *testing.T) {
	require.True(t, newEngine(config.PolicyConfig{}).Check("POST", "https://app.example.com/home").Allowed)
}

func TestCheck_PathTraversalAndHostCase(t *testing.T) {
	e := newEngine(config.PolicyConfig{})
	require.True(t, e.Check("GET", "https://app.example.com/internal/../home").Allowed)
	require.False(t, e.Check("GET", "https://app.example.com/a/../internal/x").Allowed)
	require.True(t, e.Check("GET", "https://APP.Example.COM/home").Allowed)
}

func TestCheck_LoopbackAliasesAreEquivalent(t *testing.T) {
	// in_scope uses 127.0.0.1; a request to localhost/::1 must still be allowed.
	e := New(config.Scope{InScope: []string{"127.0.0.1"}}, config.PolicyConfig{})
	for _, u := range []string{
		"http://localhost:8080/api/invoices/1",
		"http://127.0.0.1:8080/api/invoices/1",
		"http://[::1]:8080/api/x",
	} {
		require.True(t, e.Check("GET", u).Allowed, u)
	}
	// reverse: in_scope localhost matches a 127.0.0.1 request; non-loopback still rejected.
	e2 := New(config.Scope{InScope: []string{"localhost"}}, config.PolicyConfig{})
	require.True(t, e2.Check("GET", "http://127.0.0.1:8080/x").Allowed)
	require.False(t, e2.Check("GET", "http://example.com/x").Allowed)
}
