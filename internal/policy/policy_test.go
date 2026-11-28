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

func TestCheckIP_InScopeCIDR(t *testing.T) {
	e := New(config.Scope{InScope: []string{"10.0.0.0/24"}}, config.PolicyConfig{})
	require.True(t, e.CheckIP("10.0.0.5"))
	require.False(t, e.CheckIP("10.0.1.5"))
}

func TestCheckIP_ExcludedCIDRWins(t *testing.T) {
	e := New(config.Scope{
		InScope:    []string{"10.0.0.0/8"},
		OutOfScope: []string{"10.0.0.0/24"},
	}, config.PolicyConfig{})
	require.False(t, e.CheckIP("10.0.0.5"))
	require.True(t, e.CheckIP("10.0.1.5"))
}

func TestCheckIP_SingleIPEntry(t *testing.T) {
	e := New(config.Scope{InScope: []string{"1.2.3.4"}}, config.PolicyConfig{})
	require.True(t, e.CheckIP("1.2.3.4"))
	require.False(t, e.CheckIP("1.2.3.5"))
}

func TestCheckIP_HostOnlyScopeDefersTrue(t *testing.T) {
	// No IP/CIDR entry in scope: authorization is deferred to the caller, so any
	// non-excluded IP passes.
	e := New(config.Scope{InScope: []string{"*.example.com"}}, config.PolicyConfig{})
	require.True(t, e.CheckIP("1.2.3.4"))

	// An out-of-scope IP entry still excludes, even under a host-only in-scope.
	e2 := New(config.Scope{
		InScope:    []string{"*.example.com"},
		OutOfScope: []string{"1.2.3.4"},
	}, config.PolicyConfig{})
	require.False(t, e2.CheckIP("1.2.3.4"))
}

func TestCheckIP_InvalidIP(t *testing.T) {
	e := New(config.Scope{InScope: []string{"10.0.0.0/24"}}, config.PolicyConfig{})
	require.False(t, e.CheckIP("notanip"))
}

func TestCheckIP_MappedV6DoesNotBypassExclusion(t *testing.T) {
	// An IPv4-mapped IPv6 form of an excluded address must still be excluded.
	e := New(config.Scope{
		InScope:    []string{"*.example.com"},
		OutOfScope: []string{"10.0.0.0/24"},
	}, config.PolicyConfig{})
	require.False(t, e.CheckIP("::ffff:10.0.0.5"))
}

func TestCheckIP_GlobOutOfScopeExcludes(t *testing.T) {
	// A valid glob exclusion ("10.0.0.*"), honored by the HTTP Check path, must
	// also be honored by CheckIP: an in-range IP is excluded even though the
	// entry is not an IP/CIDR, while an out-of-range IP still passes.
	e := New(config.Scope{
		InScope:    []string{"10.0.0.0/8"},
		OutOfScope: []string{"10.0.0.*"},
	}, config.PolicyConfig{})
	require.False(t, e.CheckIP("10.0.0.5"))
	require.True(t, e.CheckIP("10.0.1.5"))

	// Same under a host-only in-scope: the glob exclusion still fails closed.
	e2 := New(config.Scope{
		InScope:    []string{"*.example.com"},
		OutOfScope: []string{"10.0.0.*"},
	}, config.PolicyConfig{})
	require.False(t, e2.CheckIP("10.0.0.5"))
	require.True(t, e2.CheckIP("10.0.1.5"))
}

func TestCheckIP_MappedV6PrefixExcludes(t *testing.T) {
	// An IPv4-mapped IPv6 CIDR exclusion must exclude the equivalent v4 address.
	e := New(config.Scope{
		InScope:    []string{"10.0.0.0/8"},
		OutOfScope: []string{"::ffff:10.0.0.0/120"},
	}, config.PolicyConfig{})
	require.False(t, e.CheckIP("10.0.0.5"))
	require.True(t, e.CheckIP("10.0.1.5"))
}

func TestCheckIP_CIDREntryWithHostBits(t *testing.T) {
	// ParsePrefix does not mask host bits, but matching must still use the range.
	e := New(config.Scope{InScope: []string{"10.0.0.5/24"}}, config.PolicyConfig{})
	require.True(t, e.CheckIP("10.0.0.200"))
	require.False(t, e.CheckIP("10.0.1.200"))
}
