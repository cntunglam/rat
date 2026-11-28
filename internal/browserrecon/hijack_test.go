package browserrecon

import (
	"sync/atomic"
	"testing"

	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/launcher/flags"
	"github.com/stretchr/testify/require"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/policy"
)

// gatePolicy is a small scope with one out-of-scope host and one blocked path.
func gatePolicy() *policy.Engine {
	return policy.New(
		config.Scope{
			InScope:    []string{"app.example.com", "app.example.com/*"},
			OutOfScope: []string{"evil.example.com"},
		},
		config.PolicyConfig{BlockedPaths: []string{"/logout"}},
	)
}

// allowAllBudget never exhausts and counts how many times it was charged.
type allowAllBudget struct{ calls atomic.Int64 }

func (b *allowAllBudget) TakeRequest() bool { b.calls.Add(1); return true }

// fakeBudget allows the first n charges, then denies.
type fakeBudget struct {
	n    int64
	used atomic.Int64
}

func (b *fakeBudget) TakeRequest() bool { return b.used.Add(1) <= b.n }

func TestTallyAbort_ClassifiesByReason(t *testing.T) {
	// An out-of-scope URL whose path contains the word "budget" must count as a
	// scope abort, not a budget abort — the reason embeds target-controlled text.
	r := &rodBrowser{}
	_, scopeReason := gateDecision(gatePolicy(), &allowAllBudget{},
		Request{Method: "GET", URL: "https://evil.example.com/budget"})
	r.tallyAbort(scopeReason)
	require.Equal(t, 1, r.AbortedOutOfScope())
	require.Equal(t, 0, r.AbortedBudget())

	// A real budget abort (exact constant) counts as budget.
	r.tallyAbort(reasonBudgetExhausted)
	require.Equal(t, 1, r.AbortedBudget())

	// A blocked-path abort counts as blocked path.
	_, blockedReason := gateDecision(gatePolicy(), &allowAllBudget{},
		Request{Method: "GET", URL: "https://app.example.com/logout"})
	r.tallyAbort(blockedReason)
	require.Equal(t, 1, r.AbortedBlockedPath())

	// Fail-closed misconfig reasons surface in the scope bucket.
	r.tallyAbort(reasonUnparsableURL)
	require.Equal(t, 2, r.AbortedOutOfScope())
}

func TestKnownScopeLimitation_DescribesResidual(t *testing.T) {
	// The operator warning (Task 6 prints this) must name the uncovered classes
	// and the opt-in remedy, so the residual is never silent.
	require.NotEmpty(t, KnownScopeLimitation)
	require.Contains(t, KnownScopeLimitation, "WebSocket")
	require.Contains(t, KnownScopeLimitation, "preconnect")
	require.Contains(t, KnownScopeLimitation, "disable browser_recon")
}

func TestLockdownLauncher_Flags(t *testing.T) {
	l := lockdownLauncher(launcher.New())
	// Popups / new targets are blocked (CDP Fetch cannot pause these).
	require.True(t, l.Has(flags.Flag("block-new-web-contents")), "popups/new-targets must be blocked")
	// rod's default disables the popup blocker; lockdown must remove that.
	require.False(t, l.Has(flags.Flag("disable-popup-blocking")), "popup blocker must stay enabled")
	// rod's defaults we rely on for background/telemetry networking.
	require.True(t, l.Has(flags.Flag("disable-background-networking")))
	require.True(t, l.Has(flags.Flag("disable-sync")))
}

func TestHijack_AbortsOutOfScope(t *testing.T) {
	pol := gatePolicy()
	budget := &allowAllBudget{}

	// In-scope request is allowed.
	allow, _ := gateDecision(pol, budget, Request{Method: "GET", URL: "https://app.example.com/home"})
	require.True(t, allow)

	// Off-scope host is denied with an out-of-scope reason.
	allow, reason := gateDecision(pol, budget, Request{Method: "GET", URL: "https://evil.example.com/x"})
	require.False(t, allow)
	require.Contains(t, reason, "out of scope")

	// The aborted off-scope request must NOT have charged budget: only the
	// single in-scope allow was counted.
	require.Equal(t, int64(1), budget.calls.Load())
}

func TestHijack_AbortsBlockedPath(t *testing.T) {
	allow, reason := gateDecision(gatePolicy(), &allowAllBudget{},
		Request{Method: "GET", URL: "https://app.example.com/logout"})
	require.False(t, allow)
	require.Contains(t, reason, "blocked path")
}

func TestHijack_CountsAgainstBudget(t *testing.T) {
	pol := gatePolicy()
	inScope := Request{Method: "GET", URL: "https://app.example.com/a"}

	// The first N in-scope requests are allowed; the (N+1)th is denied for budget.
	budget := &fakeBudget{n: 2}
	for i := 0; i < 2; i++ {
		allow, _ := gateDecision(pol, budget, inScope)
		require.True(t, allow, "in-scope request %d should be allowed", i)
	}
	allow, reason := gateDecision(pol, budget, inScope)
	require.False(t, allow)
	require.Contains(t, reason, "budget")

	// An aborted out-of-scope request does NOT consume budget: with one unit
	// left, the scope-denied request leaves it intact for a later in-scope one.
	budget2 := &fakeBudget{n: 1}
	offScope := Request{Method: "GET", URL: "https://evil.example.com/x"}
	allow, _ = gateDecision(pol, budget2, offScope)
	require.False(t, allow)
	allow, _ = gateDecision(pol, budget2, inScope)
	require.True(t, allow, "scope abort must not have consumed the remaining budget unit")
}
