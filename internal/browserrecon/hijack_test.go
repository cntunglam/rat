package browserrecon

import (
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/launcher/flags"
	"github.com/stretchr/testify/require"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/policy"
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

// testSub is a passive-subresource budget big enough not to interfere with a
// test that is not about it.
func testSub() *subresourceBudget { return newSubresourceBudget(maxSubresourceRequests) }

// documentReq is an application-surface request: it charges the shared
// engagement budget.
func documentReq(rawURL string) Request {
	return Request{Method: "GET", URL: rawURL, ResourceType: "Document"}
}

// imageReq is a passive subresource: it charges only the browser-only
// subresource budget.
func imageReq(rawURL string) Request {
	return Request{Method: "GET", URL: rawURL, ResourceType: "Image"}
}

func TestTallyAbort_ClassifiesByReason(t *testing.T) {
	// An out-of-scope URL whose path contains the word "budget" must count as a
	// scope abort, not a budget abort — the reason embeds target-controlled text.
	r := &rodBrowser{}
	_, scopeReason := gateDecision(gatePolicy(), &allowAllBudget{}, testSub(),
		documentReq("https://evil.example.com/budget"))
	r.tallyAbort(scopeReason)
	require.Equal(t, 1, r.AbortedOutOfScope())
	require.Equal(t, 0, r.AbortedBudget())

	// A real budget abort (exact constant) counts as budget, and so does an
	// exhausted passive-subresource budget.
	r.tallyAbort(reasonBudgetExhausted)
	require.Equal(t, 1, r.AbortedBudget())
	r.tallyAbort(reasonSubresourceBudgetExhausted)
	require.Equal(t, 2, r.AbortedBudget())

	// A blocked-path abort counts as blocked path.
	_, blockedReason := gateDecision(gatePolicy(), &allowAllBudget{}, testSub(),
		documentReq("https://app.example.com/logout"))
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
	allow, _ := gateDecision(pol, budget, testSub(), documentReq("https://app.example.com/home"))
	require.True(t, allow)

	// Off-scope host is denied with an out-of-scope reason.
	allow, reason := gateDecision(pol, budget, testSub(), documentReq("https://evil.example.com/x"))
	require.False(t, allow)
	require.Contains(t, reason, "out of scope")

	// The aborted off-scope request must NOT have charged budget: only the
	// single in-scope allow was counted.
	require.Equal(t, int64(1), budget.calls.Load())
}

func TestHijack_AbortsBlockedPath(t *testing.T) {
	allow, reason := gateDecision(gatePolicy(), &allowAllBudget{}, testSub(),
		documentReq("https://app.example.com/logout"))
	require.False(t, allow)
	require.Contains(t, reason, "blocked path")
}

func TestHijack_CountsAgainstBudget(t *testing.T) {
	pol := gatePolicy()
	inScope := documentReq("https://app.example.com/a")

	// The first N in-scope requests are allowed; the (N+1)th is denied for budget.
	budget := &fakeBudget{n: 2}
	for i := 0; i < 2; i++ {
		allow, _ := gateDecision(pol, budget, testSub(), inScope)
		require.True(t, allow, "in-scope request %d should be allowed", i)
	}
	allow, reason := gateDecision(pol, budget, testSub(), inScope)
	require.False(t, allow)
	require.Contains(t, reason, "budget")

	// An aborted out-of-scope request does NOT consume budget: with one unit
	// left, the scope-denied request leaves it intact for a later in-scope one.
	budget2 := &fakeBudget{n: 1}
	offScope := documentReq("https://evil.example.com/x")
	allow, _ = gateDecision(pol, budget2, testSub(), offScope)
	require.False(t, allow)
	allow, _ = gateDecision(pol, budget2, testSub(), inScope)
	require.True(t, allow, "scope abort must not have consumed the remaining budget unit")
}

// Passive subresources (image/font/stylesheet/media, and any type CDP does not
// name) must NEVER charge the shared engagement budget: at the README-default
// 300 requests, a few asset-heavy SPA pages would otherwise consume everything
// the execute-phase deterministic checks need. Application-surface types
// (Document/XHR/Fetch/Script) still charge it, once each.
func TestGateDecision_OnlyApplicationSurfaceChargesEngagementBudget(t *testing.T) {
	budget := &allowAllBudget{}
	sub := testSub()

	for _, rt := range []string{"Image", "Font", "Stylesheet", "Media", "Other", ""} {
		req := Request{Method: "GET", URL: "https://app.example.com/asset-" + rt, ResourceType: rt}
		allow, reason := gateDecision(gatePolicy(), budget, sub, req)
		require.True(t, allow, "passive subresource %q must stay allowed", rt)
		require.Contains(t, reason, "subresource budget", "passive subresource %q is charged to the subresource budget", rt)
	}
	require.Equal(t, int64(0), budget.calls.Load(), "passive subresources must not touch the engagement budget")

	for _, rt := range []string{"Document", "XHR", "Fetch", "Script", "document", "xhr"} {
		req := Request{Method: "GET", URL: "https://app.example.com/surface/" + rt, ResourceType: rt}
		allow, reason := gateDecision(gatePolicy(), budget, sub, req)
		require.True(t, allow, "application-surface request %q must be allowed", rt)
		require.Contains(t, reason, "within budget", "application-surface request %q is charged to the engagement budget", rt)
	}
	require.Equal(t, int64(6), budget.calls.Load(), "each application-surface request charges exactly one unit")
}

// A subresource shared by every rendered page (one sprite sheet, one font)
// charges the subresource budget ONCE per unique URL, so 50 pages cost one unit
// rather than 50.
func TestGateDecision_SubresourceBudgetDedupesPerURL(t *testing.T) {
	sub := newSubresourceBudget(2)
	sprite := imageReq("https://app.example.com/sprite.png")

	for i := 0; i < 5; i++ {
		allow, _ := gateDecision(gatePolicy(), &allowAllBudget{}, sub, sprite)
		require.True(t, allow, "a repeat fetch of an already-charged URL must stay allowed")
	}
	// Only one of the two units was spent: a second distinct URL is still
	// allowed, a third is not.
	allow, _ := gateDecision(gatePolicy(), &allowAllBudget{}, sub, imageReq("https://app.example.com/font.woff2"))
	require.True(t, allow)
	allow, reason := gateDecision(gatePolicy(), &allowAllBudget{}, sub, imageReq("https://app.example.com/hero.jpg"))
	require.False(t, allow)
	require.Equal(t, reasonSubresourceBudgetExhausted, reason)
}

// Once the subresource budget is exhausted, further passive subresources are
// blocked but Document/XHR/Fetch/Script keep flowing: losing a page's
// decorations must never lose the application surface.
func TestGateDecision_ExhaustedSubresourceBudgetStillAllowsDocuments(t *testing.T) {
	sub := newSubresourceBudget(1)
	allow, _ := gateDecision(gatePolicy(), &allowAllBudget{}, sub, imageReq("https://app.example.com/a.png"))
	require.True(t, allow)

	allow, reason := gateDecision(gatePolicy(), &allowAllBudget{}, sub, imageReq("https://app.example.com/b.png"))
	require.False(t, allow)
	require.Equal(t, reasonSubresourceBudgetExhausted, reason)

	for _, rt := range []string{"Document", "XHR", "Fetch", "Script"} {
		req := Request{Method: "GET", URL: "https://app.example.com/late/" + rt, ResourceType: rt}
		allow, _ := gateDecision(gatePolicy(), &allowAllBudget{}, sub, req)
		require.True(t, allow, "%q must still be allowed after the subresource budget is gone", rt)
	}
	// A nil subresource budget fails closed for passive types only.
	allow, reason = gateDecision(gatePolicy(), &allowAllBudget{}, nil, imageReq("https://app.example.com/c.png"))
	require.False(t, allow)
	require.Equal(t, reasonSubresourceBudgetExhausted, reason)
	allow, _ = gateDecision(gatePolicy(), &allowAllBudget{}, nil, documentReq("https://app.example.com/page"))
	require.True(t, allow)
}

// The subresource budget is sized from the engagement budget: the smaller of the
// 500-request cap and 25% of max_requests.
func TestSubresourceBudgetSize(t *testing.T) {
	require.Equal(t, 75, subresourceBudgetSize(300), "25% of the README-default 300 requests")
	require.Equal(t, maxSubresourceRequests, subresourceBudgetSize(10_000), "capped at 500")
	require.Equal(t, maxSubresourceRequests, subresourceBudgetSize(0), "an unreported maximum gets the cap")
	require.Equal(t, maxSubresourceRequests, subresourceBudgetSize(-1), "a negative maximum is treated as unreported")
	require.Equal(t, maxSubresourceRequests, newSubresourceBudgetFor(&allowAllBudget{}).remaining,
		"a counter that does not report its maximum gets the cap")
	require.Equal(t, 250, newSubresourceBudgetFor(httpengine.New(nil, gatePolicy(), 1000)).remaining,
		"httpengine.Engine reports max_requests, so the subresource budget is sized from it")
}

// Integration-style: rendering asset-heavy pages against a real engagement
// budget must leave the execute-phase deterministic floor its requests. Pre-fix,
// every image/font/CSS charged the shared budget, so 5 SPA pages (600
// subresources) exhausted a 300-request budget during discover and every
// execute-phase check failed with ErrBudget — a silent false-negative machine.
func TestGateDecision_AssetHeavyRendersLeaveTheDetectionFloorItsBudget(t *testing.T) {
	const (
		maxRequests   = 300 // README default
		pages         = 5
		assetsPerPage = 120
		floorRequests = 60 // posture/exposure/IDOR/CSRF/DOM-XSS sweeps run before the agent loop
	)
	pol := gatePolicy()
	eng := httpengine.New(nil, pol, maxRequests)
	sub := newSubresourceBudgetFor(eng)

	blockedPassive := 0
	for p := 0; p < pages; p++ {
		allow, _ := gateDecision(pol, eng, sub, documentReq(fmt.Sprintf("https://app.example.com/page%d", p)))
		require.True(t, allow, "page %d: the document must always be allowed", p)
		allow, _ = gateDecision(pol, eng, sub, Request{Method: "GET", URL: fmt.Sprintf("https://app.example.com/api/page%d", p), ResourceType: "XHR"})
		require.True(t, allow, "page %d: the runtime XHR (discovery surface) must always be allowed", p)
		for a := 0; a < assetsPerPage; a++ {
			allow, _ := gateDecision(pol, eng, sub, imageReq(fmt.Sprintf("https://app.example.com/assets/p%d/a%d.png", p, a)))
			if !allow {
				blockedPassive++
			}
		}
	}

	require.Positive(t, blockedPassive, "the browser-only subresource budget must bound passive traffic")
	require.GreaterOrEqual(t, eng.RequestsRemaining(), floorRequests,
		"rendering %d asset-heavy pages must leave the deterministic floor its requests", pages)
	require.Equal(t, maxRequests-2*pages, eng.RequestsRemaining(),
		"only the %d documents and %d XHRs are charged to the engagement budget", pages, pages)
}
