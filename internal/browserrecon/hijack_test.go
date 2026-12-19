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

// testSub is a decoration ceiling big enough not to interfere with a test that
// is not about it.
func testSub() *subresourceBudget { return newSubresourceBudget(maxSubresourceRequests) }

// documentReq is an application-surface request: it charges the shared
// engagement budget and is never bounded by the decoration ceiling.
func documentReq(rawURL string) Request {
	return Request{Method: "GET", URL: rawURL, ResourceType: "Document"}
}

// imageReq is a passive decoration GET: it charges the engagement budget like
// every request, and additionally the per-browser decoration ceiling.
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

// Every allowed request charges the shared engagement budget, whatever its type
// or method: max_requests is what bounds browser traffic. Decoration GETs
// (image/font/stylesheet/media/texttrack) additionally sit under a per-browser
// ceiling; every other type — including the ones a page can use to reach the
// target (ping/beacon, preflight, prefetch, manifest, CSP report, event source,
// websocket) and any type this Chrome build does not name — is application
// traffic and is charged as such.
func TestGateDecision_EveryAllowedRequestChargesTheEngagementBudget(t *testing.T) {
	budget := &allowAllBudget{}
	sub := testSub()

	passive := []string{"Image", "Font", "Stylesheet", "Media", "TextTrack", "image", "font"}
	application := []string{"Document", "XHR", "Fetch", "Script", "Ping", "Preflight", "Prefetch",
		"Manifest", "CSPViolationReport", "EventSource", "WebSocket", "SignedExchange", "Other", ""}

	for i, rt := range append(append([]string{}, passive...), application...) {
		req := Request{Method: "GET", URL: fmt.Sprintf("https://app.example.com/r%d/%s", i, rt), ResourceType: rt}
		allow, reason := gateDecision(gatePolicy(), budget, sub, req)
		require.True(t, allow, "type %q must be allowed while budget remains", rt)
		require.Equal(t, "allowed: in scope and within budget", reason)
	}
	require.Equal(t, int64(len(passive)+len(application)), budget.calls.Load(),
		"each allowed request charges exactly one engagement-budget unit")
	require.Equal(t, len(passive), sub.uniqueSubresourceURLs(),
		"only allowlisted decoration GETs count against the ceiling")
}

// navigator.sendBeacon and <a ping> requests arrive as CDP type Ping, and they
// are state-changing POSTs to the target. They must be charged and bounded by the
// engagement budget: a page looping beacon calls cannot get unbounded free hits
// on the target, and it cannot keep hitting a state-changing endpoint once the
// engagement budget is gone.
func TestGateDecision_BeaconPostsChargeTheEngagementBudget(t *testing.T) {
	const maxRequests = 40
	pol := gatePolicy()
	eng := httpengine.New(nil, pol, maxRequests)
	sub := newSubresourceBudgetFor(eng)
	beacon := Request{Method: "POST", URL: "https://app.example.com/api/account/delete", ResourceType: "Ping"}

	allowed, denied := 0, 0
	for i := 0; i < 200; i++ {
		allow, reason := gateDecision(pol, eng, sub, beacon)
		if allow {
			allowed++
			continue
		}
		denied++
		require.Equal(t, reasonBudgetExhausted, reason,
			"a beacon POST is denied by the engagement budget, never waved through")
	}
	require.Equal(t, maxRequests, allowed, "the engagement budget bounds beacon POSTs")
	require.Equal(t, 200-maxRequests, denied)
	require.Zero(t, eng.RequestsRemaining())
	require.Zero(t, sub.uniqueSubresourceURLs(), "a non-GET ping is not a decoration")
}

// The decoration class is GET-only: a POST carrying a decoration type is still
// application traffic, charged to the engagement budget and untouched by the
// decoration ceiling.
func TestGateDecision_NonGetDecorationIsApplicationTraffic(t *testing.T) {
	budget := &allowAllBudget{}
	sub := testSub()
	req := Request{Method: "POST", URL: "https://app.example.com/upload.png", ResourceType: "Image"}

	allow, _ := gateDecision(gatePolicy(), budget, sub, req)
	require.True(t, allow)
	require.Equal(t, int64(1), budget.calls.Load())
	require.Zero(t, sub.uniqueSubresourceURLs())

	// A spent ceiling does not block it either: the ceiling governs decorations.
	allow, _ = gateDecision(gatePolicy(), budget, newSubresourceBudget(0), req)
	require.True(t, allow)
	require.Equal(t, int64(2), budget.calls.Load())
}

// Repeats are never free. The same decoration URL fetched again costs a ceiling
// unit and an engagement-budget unit like any other request; the distinct-URL set
// is an accounting statistic, not a free pass.
func TestGateDecision_DecorationRepeatsAreCharged(t *testing.T) {
	budget := &allowAllBudget{}
	sub := newSubresourceBudget(2)
	sprite := imageReq("https://app.example.com/sprite.png")

	for i := 0; i < 2; i++ {
		allow, _ := gateDecision(gatePolicy(), budget, sub, sprite)
		require.True(t, allow, "repeat %d is allowed while the ceiling holds", i)
	}
	allow, reason := gateDecision(gatePolicy(), budget, sub, sprite)
	require.False(t, allow, "a repeat of an already-seen decoration URL must not be free")
	require.Equal(t, reasonSubresourceBudgetExhausted, reason)
	require.Equal(t, int64(2), budget.calls.Load(), "only the two allowed requests charged the engagement budget")
	require.Equal(t, 1, sub.uniqueSubresourceURLs())
}

// Once the decoration ceiling is spent, further decorations are blocked while
// documents, XHR, fetch and scripts keep flowing: losing a page's decorations
// must never lose the application surface.
func TestGateDecision_ExhaustedDecorationCeilingStillAllowsDocuments(t *testing.T) {
	sub := newSubresourceBudget(1)
	allow, _ := gateDecision(gatePolicy(), &allowAllBudget{}, sub, imageReq("https://app.example.com/a.png"))
	require.True(t, allow)

	allow, reason := gateDecision(gatePolicy(), &allowAllBudget{}, sub, imageReq("https://app.example.com/b.png"))
	require.False(t, allow)
	require.Equal(t, reasonSubresourceBudgetExhausted, reason)

	for _, rt := range []string{"Document", "XHR", "Fetch", "Script"} {
		req := Request{Method: "GET", URL: "https://app.example.com/late/" + rt, ResourceType: rt}
		allow, _ := gateDecision(gatePolicy(), &allowAllBudget{}, sub, req)
		require.True(t, allow, "%q must still be allowed after the ceiling is gone", rt)
	}

	// A nil ceiling fails closed for decorations only.
	allow, reason = gateDecision(gatePolicy(), &allowAllBudget{}, nil, imageReq("https://app.example.com/c.png"))
	require.False(t, allow)
	require.Equal(t, reasonSubresourceBudgetExhausted, reason)
	allow, _ = gateDecision(gatePolicy(), &allowAllBudget{}, nil, documentReq("https://app.example.com/page"))
	require.True(t, allow)
}

// The ceiling is per browser instance, but the engagement budget is the global
// cap and it is shared across instances and phases: once it is spent, a second
// browser (the execute-phase one) gets no free decoration traffic and no
// documents either, even though its own ceiling is untouched.
func TestGateDecision_CeilingDoesNotOutliveTheEngagementBudget(t *testing.T) {
	const maxRequests = 100
	pol := gatePolicy()
	eng := httpengine.New(nil, pol, maxRequests)
	discover := newSubresourceBudgetFor(eng)
	execute := newSubresourceBudgetFor(eng)

	for i := 0; i < maxRequests; i++ {
		allow, _ := gateDecision(pol, eng, discover, documentReq(fmt.Sprintf("https://app.example.com/page%d", i)))
		require.True(t, allow, "document %d is within budget", i)
	}
	require.Zero(t, eng.RequestsRemaining())

	for _, sub := range []*subresourceBudget{discover, execute} {
		require.Positive(t, sub.remaining, "this browser's ceiling is untouched")
		for i := 0; i < 20; i++ {
			allow, reason := gateDecision(pol, eng, sub, imageReq(fmt.Sprintf("https://app.example.com/a%d.png", i)))
			require.False(t, allow, "no decoration is free once the engagement budget is spent")
			require.Equal(t, reasonBudgetExhausted, reason)
		}
	}

	allow, reason := gateDecision(pol, eng, execute, documentReq("https://app.example.com/late"))
	require.False(t, allow)
	require.Equal(t, reasonBudgetExhausted, reason)
}

// The ceiling is sized from the engagement budget: the smaller of the 500-request
// cap and 25% of max_requests.
func TestSubresourceBudgetSize(t *testing.T) {
	require.Equal(t, 75, subresourceBudgetSize(300), "25% of a 300-request budget")
	require.Equal(t, maxSubresourceRequests, subresourceBudgetSize(10_000), "capped at 500")
	require.Equal(t, maxSubresourceRequests, subresourceBudgetSize(0), "an unreported maximum gets the cap")
	require.Equal(t, maxSubresourceRequests, subresourceBudgetSize(-1), "a negative maximum is treated as unreported")
	require.Equal(t, maxSubresourceRequests, newSubresourceBudgetFor(&allowAllBudget{}).remaining,
		"a counter that does not report its maximum gets the cap")
	require.Equal(t, 250, newSubresourceBudgetFor(httpengine.New(nil, gatePolicy(), 1000)).remaining,
		"httpengine.Engine reports max_requests, so the ceiling is sized from it")
}

// Integration-style: rendering asset-heavy pages against a real engagement budget
// must leave the execute-phase deterministic floor its requests. Decorations are
// charged like every other request but bounded by the ceiling, so 5 SPA pages of
// 120 assets each cannot consume a 300-request budget, while the documents and
// runtime XHRs — the discovery surface — are never the ones turned away.
func TestGateDecision_AssetHeavyRendersLeaveTheDetectionFloorItsBudget(t *testing.T) {
	const (
		maxRequests   = 300
		pages         = 5
		assetsPerPage = 120
		floorRequests = 60 // posture/exposure/IDOR/CSRF/DOM-XSS sweeps run before the agent loop
	)
	pol := gatePolicy()
	eng := httpengine.New(nil, pol, maxRequests)
	sub := newSubresourceBudgetFor(eng)
	ceiling := subresourceBudgetSize(maxRequests)

	blockedDecorations := 0
	for p := 0; p < pages; p++ {
		allow, _ := gateDecision(pol, eng, sub, documentReq(fmt.Sprintf("https://app.example.com/page%d", p)))
		require.True(t, allow, "page %d: the document must always be allowed", p)
		xhr := Request{Method: "GET", URL: fmt.Sprintf("https://app.example.com/api/page%d", p), ResourceType: "XHR"}
		allow, _ = gateDecision(pol, eng, sub, xhr)
		require.True(t, allow, "page %d: the runtime XHR (discovery surface) must always be allowed", p)
		for a := 0; a < assetsPerPage; a++ {
			allow, reason := gateDecision(pol, eng, sub, imageReq(fmt.Sprintf("https://app.example.com/assets/p%d/a%d.png", p, a)))
			if !allow {
				blockedDecorations++
				require.Equal(t, reasonSubresourceBudgetExhausted, reason)
			}
		}
	}

	require.Equal(t, pages*assetsPerPage-ceiling, blockedDecorations,
		"the ceiling bounds decoration traffic")
	require.GreaterOrEqual(t, eng.RequestsRemaining(), floorRequests,
		"rendering %d asset-heavy pages must leave the deterministic floor its requests", pages)
	require.Equal(t, maxRequests-2*pages-ceiling, eng.RequestsRemaining(),
		"the %d documents, %d XHRs and %d allowed decorations are charged to the engagement budget", pages, pages, ceiling)
}
