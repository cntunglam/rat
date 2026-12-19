package browserrecon

import (
	"context"
	"strings"
	"testing"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// DOMXSSTargets seeds the well-known hash-routed fragment sink for each in-scope
// base, so the deterministic driver reaches #/search?q= without the model having
// to guess the route or parameter.
func TestDOMXSSTargets_SeedsFragmentSink(t *testing.T) {
	got := DOMXSSTargets([]string{"http://localhost:3000"})
	require.Len(t, got, 1)
	assert.Equal(t, "http://localhost:3000/#/search?q=", got[0].URL)
	assert.Equal(t, "q", got[0].Param)
}

// A trailing slash on the base must not double up, and an empty/garbage base is
// skipped rather than producing a malformed target.
func TestDOMXSSTargets_NormalisesBases(t *testing.T) {
	got := DOMXSSTargets([]string{"http://localhost:3000/", "", "  "})
	require.Len(t, got, 1, "trailing slash dedups to the same target; blanks are skipped")
	assert.Equal(t, "http://localhost:3000/#/search?q=", got[0].URL)
}

// The fragment-sink target must actually drive the browser against the FRAGMENT
// query param: CheckDOMXSS injects the marked payload into the #/search?q= sink
// (not the top-level query), and a hit is reported when the marker executes.
func TestDOMXSS_FragmentSinkInjection(t *testing.T) {
	tgt := DOMXSSTargets([]string{"http://localhost:3000"})[0]

	b := NewFakeBrowser(nil)
	b.DOMXSSSinks = map[string]bool{"q": true}
	hit, ev, err := CheckDOMXSS(context.Background(), b, tgt.URL, tgt.Param)
	require.NoError(t, err)
	assert.True(t, hit)

	require.Len(t, b.DOMXSSProbes, 1)
	injected := b.DOMXSSProbes[0].URL
	// The payload landed in the FRAGMENT query (after the #), never in a top-level
	// server query string before the #.
	frag := injected[strings.IndexByte(injected, '#'):]
	assert.Contains(t, frag, "/search?q=", "payload must be injected into the fragment's q param")
	assert.NotContains(t, injected[:strings.IndexByte(injected, '#')], "q=",
		"the top-level query must stay clean; the SPA reads q from the fragment")
	// The marked payload (percent-encoded) is present, proving a real injection.
	assert.Contains(t, frag, "%3Cimg", "the marked <img ...> payload must be injected (encoded)")
	assert.NotEmpty(t, ev.Note)
}

// DOMXSSFinding carries the scored class and the browser observation as evidence.
func TestDOMXSSFinding_Shape(t *testing.T) {
	f := DOMXSSFinding("http://localhost:3000/#/search?q=", "q", finding.Evidence{Note: "marker fired"})
	assert.Equal(t, "dom-xss", f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.False(t, f.Unverified, "a native browser observation is verified, not a concern")
	assert.True(t, f.Active)
	require.Len(t, f.Evidence, 1)
	assert.Contains(t, f.Evidence[0].Note, "marker fired")
}

// The probe targets come from the fragment routes the crawlers actually
// discovered: a route observed with a query parameter becomes a target with that
// parameter's value emptied (CheckDOMXSS injects the marked payload), keeping the
// route's other observed parameters so the view still renders. Routes without a
// parameter have no injection point, and a plain server path is not a fragment
// sink, so neither is probed.
func TestDOMXSSTargets_SeedsFromDiscoveredRoutes(t *testing.T) {
	got := DOMXSSTargets([]string{"http://app.test"},
		"/#/orders",          // hash route, no query param: nothing to inject into
		"/api/users?id=1",    // a server path, not a fragment sink
		"/#/lookup?term=cat", // a discovered route with a param
		"https://app.test/#/product?id=7&review=1",
	)
	require.Len(t, got, 3)
	assert.Equal(t, DOMXSSTarget{URL: "http://app.test/#/lookup?term=", Param: "term"}, got[0])
	// Both params of a two-param route are probed, one target each, in sorted
	// param order; the non-probed param keeps its observed value.
	assert.Equal(t, DOMXSSTarget{URL: "http://app.test/#/product?id=&review=1", Param: "id"}, got[1])
	assert.Equal(t, DOMXSSTarget{URL: "http://app.test/#/product?id=7&review=", Param: "review"}, got[2])
}

// Discovered routes REPLACE the hardcoded seed list rather than adding to it:
// probing a route the app does not have is wasted browser time, and the seed
// list exists only for an engagement where nothing was discovered.
func TestDOMXSSTargets_DiscoveredRoutesReplaceTheHardcodedSeed(t *testing.T) {
	got := DOMXSSTargets([]string{"http://app.test", "http://app.test/"}, "/#/lookup?term=cat", "/#/lookup?term=dog")
	require.Len(t, got, 1, "the same route+param discovered twice is one target; a repeated base dedups")
	assert.Equal(t, "http://app.test/#/lookup?term=", got[0].URL)
	for _, tg := range got {
		assert.NotContains(t, tg.URL, "/search", "the hardcoded fallback seed must not be probed once a route was discovered")
	}
}

// With nothing discovered — no routes at all, or only routes a probe cannot use
// — the well-known fragment sink is still seeded, so a fresh engagement keeps
// its deterministic DOM-XSS coverage.
func TestDOMXSSTargets_FallsBackToKnownSeedWhenNothingDiscovered(t *testing.T) {
	for _, discovered := range [][]string{
		nil,
		{},
		{"/#/orders", "/api/users?id=1", "/plain", "#top"},
	} {
		got := DOMXSSTargets([]string{"http://localhost:3000"}, discovered...)
		require.Len(t, got, 1, "discovered=%v", discovered)
		assert.Equal(t, "http://localhost:3000/#/search?q=", got[0].URL)
		assert.Equal(t, "q", got[0].Param)
	}
}

// A discovered route must actually drive the browser against the FRAGMENT query
// parameter, exactly like the fallback seed does.
func TestDOMXSS_DiscoveredRouteDrivesFragmentInjection(t *testing.T) {
	tgt := DOMXSSTargets([]string{"http://localhost:3000"}, "/#/lookup?term=cat")[0]

	b := NewFakeBrowser(nil)
	b.DOMXSSSinks = map[string]bool{"term": true}
	hit, ev, err := CheckDOMXSS(context.Background(), b, tgt.URL, tgt.Param)
	require.NoError(t, err)
	assert.True(t, hit)

	require.Len(t, b.DOMXSSProbes, 1)
	injected := b.DOMXSSProbes[0].URL
	frag := injected[strings.IndexByte(injected, '#'):]
	assert.Contains(t, frag, "/lookup?term=", "the payload must be injected into the discovered route's fragment param")
	assert.Contains(t, frag, "%3Cimg", "the marked payload must be injected (encoded)")
	assert.NotEmpty(t, ev.Note)
}
