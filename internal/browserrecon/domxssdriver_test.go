package browserrecon

import (
	"context"
	"fmt"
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

// The probe targets are the fragment routes the crawlers discovered, alongside
// the well-known seed. A discovered route yields one target per query parameter
// with the observed values dropped, so a route seen with many value combinations
// is probed once per (document, route, parameter); a route discovered under a
// sub-path is probed on that document. A route with no parameter has no injection
// point and a plain server path is not a fragment sink, so neither is probed.
func TestDOMXSSTargets_SeedsFromDiscoveredRoutes(t *testing.T) {
	got := DOMXSSTargets([]string{"http://app.test"},
		"/#/orders",                // hash route, no query param: nothing to inject into
		"/api/users?id=1",          // a server path, not a fragment sink
		"/#/lookup?term=cat",       // a discovered route with a param
		"/app#/lookup?term=dog",    // the same route under a sub-path: its own document
		"/#/product?id=7&review=1", // two params on one route
		"/#/product?id=8&review=2", // other values for the same route: no new targets
	)
	assert.Equal(t, []DOMXSSTarget{
		{URL: "http://app.test/#/search?q=", Param: "q"},
		{URL: "http://app.test/#/lookup?term=", Param: "term"},
		{URL: "http://app.test/app#/lookup?term=", Param: "term"},
		{URL: "http://app.test/#/product?id=&review=", Param: "id"},
		{URL: "http://app.test/#/product?id=&review=", Param: "review"},
	}, got)
}

// A route discovered under a sub-path lives on that document: probing it on the
// site root would render a page that has no such sink, so the probe could never
// fire. The document part of the endpoint is resolved against the base.
func TestDOMXSSTargets_ProbesTheDocumentTheRouteWasFoundOn(t *testing.T) {
	got := DOMXSSTargets([]string{"http://app.test"}, "/app#/lookup?term=cat", "/docs/v2#/x?q=1")
	assert.Equal(t, []DOMXSSTarget{
		{URL: "http://app.test/#/search?q=", Param: "q"},
		{URL: "http://app.test/app#/lookup?term=", Param: "term"},
		{URL: "http://app.test/docs/v2#/x?q=", Param: "q"},
	}, got)

	// An absolute discovered endpoint resolves to itself, so a route found on one
	// in-scope host is not probed against a different base.
	abs := DOMXSSTargets([]string{"http://app.test"}, "https://app.test/app#/lookup?term=cat")
	require.Len(t, abs, 2)
	assert.Equal(t, DOMXSSTarget{URL: "https://app.test/app#/lookup?term=", Param: "term"}, abs[1])
}

// Each target is auto-approvable and costs one execute-phase browser render, so
// the total is capped: a surface with hundreds of parameterised routes cannot
// turn the DOM-XSS sweep into an unbounded render loop. The build order is
// deterministic, so the cap keeps the same targets from run to run and never
// drops the known seed.
func TestDOMXSSTargets_CapsTotalTargets(t *testing.T) {
	endpoints := make([]string, 0, 200)
	for i := 0; i < 200; i++ {
		endpoints = append(endpoints, fmt.Sprintf("/#/product%d?id=%d&ref=r%d", i, i, i))
	}
	got := DOMXSSTargets([]string{"http://app.test", "http://app2.test"}, endpoints...)
	require.Len(t, got, maxDOMXSSTargets)
	assert.Equal(t, "http://app.test/#/search?q=", got[0].URL, "the known seed is first, so the cap never drops it")
	assert.Equal(t, got, DOMXSSTargets([]string{"http://app.test", "http://app2.test"}, endpoints...),
		"the same input yields the same capped set")
}

// The known seed is probed alongside the discovered routes — it is
// false-positive-safe and covers the classic sink an app may not link to — and
// only once: a discovered route that IS the seed dedupes against it.
func TestDOMXSSTargets_AlwaysIncludesKnownSeedDeduped(t *testing.T) {
	got := DOMXSSTargets([]string{"http://app.test", "http://app.test/"}, "/#/track-result?id=5", "/#/track-result?id=6")
	assert.Equal(t, []DOMXSSTarget{
		{URL: "http://app.test/#/search?q=", Param: "q"},
		{URL: "http://app.test/#/track-result?id=", Param: "id"},
	}, got, "the known seed is kept alongside the discovered route; a repeated base and a repeated route+param dedupe")

	dup := DOMXSSTargets([]string{"http://app.test"}, "/#/search?q=cat")
	assert.Equal(t, []DOMXSSTarget{{URL: "http://app.test/#/search?q=", Param: "q"}}, dup,
		"a discovered route identical to the seed yields one target")
}

// With nothing discovered — no routes at all, or none a probe can use — the
// well-known fragment sink is still probed, so an engagement whose crawl found no
// hash route keeps its deterministic DOM-XSS coverage.
func TestDOMXSSTargets_FallsBackToKnownSeedWhenNothingDiscovered(t *testing.T) {
	for _, discovered := range [][]string{
		nil,
		{},
		{"/#/orders", "/api/users?id=1", "/plain", "#top", "#/"},
	} {
		got := DOMXSSTargets([]string{"http://localhost:3000"}, discovered...)
		require.Len(t, got, 1, "discovered=%v", discovered)
		assert.Equal(t, "http://localhost:3000/#/search?q=", got[0].URL)
		assert.Equal(t, "q", got[0].Param)
	}
}

// A discovered route must actually drive the browser against the FRAGMENT query
// parameter, exactly like the known seed does.
func TestDOMXSS_DiscoveredRouteDrivesFragmentInjection(t *testing.T) {
	var tgt DOMXSSTarget
	for _, tg := range DOMXSSTargets([]string{"http://localhost:3000"}, "/#/lookup?term=cat") {
		if tg.Param == "term" {
			tgt = tg
		}
	}
	require.Equal(t, "http://localhost:3000/#/lookup?term=", tgt.URL)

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
