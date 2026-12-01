package browserrecon

import (
	"context"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/finding"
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
