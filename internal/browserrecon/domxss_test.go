package browserrecon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// CheckDOMXSS injects a uniquely-marked, non-destructive payload into one
// parameter and reports a hit ONLY when that marker is observed executing in a
// DOM sink. A sink that escapes/encodes the value neutralises the payload, so no
// marker fires and no hit is reported.
func TestDOMXSS_DetectsSinkExecution(t *testing.T) {
	const target = "https://app.example.com/search"

	t.Run("marked payload executes in a sink -> hit + evidence", func(t *testing.T) {
		b := NewFakeBrowser(nil)
		b.DOMXSSSinks = map[string]bool{"q": true} // q is an unescaped sink
		hit, ev, err := CheckDOMXSS(context.Background(), b, target, "q")
		require.NoError(t, err)
		assert.True(t, hit, "an unescaped sink that executes the marker must be a hit")

		// The browser was actually driven exactly once, against the named param.
		require.Len(t, b.DOMXSSProbes, 1, "the check must drive the browser exactly once")
		assert.Equal(t, "q", b.DOMXSSProbes[0].Param)

		// Evidence is the browser-captured observation: the injected PoC URL and a
		// note naming the unique marker that was observed executing in a sink.
		assert.NotEmpty(t, ev.Note, "a hit must carry the browser-captured observation")
		assert.Contains(t, ev.Request.URL, "q=", "evidence must carry the injected PoC URL")
		assert.Contains(t, ev.Note, b.DOMXSSProbes[0].Marker,
			"the proof of execution is the unique marker observed in the sink")
	})

	t.Run("escaped/encoded value -> no hit", func(t *testing.T) {
		b := NewFakeBrowser(nil)
		b.DOMXSSSinks = map[string]bool{"q": false} // q is escaped: marker never fires
		hit, ev, err := CheckDOMXSS(context.Background(), b, target, "q")
		require.NoError(t, err)
		assert.False(t, hit, "an escaped/encoded value must not be reported as a hit")
		assert.Empty(t, ev.Note, "no observation may be returned when nothing executed")
		// Even on a miss, the check must have actually probed (not guessed).
		require.Len(t, b.DOMXSSProbes, 1)
	})
}

// A browser that cannot run a DOM-XSS probe is handled gracefully: the check
// reports ErrUnsupported rather than panicking or silently claiming safety.
func TestDOMXSS_UnsupportedBrowser(t *testing.T) {
	_, _, err := CheckDOMXSS(context.Background(), notAProber{}, "https://app.example.com/x", "q")
	require.ErrorIs(t, err, ErrUnsupported)
}

// notAProber is a Browser that is not a DOMXSSProber.
type notAProber struct{}

func (notAProber) Render(context.Context, string) (Page, error) { return nil, nil }
func (notAProber) Close() error                                 { return nil }
