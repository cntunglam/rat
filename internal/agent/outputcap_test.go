package agent

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A result within the budget is untouched, so ordinary tool calls behave exactly
// as before.
func TestCapToolOutput_SmallResultUnchanged(t *testing.T) {
	in := `{"status":"success","data":[{"id":1}]}`
	assert.Equal(t, in, capToolOutput(in))
}

// An oversized result keeps a head and a tail with an explicit marker, and stays
// within the byte budget plus the marker.
func TestCapToolOutput_TruncatesWithMarker(t *testing.T) {
	head := strings.Repeat("A", 40*1024)
	tail := `"status":"done"}`
	out := capToolOutput(head + tail)

	assert.Less(t, len(out), len(head+tail), "the oversized result must shrink")
	assert.LessOrEqual(t, len(out), toolOutputCap+512, "and stay near the budget (marker included)")
	assert.Contains(t, out, "truncated", "the model must be told it lost data")
	assert.Contains(t, out, "narrower request", "and how to see more")
	assert.True(t, strings.HasSuffix(out, tail), "the tail survives: trailers carry the status/fields that follow a big array")
	assert.True(t, strings.HasPrefix(out, "AAAA"), "the head survives: it carries the response shape")
}

// Truncation never splits a UTF-8 rune.
func TestCapToolOutput_UTF8Boundary(t *testing.T) {
	in := strings.Repeat("é", 30*1024) // 2 bytes each
	out := capToolOutput(in)
	assert.NotContains(t, out, "\uFFFD")
	for _, r := range out {
		if r == '\uFFFD' {
			t.Fatalf("truncation produced an invalid rune")
		}
	}
}
