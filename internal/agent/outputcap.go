package agent

import (
	"fmt"
)

// Tool results are re-sent to the provider on EVERY subsequent turn, so one
// oversized result is paid for again and again: a measured live run spent ~73%
// of its 629k tokens re-sending a single ~20k-token HTTP body 17 times. The cap
// bounds that cost while keeping the head of the result (where an API's shape and
// the first rows of data live) and telling the model exactly how much it lost, so
// it can ask for a narrower request instead of drowning in one payload.
const (
	// toolOutputCap is the maximum number of BYTES of a single tool result that is
	// kept in the transcript.
	toolOutputCap = 24 * 1024
	// toolOutputHead is how much of the kept budget goes to the head of the
	// result; the remainder is the tail, which often carries the fields that
	// follow a large array (statuses, pagination, error trailers).
	toolOutputHead = 18 * 1024
)

// capToolOutput truncates an oversized tool result to the transcript budget,
// keeping a head and a tail slice with an explicit elision marker in between. A
// result within the budget is returned unchanged (byte-identical), so ordinary
// results are unaffected.
func capToolOutput(s string) string {
	if len(s) <= toolOutputCap {
		return s
	}
	head := toolOutputHead
	if head > toolOutputCap {
		head = toolOutputCap
	}
	tail := toolOutputCap - head
	elided := len(s) - head - tail
	// Cut on a UTF-8 boundary so the transcript never carries invalid text.
	for head > 0 && head < len(s) && s[head]&0xC0 == 0x80 {
		head--
	}
	start := len(s) - tail
	for start < len(s) && s[start]&0xC0 == 0x80 {
		start++
	}
	return fmt.Sprintf("%s\n…[truncated %d bytes of tool output; the full result stays in the workspace artifacts — re-run with a narrower request (fewer rows, a specific path, a paged range) to see more]…\n%s",
		s[:head], elided, s[start:])
}
