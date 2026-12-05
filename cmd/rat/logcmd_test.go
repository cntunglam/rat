package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cntunglam/rat/internal/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seedAuditDB writes a correlated span tree into <dir>/audit.db that mirrors the
// real emitter convention: events share the enclosing span's id. The phase span
// (P) carries its phase start/complete and the gate; the tool_call span (T,
// parent P) carries the tool_call line plus the http/finding/tool_result events
// the tool produced (which inherit T via ctx, with ParentID pointing at P).
func seedAuditDB(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, auditFileName)
	l, err := audit.Open(p)
	require.NoError(t, err)
	l.Log(audit.Event{Phase: "discover", Kind: "phase", SpanID: "P", Summary: "discover starting"})
	l.Log(audit.Event{Phase: "discover", Kind: "tool_call", SpanID: "T", ParentID: "P", Summary: "test_sqli q", ReqsUsed: 2})
	l.Log(audit.Event{Phase: "discover", Kind: "http", SpanID: "T", ParentID: "P", Target: "https://t.example/x", Summary: "GET 200"})
	l.Log(audit.Event{Phase: "discover", Kind: "finding", SpanID: "T", ParentID: "P", Summary: "SQLi on q", Outcome: "high"})
	l.Log(audit.Event{Phase: "discover", Kind: "tool_result", SpanID: "T", ParentID: "P", Summary: "test_sqli ok", Outcome: "ok"})
	l.Log(audit.Event{Phase: "discover", Kind: "gate", SpanID: "P", Summary: "gate sql-injection item1", Outcome: "approved"})
	l.Log(audit.Event{Phase: "discover", Kind: "phase", SpanID: "P", Summary: "discover complete", Outcome: "ok"})
	require.NoError(t, l.Close())
	return p
}

// indexOf is the position of the first line containing sub, or -1.
func lineIndex(lines []string, sub string) int {
	for i, ln := range lines {
		if strings.Contains(ln, sub) {
			return i
		}
	}
	return -1
}

func leadingSpaces(s string) int {
	return len(s) - len(strings.TrimLeft(s, " "))
}

func TestLogCmd_FlatRendersTimeline(t *testing.T) {
	dir := t.TempDir()
	seedAuditDB(t, dir)

	var out, errOut bytes.Buffer
	code := logCmd([]string{"-workspace", dir}, &out, &errOut)
	require.Equal(t, 0, code, "stderr=%s", errOut.String())

	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	// Every seeded event appears, each line carries phase + kind + summary.
	require.Len(t, lines, 7)
	first := lines[0]
	assert.Contains(t, first, "discover")
	assert.Contains(t, first, "phase")
	assert.Contains(t, first, "discover starting")

	// seq order: phase -> tool_call -> http -> finding -> tool_result -> gate -> phase.
	order := []string{"discover starting", "test_sqli q", "GET 200", "SQLi on q", "test_sqli ok", "gate sql-injection item1", "discover complete"}
	prev := -1
	for _, s := range order {
		i := lineIndex(lines, s)
		require.GreaterOrEqual(t, i, 0, "missing %q", s)
		assert.Greater(t, i, prev, "%q out of seq order", s)
		prev = i
	}
}

func TestLogCmd_TreeGroupsBySpan(t *testing.T) {
	dir := t.TempDir()
	seedAuditDB(t, dir)

	var out, errOut bytes.Buffer
	code := logCmd([]string{"-workspace", dir, "--tree"}, &out, &errOut)
	require.Equal(t, 0, code, "stderr=%s", errOut.String())

	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	phaseI := lineIndex(lines, "discover starting")
	toolI := lineIndex(lines, "test_sqli q")
	httpI := lineIndex(lines, "GET 200")
	findI := lineIndex(lines, "SQLi on q")
	gateI := lineIndex(lines, "gate sql-injection item1")
	for _, i := range []int{phaseI, toolI, httpI, findI, gateI} {
		require.GreaterOrEqual(t, i, 0)
	}

	// Nesting by indentation: phase (root) < tool_call (child) < http/finding.
	assert.Less(t, leadingSpaces(lines[phaseI]), leadingSpaces(lines[toolI]), "tool_call nests under phase")
	assert.Less(t, leadingSpaces(lines[toolI]), leadingSpaces(lines[httpI]), "http nests under tool_call")
	assert.Equal(t, leadingSpaces(lines[httpI]), leadingSpaces(lines[findI]), "http and finding are siblings")
	// The gate, whose parent is the phase, sits directly under the phase (same
	// depth as tool_call), not under the tool_call.
	assert.Equal(t, leadingSpaces(lines[toolI]), leadingSpaces(lines[gateI]), "gate nests under the phase")
	// http/finding render after their tool_call parent.
	assert.Greater(t, httpI, toolI)
	assert.Greater(t, findI, toolI)
}

func TestLogCmd_FiltersAndJSON(t *testing.T) {
	dir := t.TempDir()
	seedAuditDB(t, dir)

	// --kind http selects only the http event.
	var out, errOut bytes.Buffer
	code := logCmd([]string{"-workspace", dir, "--kind", "http"}, &out, &errOut)
	require.Equal(t, 0, code, "stderr=%s", errOut.String())
	assert.Contains(t, out.String(), "GET 200")
	assert.NotContains(t, out.String(), "SQLi on q")
	assert.NotContains(t, out.String(), "discover starting")

	// --json emits valid JSON of the rows.
	out.Reset()
	errOut.Reset()
	code = logCmd([]string{"-workspace", dir, "--json"}, &out, &errOut)
	require.Equal(t, 0, code, "stderr=%s", errOut.String())
	var events []audit.Event
	require.NoError(t, json.Unmarshal(out.Bytes(), &events))
	require.Len(t, events, 7)
	assert.Equal(t, "phase", events[0].Kind)
	assert.Equal(t, "tool_call", events[1].Kind)
	assert.Equal(t, 2, events[1].ReqsUsed)
	assert.Equal(t, "gate", events[5].Kind)

	// --json honors filters too.
	out.Reset()
	errOut.Reset()
	code = logCmd([]string{"-workspace", dir, "--json", "--kind", "http"}, &out, &errOut)
	require.Equal(t, 0, code)
	var httpOnly []audit.Event
	require.NoError(t, json.Unmarshal(out.Bytes(), &httpOnly))
	require.Len(t, httpOnly, 1)
	assert.Equal(t, "http", httpOnly[0].Kind)

	// A filter that matches nothing emits an empty array, not JSON null.
	out.Reset()
	errOut.Reset()
	code = logCmd([]string{"-workspace", dir, "--json", "--kind", "nope"}, &out, &errOut)
	require.Equal(t, 0, code)
	assert.Equal(t, "[]", strings.TrimSpace(out.String()))
}

func TestLogCmd_MissingDB(t *testing.T) {
	dir := t.TempDir() // no audit.db inside

	var out, errOut bytes.Buffer
	code := logCmd([]string{"-workspace", dir}, &out, &errOut)
	assert.NotEqual(t, 0, code, "a missing audit.db must exit non-zero")
	assert.Empty(t, out.String(), "no timeline is printed when the db is missing")
	assert.NotEmpty(t, errOut.String(), "a clear message must be printed to stderr")
	assert.Contains(t, strings.ToLower(errOut.String()), "audit")
}

func TestLogCmd_SinceValidation(t *testing.T) {
	dir := t.TempDir()
	seedAuditDB(t, dir)

	// A malformed --since must fail loudly (non-zero, clear stderr) rather than
	// silently mis-filtering via a lexicographic comparison.
	var out, errOut bytes.Buffer
	code := logCmd([]string{"-workspace", dir, "--since", "yesterday"}, &out, &errOut)
	assert.NotEqual(t, 0, code, "a malformed --since must exit non-zero")
	assert.Empty(t, out.String(), "no timeline is printed on a bad --since")
	assert.Contains(t, strings.ToLower(errOut.String()), "rfc3339")

	// A valid RFC3339 --since is accepted and filters the timeline.
	out.Reset()
	errOut.Reset()
	code = logCmd([]string{"-workspace", dir, "--since", "2000-01-01T00:00:00Z"}, &out, &errOut)
	require.Equal(t, 0, code, "stderr=%s", errOut.String())
	assert.Contains(t, out.String(), "discover starting")

	// A zone-offset value is normalised to UTC before the comparison. The seeded
	// rows carry a near-now "Z" timestamp; a --since of 30 min ago rendered in a
	// +02:00 zone must INCLUDE them. Its raw lexical form sorts AFTER the stored
	// "Z" times (the "+02:00" wall clock reads ~2h ahead), so without the UTC
	// normalisation it would wrongly exclude every row.
	since := time.Now().UTC().Add(-30 * time.Minute).In(time.FixedZone("", 2*3600)).Format(time.RFC3339)
	out.Reset()
	errOut.Reset()
	code = logCmd([]string{"-workspace", dir, "--since", since}, &out, &errOut)
	require.Equal(t, 0, code, "stderr=%s", errOut.String())
	assert.Contains(t, out.String(), "discover starting", "a zone-offset --since must be normalised to UTC, not compared lexically")
}

// The subcommand is wired into dispatch and reachable by name.
func TestLogCmd_RegisteredInDispatch(t *testing.T) {
	_, ok := subcommands["log"]
	assert.True(t, ok, "log must be registered as a subcommand")
}

// TestEventLine_SanitizesControlChars pins the viewer-sanitize fix: a stored
// (redacted) summary or target can carry control characters — an ANSI escape, a
// carriage return, a newline — that would otherwise reach the terminal and let a
// crafted value spoof or rewrite viewer output. The rendered line must contain no
// control characters.
func TestEventLine_SanitizesControlChars(t *testing.T) {
	e := audit.Event{
		Kind:    "http",
		Summary: "GET 200\x1b[31mINJECT\r\noverwrite",
		Target:  "https://t.example/\x07\x08x",
		Outcome: "ok\x1b]0;title\x07",
	}
	line := eventLine(e)
	for _, r := range line {
		if r != '\t' && (r < 0x20 || r == 0x7f) {
			t.Fatalf("eventLine leaked control char %q in %q", r, line)
		}
	}
	// the visible text survives (control chars replaced, not the whole field dropped)
	require.Contains(t, line, "INJECT")
	require.Contains(t, line, "overwrite")
}

// TestRenderTree_DropsParentCycle pins the parent-cycle handling: events whose
// spans form a cycle (A's parent is B, B's parent is A) are disconnected from any
// root, so the tree renderer drops them and — crucially — terminates rather than
// recursing forever.
func TestRenderTree_DropsParentCycle(t *testing.T) {
	events := []audit.Event{
		{Seq: 1, SpanID: "A", ParentID: "B", Kind: "phase", Summary: "aaa"},
		{Seq: 2, SpanID: "B", ParentID: "A", Kind: "phase", Summary: "bbb"},
	}
	var buf bytes.Buffer
	done := make(chan struct{})
	go func() { renderTree(&buf, events); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("renderTree did not terminate on a parent cycle")
	}
	out := buf.String()
	assert.NotContains(t, out, "aaa", "a cycle node is dropped, not rendered")
	assert.NotContains(t, out, "bbb")
}
