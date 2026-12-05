package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/cntunglam/rat/internal/audit"
	"github.com/cntunglam/rat/internal/llm"
)

// logHandler drives the `log` subcommand, reading the per-workspace audit.db and
// rendering it to stdout (errors to the package stderr). It is read-only: it
// never opens the database for writing.
func logHandler(args []string) int {
	return logCmd(args, os.Stdout, stderr)
}

// logCmd parses the `log` flags and renders the audit timeline to out, with
// operator-facing errors to errOut. It returns a process exit code. It is the
// testable core of logHandler.
func logCmd(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	wsDir := fs.String("workspace", "", "engagement workspace directory")
	phase := fs.String("phase", "", "only events in this phase")
	kind := fs.String("kind", "", "only events of this kind (phase|tool_call|http|finding|gate|warning)")
	since := fs.String("since", "", "only events at or after this RFC3339 timestamp")
	grep := fs.String("grep", "", "only events whose summary/target/detail contain this substring")
	tree := fs.Bool("tree", false, "render events grouped into their span tree")
	asJSON := fs.Bool("json", false, "emit the matching events as JSON")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(errOut, "log: %v\n", err)
		return 2
	}
	if *wsDir == "" {
		fmt.Fprintln(errOut, "log: -workspace is required")
		return 2
	}
	// --since is compared against the stored RFC3339 UTC timestamps, so it must be
	// a valid RFC3339 value; a malformed one would filter lexicographically and
	// silently mis-select. Parse it, and normalise to UTC so a value with a zone
	// offset (e.g. +02:00) still compares correctly against the stored "Z" times.
	sinceArg := *since
	if sinceArg != "" {
		t, perr := time.Parse(time.RFC3339, sinceArg)
		if perr != nil {
			fmt.Fprintf(errOut, "log: --since must be an RFC3339 timestamp (e.g. 2026-01-02T15:04:05Z): %v\n", perr)
			return 2
		}
		sinceArg = t.UTC().Format(time.RFC3339)
	}

	dbPath := filepath.Join(*wsDir, auditFileName)
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(errOut, "log: no audit log at %s; enable audit_log on the run to produce one.\n", dbPath)
		} else {
			fmt.Fprintf(errOut, "log: cannot access the audit log at %s: %s\n", dbPath, llm.Redact(err.Error()))
		}
		return 1
	}

	events, err := audit.Query(dbPath, audit.Filter{
		Phase: *phase, Kind: *kind, Since: sinceArg, Grep: *grep,
	})
	if err != nil {
		fmt.Fprintf(errOut, "log: reading the audit log at %s failed: %s\n", dbPath, llm.Redact(err.Error()))
		return 1
	}

	switch {
	case *asJSON:
		return renderJSON(out, errOut, events)
	case *tree:
		renderTree(out, events)
	default:
		renderFlat(out, events)
	}
	return 0
}

// shortTS renders an RFC3339 timestamp as HH:MM:SS, falling back to the raw
// value when it cannot be parsed.
func shortTS(ts string) string {
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.Format("15:04:05")
	}
	return ts
}

// eventLine is the summary + target + outcome/reqs description shared by the
// flat and tree renderers. The (already redacted) target is appended when it is
// not already part of the summary, so an http line carries its URL and a --grep
// hit on a target shows the matched text.
func eventLine(e audit.Event) string {
	s := e.Summary
	if e.Target != "" && !strings.Contains(s, e.Target) {
		s += " " + e.Target
	}
	if e.Outcome != "" {
		s += " -> " + e.Outcome
	}
	if e.ReqsUsed > 0 {
		s += fmt.Sprintf(" [reqs=%d]", e.ReqsUsed)
	}
	return sanitizeLine(s)
}

// sanitizeLine neutralizes control characters in a value bound for the terminal.
// A stored summary/target/outcome is redacted but can still carry an ANSI escape,
// a carriage return, or a newline that would let a crafted value rewrite or spoof
// the viewer's output; each control character (tab excepted, it is harmless in the
// column layout) is replaced with a space.
func sanitizeLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\t' && unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

// renderFlat prints one line per event in seq order.
func renderFlat(out io.Writer, events []audit.Event) {
	for _, e := range events {
		fmt.Fprintf(out, "%-8s %-9s %-10s %s\n",
			shortTS(e.Ts), e.Phase, e.Kind, eventLine(e))
	}
}

// spanNode groups the events logged under a single span id with its child spans.
type spanNode struct {
	id       string
	parent   string
	events   []audit.Event
	children []*spanNode
	minSeq   int
}

// printTreeEvent writes one indented tree line for e at the given depth.
func printTreeEvent(out io.Writer, depth int, e audit.Event) {
	fmt.Fprintf(out, "%s▸ %-10s %s\n", strings.Repeat("  ", depth), e.Kind, eventLine(e))
}

// renderTree prints events as a correlated span tree. Events are grouped by span
// id, and a span is linked under the span its events name as ParentID. The
// emitters share a span id for one unit of work: a phase span carries its
// phase/gate/warning/recon-http events, and a tool_call span carries its
// tool_call line plus the http/finding/tool_result events the tool produced
// (which inherit the tool_call's span via ctx) with ParentID pointing at the
// phase. So a span's opening phase/tool_call event is treated as a header line
// at depth d and the span's remaining events (and its child spans) render at
// d+1 — nesting http/finding under their tool_call, and the tool_call and any
// gate under the phase.
func renderTree(out io.Writer, events []audit.Event) {
	nodes := map[string]*spanNode{}
	var order []*spanNode
	for _, e := range events {
		n := nodes[e.SpanID]
		if n == nil {
			n = &spanNode{id: e.SpanID, parent: e.ParentID, minSeq: e.Seq}
			nodes[e.SpanID] = n
			order = append(order, n)
		}
		if n.parent == "" && e.ParentID != "" {
			n.parent = e.ParentID
		}
		n.events = append(n.events, e)
	}

	// Link children to parents; a span whose parent is unknown (e.g. a filtered
	// view that dropped the phase) renders as a root.
	var roots []*spanNode
	for _, n := range order {
		if p := nodes[n.parent]; p != nil && n.parent != n.id {
			p.children = append(p.children, n)
		} else {
			roots = append(roots, n)
		}
	}

	var walk func(n *spanNode, depth int)
	walk = func(n *spanNode, depth int) {
		body := n.events
		bodyDepth := depth
		// A leading phase/tool_call event is the span's header; its siblings and
		// child spans nest one level deeper.
		if len(body) > 0 && (body[0].Kind == "phase" || body[0].Kind == "tool_call") {
			printTreeEvent(out, depth, body[0])
			body = body[1:]
			bodyDepth = depth + 1
		}
		// Interleave the remaining events and the child spans by seq so the
		// chronological order is preserved across the hierarchy.
		type item struct {
			seq   int
			event *audit.Event
			child *spanNode
		}
		var items []item
		for i := range body {
			items = append(items, item{seq: body[i].Seq, event: &body[i]})
		}
		for _, c := range n.children {
			items = append(items, item{seq: c.minSeq, child: c})
		}
		sort.SliceStable(items, func(i, j int) bool { return items[i].seq < items[j].seq })
		for _, it := range items {
			if it.event != nil {
				printTreeEvent(out, bodyDepth, *it.event)
			} else {
				walk(it.child, bodyDepth)
			}
		}
	}
	for _, r := range roots {
		walk(r, 0)
	}
}

// renderJSON marshals the events as indented JSON. A nil result is emitted as
// an empty array rather than JSON null.
func renderJSON(out, errOut io.Writer, events []audit.Event) int {
	if events == nil {
		events = []audit.Event{}
	}
	b, err := json.MarshalIndent(events, "", "  ")
	if err != nil {
		fmt.Fprintf(errOut, "log: encoding events as JSON failed: %s\n", llm.Redact(err.Error()))
		return 1
	}
	fmt.Fprintln(out, string(b))
	return 0
}
