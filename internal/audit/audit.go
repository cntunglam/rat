// Package audit is a best-effort SQLite audit log of an engagement run.
// It is a leaf package (stdlib, the sqlite driver and internal/llm only).
// A failure here must never affect the engagement: Log never panics and never
// returns an error, and a nil *Log is a valid no-op Sink.
package audit

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/lamcao/aipentest/internal/llm"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, phase TEXT NOT NULL,
  kind TEXT NOT NULL, span_id TEXT NOT NULL, parent_id TEXT, target TEXT,
  summary TEXT NOT NULL, detail TEXT, outcome TEXT, reqs_used INTEGER);
CREATE INDEX IF NOT EXISTS idx_events_phase ON events(phase);
CREATE INDEX IF NOT EXISTS idx_events_span ON events(span_id);`

// Span identifies a unit of work; it travels on the context.
type Span struct{ ID, ParentID, Phase string }

type spanKey struct{}

// WithSpan returns a context carrying s.
func WithSpan(ctx context.Context, s Span) context.Context {
	return context.WithValue(ctx, spanKey{}, s)
}

// SpanFrom returns the span carried by ctx, if any.
func SpanFrom(ctx context.Context) (Span, bool) {
	s, ok := ctx.Value(spanKey{}).(Span)
	return s, ok
}

// NewSpanID returns a short random hex id.
func NewSpanID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%012x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// Event is one audit record. ReqsUsed 0 is stored as NULL.
//
// Seq and Ts are populated by Query only: Seq is the autoincrement key and Ts
// the RFC3339 UTC write time. Log ignores both (the write path owns them).
type Event struct {
	Phase, Kind, SpanID, ParentID, Target, Summary, Detail, Outcome string
	ReqsUsed                                                        int
	Seq                                                             int
	Ts                                                              string
}

// Sink receives audit events. A nil *Log is a valid, no-op Sink.
type Sink interface{ Log(Event) }

// Log is the SQLite-backed Sink.
type Log struct {
	mu sync.Mutex
	db *sql.DB
}

// dsn builds a modernc/sqlite file: URI for path. The path is percent-encoded
// via net/url so a workspace path containing '?', '#' or '%' is not misparsed
// (both Go's first-'?'-wins DSN split and SQLite's own URI path parser), and a
// busy_timeout pragma is set so a concurrent reader (e.g. `aipentest log`)
// during an active run retries briefly instead of failing with SQLITE_BUSY.
// When readOnly is set the database is opened mode=ro.
//
// OmitHost keeps a relative path (e.g. "aipentest-workspace/audit.db") from
// being rendered as "file://aipentest-workspace/..." where the first segment
// would be misread as a URI authority; the result is "file:<escaped-path>".
func dsn(path string, readOnly bool) string {
	raw := "_pragma=busy_timeout(5000)"
	if readOnly {
		raw = "mode=ro&" + raw
	}
	u := url.URL{Scheme: "file", OmitHost: true, Path: path, RawQuery: raw}
	return u.String()
}

// Open eagerly opens/creates the audit database at path and its schema.
func Open(path string) (*Log, error) {
	// Pre-create the file with 0o600 so the audit trail — redacted, but still
	// operational data — is never world-readable (the sqlite driver would create
	// it 0o644). O_RDWR (not O_CREATE alone) makes this fail with EISDIR when the
	// path is a directory, so an unopenable path still returns an error. The
	// create-mode is only applied to a NEW file, so also Chmod to tighten an
	// existing db an older build may have left 0o644 (best-effort: a file we can
	// open O_RDWR but not chmod — e.g. not owner — is left as-is).
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600); err != nil {
		return nil, err
	} else {
		_ = f.Chmod(0o600)
		f.Close()
	}
	db, err := sql.Open("sqlite", dsn(path, false))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Log{db: db}, nil
}

func warn(v any) {
	log.Printf("WARNING: audit: %s", llm.Redact(fmt.Sprint(v)))
}

// Log redacts and inserts e. It never panics and never returns an error.
func (l *Log) Log(e Event) {
	if l == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			warn(r)
		}
	}()
	l.mu.Lock()
	defer l.mu.Unlock()

	// Target is always run through RedactURL: a finding event sets Target to a
	// model-supplied endpoint that may be schemeless (e.g. "reset?token=SECRET"),
	// and RedactURL strips the ?/# tail (where an unkeyed secret rides) that plain
	// Redact would leave intact. RedactURL handles the non-URL case itself.
	target := llm.RedactURL(e.Target)
	var reqs any
	if e.ReqsUsed != 0 {
		reqs = e.ReqsUsed
	}
	_, err := l.db.Exec(`INSERT INTO events
(ts, phase, kind, span_id, parent_id, target, summary, detail, outcome, reqs_used)
VALUES (?,?,?,?,?,?,?,?,?,?)`,
		time.Now().UTC().Format(time.RFC3339), e.Phase, e.Kind, e.SpanID,
		nullable(e.ParentID), nullable(target), llm.Redact(e.Summary),
		nullable(llm.Redact(e.Detail)), nullable(llm.Redact(e.Outcome)), reqs)
	if err != nil {
		warn(err)
	}
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Close closes the database. Safe on a nil Log.
func (l *Log) Close() error {
	if l == nil || l.db == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.db.Close()
}

// Filter selects events for Query. Empty fields are ignored. Since is an
// RFC3339 timestamp (events at or after it); Grep is a substring match over
// summary, target and detail.
type Filter struct{ Phase, Kind, Since, Grep string }

// Query reads events from the database at path (read-only), ordered by seq.
func Query(path string, f Filter) ([]Event, error) {
	db, err := sql.Open("sqlite", dsn(path, true))
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	q := `SELECT seq, ts, phase, kind, span_id, COALESCE(parent_id,''), COALESCE(target,''),
summary, COALESCE(detail,''), COALESCE(outcome,''), COALESCE(reqs_used,0)
FROM events WHERE 1=1`
	var args []any
	if f.Phase != "" {
		q += " AND phase = ?"
		args = append(args, f.Phase)
	}
	if f.Kind != "" {
		q += " AND kind = ?"
		args = append(args, f.Kind)
	}
	if f.Since != "" {
		q += " AND ts >= ?"
		args = append(args, f.Since)
	}
	if f.Grep != "" {
		q += " AND (instr(summary, ?) > 0 OR instr(COALESCE(target,''), ?) > 0 OR instr(COALESCE(detail,''), ?) > 0)"
		args = append(args, f.Grep, f.Grep, f.Grep)
	}
	q += " ORDER BY seq"
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.Seq, &e.Ts, &e.Phase, &e.Kind, &e.SpanID, &e.ParentID, &e.Target,
			&e.Summary, &e.Detail, &e.Outcome, &e.ReqsUsed); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
