package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func openTemp(t *testing.T) (*Log, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "audit.db")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return l, p
}

func TestLog_RoundTripEvent(t *testing.T) {
	l, p := openTemp(t)
	want := Event{Phase: "recon", Kind: "http", SpanID: "s1", ParentID: "p1", Target: "https://a.example/x", Summary: "GET 200", Detail: "d", Outcome: "ok"}
	l.Log(want)
	l.Close()
	got, err := Query(p, Filter{})
	if err != nil || len(got) != 1 {
		t.Fatalf("got %v err %v", got, err)
	}
	g := got[0]
	g.Seq, g.Ts = 0, ""
	if g != want {
		t.Fatalf("got %+v want %+v", got[0], want)
	}
}

func TestQuery_ReturnsSeqAndTs(t *testing.T) {
	l, p := openTemp(t)
	l.Log(Event{Phase: "p", Kind: "k", SpanID: "s", Summary: "a", Ts: "1999-01-01T00:00:00Z", Seq: 99})
	l.Log(Event{Phase: "p", Kind: "k", SpanID: "s", Summary: "b"})
	l.Close()
	got, err := Query(p, Filter{})
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v err %v", got, err)
	}
	prev := 0
	for _, e := range got {
		if e.Seq <= prev {
			t.Fatalf("seq not ascending/non-zero: %+v", got)
		}
		prev = e.Seq
		if _, err := time.Parse(time.RFC3339, e.Ts); err != nil {
			t.Fatalf("bad ts %q: %v", e.Ts, err)
		}
		if strings.HasPrefix(e.Ts, "1999") {
			t.Fatalf("caller ts must be ignored: %q", e.Ts)
		}
	}
	if got[0].Seq == 99 {
		t.Fatal("caller seq must be ignored")
	}
}

func TestOpenQuery_SpecialCharPathRoundTrips(t *testing.T) {
	// A workspace directory whose name contains characters that break a naive
	// "file:"+path DSN ('?', '#', '%', space) must still open, write and read.
	dir := filepath.Join(t.TempDir(), "odd name #1 ?x %z")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "audit.db")
	l, err := Open(p)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	l.Log(Event{Phase: "recon", Kind: "http", SpanID: "s", Summary: "hello"})
	l.Close()
	got, err := Query(p, Filter{})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(got) != 1 || got[0].Summary != "hello" {
		t.Fatalf("got %+v", got)
	}
}

func TestOpenQuery_RelativePathRoundTrips(t *testing.T) {
	// A relative workspace path (as the legacy `-workspace aipentest-workspace`
	// default produces) must not be rendered as a file://<host> URI.
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("ws sub", 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join("ws sub", "audit.db")
	l, err := Open(p)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	l.Log(Event{Phase: "recon", Kind: "http", SpanID: "s", Summary: "rel"})
	l.Close()
	got, err := Query(p, Filter{})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(got) != 1 || got[0].Summary != "rel" {
		t.Fatalf("got %+v", got)
	}
}

func TestLog_NilSinkIsNoOp(t *testing.T) {
	var l *Log
	l.Log(Event{Summary: "x"})
	var s Sink = l
	s.Log(Event{Summary: "y"})
}

func TestLog_RedactsSecrets(t *testing.T) {
	l, p := openTemp(t)
	l.Log(Event{Phase: "p", Kind: "http", SpanID: "s", Target: "https://a.example/x?token=abc123", Summary: "Authorization: Bearer xyz", Detail: "password=hunter2"})
	l.Close()
	got, _ := Query(p, Filter{})
	if len(got) != 1 {
		t.Fatal("no row")
	}
	e := got[0]
	if strings.Contains(e.Target, "abc123") || strings.Contains(e.Summary, "xyz") || strings.Contains(e.Detail, "hunter2") {
		t.Fatalf("not redacted: %+v", e)
	}
}

func TestLog_RedactsSchemelessTarget(t *testing.T) {
	// A finding event sets Target to a model-supplied endpoint that can be
	// schemeless. The ?secret tail must be stripped regardless of the key name,
	// including the keyed "token" case (whose key name must not survive either).
	l, p := openTemp(t)
	l.Log(Event{Phase: "exec", Kind: "finding", SpanID: "s", Target: "reset?token=SECRET"})
	l.Log(Event{Phase: "exec", Kind: "finding", SpanID: "s", Target: "reset?sid=SECRET"})
	l.Close()
	got, _ := Query(p, Filter{})
	if len(got) != 2 {
		t.Fatalf("rows %d", len(got))
	}
	for _, e := range got {
		if strings.Contains(e.Target, "SECRET") || strings.Contains(e.Target, "token") || strings.Contains(e.Target, "sid") {
			t.Fatalf("schemeless target not redacted: %q", e.Target)
		}
	}
}

func TestLog_RedactsOutcome(t *testing.T) {
	// finding events set Outcome to the model's free-text class; a secret there
	// must be redacted like every other model-supplied string.
	l, p := openTemp(t)
	l.Log(Event{Phase: "exec", Kind: "finding", SpanID: "s", Summary: "x", Outcome: "token=SECRET"})
	l.Close()
	got, _ := Query(p, Filter{})
	if len(got) != 1 {
		t.Fatal("no row")
	}
	if strings.Contains(got[0].Outcome, "SECRET") {
		t.Fatalf("outcome not redacted: %q", got[0].Outcome)
	}
}

func TestOpen_CreatesDBWith0600(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.db")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("audit.db mode = %o, want 600", perm)
	}
}

func TestLog_PanicInWriteIsSwallowed(t *testing.T) {
	l, _ := openTemp(t)
	l.Close()
	l.Log(Event{Phase: "p", Kind: "k", SpanID: "s", Summary: "after close"})
	// zero-value Log (nil db) must not panic either
	(&Log{}).Log(Event{Summary: "x"})
}

func TestLog_WriteErrorNonFatal(t *testing.T) {
	l, _ := openTemp(t)
	if _, err := l.db.Exec("DROP TABLE events"); err != nil {
		t.Fatal(err)
	}
	l.Log(Event{Phase: "p", Kind: "k", SpanID: "s", Summary: "x"})
}

func TestLog_ConcurrentWritesSerialize(t *testing.T) {
	l, p := openTemp(t)
	const n = 50
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Log(Event{Phase: "p", Kind: "k", SpanID: "s", Summary: "x", ReqsUsed: 3})
		}()
	}
	wg.Wait()
	l.Close()
	got, err := Query(p, Filter{})
	if err != nil || len(got) != n {
		t.Fatalf("rows %d err %v", len(got), err)
	}
}

func TestSpan_ContextRoundTrip(t *testing.T) {
	if _, ok := SpanFrom(context.Background()); ok {
		t.Fatal("bare ctx should have no span")
	}
	s := Span{ID: NewSpanID(), ParentID: "p", Phase: "exec"}
	got, ok := SpanFrom(WithSpan(context.Background(), s))
	if !ok || got != s {
		t.Fatalf("got %+v %v", got, ok)
	}
	if len(s.ID) == 0 || NewSpanID() == NewSpanID() {
		t.Fatal("span ids should be non-empty and unique")
	}
}

func TestQuery_Filters(t *testing.T) {
	l, p := openTemp(t)
	l.Log(Event{Phase: "recon", Kind: "http", SpanID: "1", Summary: "alpha"})
	l.Log(Event{Phase: "exec", Kind: "http", SpanID: "2", Summary: "beta", Target: "https://t.example/needle"})
	l.Log(Event{Phase: "exec", Kind: "finding", SpanID: "3", Summary: "gamma", Detail: "needle too"})
	l.Close()
	cases := []struct {
		f    Filter
		want []string
	}{
		{Filter{}, []string{"alpha", "beta", "gamma"}},
		{Filter{Phase: "exec"}, []string{"beta", "gamma"}},
		{Filter{Kind: "http"}, []string{"alpha", "beta"}},
		{Filter{Grep: "needle"}, []string{"beta", "gamma"}},
		{Filter{Phase: "exec", Kind: "finding"}, []string{"gamma"}},
		{Filter{Since: "2000-01-01T00:00:00Z"}, []string{"alpha", "beta", "gamma"}},
		{Filter{Since: "2999-01-01T00:00:00Z"}, nil},
	}
	for _, c := range cases {
		got, err := Query(p, c.f)
		if err != nil {
			t.Fatal(err)
		}
		var s []string
		for _, e := range got {
			s = append(s, e.Summary)
		}
		if strings.Join(s, ",") != strings.Join(c.want, ",") {
			t.Errorf("%+v: got %v want %v", c.f, s, c.want)
		}
	}
}

// TestOpen_RechmodsExistingWorldReadableDB pins the fix for an older audit.db
// created 0o644 (before pre-creation tightened it): Open must re-chmod an existing
// file to 0o600, not only newly created ones, so a pre-existing audit trail is not
// left world-readable.
func TestOpen_RechmodsExistingWorldReadableDB(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.db")
	if err := os.WriteFile(p, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Errorf("existing audit.db perm = %o, want 600", got)
	}
}

// TestLog_RecoversFromWritePathPanic forces an ACTUAL panic in the write path (a
// nil db makes Exec nil-deref), distinct from the sql-error paths the other tests
// cover, and confirms Log recovers rather than propagating it (Log must never
// panic out — audit is best-effort and must never crash the engagement).
func TestLog_RecoversFromWritePathPanic(t *testing.T) {
	l := &Log{} // db is nil: the INSERT Exec will nil-dereference and panic
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Log must recover its own panic, but it propagated: %v", r)
		}
	}()
	l.Log(Event{Phase: "p", Kind: "k", Summary: "s"})
}
