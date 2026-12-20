package checks

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the time-based SQLi oracle (PR-2 test row B3): the database
// pause payloads, the two-baseline + threshold + reproduction oracle, and the
// class/gating constants that keep it out of every auto-approval path. The
// DISPATCH gate (allow_destructive plus an approved mutating item, zero probes
// when closed) is covered in internal/agent.

// pauseServer emulates a database that honours the pause payloads of the named
// dialects: a request whose parameter carries one of them blocks for pause
// before answering, everything else answers immediately. It counts requests so a
// test can assert how many probes were sent.
type pauseServer struct {
	mu       sync.Mutex
	requests []string
	pause    time.Duration
	dialects map[string]bool // "mysql" (SLEEP), "postgres" (pg_sleep), "mssql" (WAITFOR)
}

func (p *pauseServer) hits(v string) bool {
	return (p.dialects["mysql"] && strings.Contains(v, "SLEEP(")) ||
		(p.dialects["postgres"] && strings.Contains(v, "pg_sleep(")) ||
		(p.dialects["mssql"] && strings.Contains(v, "WAITFOR DELAY"))
}

func (p *pauseServer) record(v string) {
	p.mu.Lock()
	p.requests = append(p.requests, v)
	p.mu.Unlock()
}

func (p *pauseServer) snapshot() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.requests...)
}

// handler serves the parameter from the query (GET) or from a urlencoded body
// (POST), so the same fixture covers both injection locations.
func (p *pauseServer) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("id")
		if r.Method != "GET" {
			_ = r.ParseForm()
			v = r.PostForm.Get("id")
		}
		p.record(v)
		if p.hits(v) {
			time.Sleep(p.pause)
		}
		_, _ = w.Write([]byte("<p>item</p>"))
	}
}

func allDialects() map[string]bool {
	return map[string]bool{"mysql": true, "postgres": true, "mssql": true}
}

// The shipped default threshold is the documented "configured delay + 2s".
func TestTimeSQLiOptions_DefaultThresholdIsDelayPlusTwoSeconds(t *testing.T) {
	opts := DefaultTimeSQLiOptions()
	assert.Equal(t, 5*time.Second, opts.Delay)
	assert.Equal(t, 2*time.Second, opts.Margin)
	assert.Equal(t, 7*time.Second, opts.threshold())
	assert.Equal(t, "5", opts.seconds())
	assert.Equal(t, "00:00:05", waitforDelay(opts.Delay))
	// A sub-second delay keeps its fraction for SLEEP()/pg_sleep() and rounds UP
	// for the whole-second WAITFOR literal.
	fast := TimeSQLiOptions{Delay: 300 * time.Millisecond, Margin: 2 * time.Second}
	assert.Equal(t, "0.3", fast.seconds())
	assert.Equal(t, "00:00:01", waitforDelay(fast.Delay))
	assert.Equal(t, 2300*time.Millisecond, fast.threshold())
}

// The probe list covers the three dialects in both context shapes, bounded, with
// the shapes that fit the original value first.
func TestTimeSQLiPayloads_ShapesAndDialects(t *testing.T) {
	numeric := timeSQLiPayloads("1", DefaultTimeSQLiOptions())
	require.Len(t, numeric, 6, "three dialects × two context shapes")
	for _, p := range numeric[:3] {
		assert.False(t, strings.HasPrefix(p.value, "1'"), "a numeric original value probes the unquoted shapes first: %q", p.value)
	}
	quoted := timeSQLiPayloads("abc", DefaultTimeSQLiOptions())
	require.Len(t, quoted, 6)
	for _, p := range quoted[:3] {
		assert.True(t, strings.HasPrefix(p.value, "abc'"), "a non-numeric value probes the quoted shapes first: %q", p.value)
		assert.Contains(t, p.value, "'", "the quoted shape must close the string literal")
	}
	var dialects []string
	for _, p := range numeric {
		dialects = append(dialects, p.dialect)
	}
	assert.Equal(t, []string{
		"MySQL/MariaDB SLEEP", "PostgreSQL pg_sleep", "MSSQL WAITFOR DELAY",
		"MySQL/MariaDB SLEEP", "PostgreSQL pg_sleep", "MSSQL WAITFOR DELAY",
	}, dialects)
	assert.Contains(t, numeric[2].value, "WAITFOR DELAY '00:00:05'")
	assert.Contains(t, numeric[0].value, "SLEEP(5)")
	assert.Contains(t, numeric[1].value, "pg_sleep(5)")
}

// B3(b): a server that really pauses is proven — the delay reaches the configured
// threshold and REPRODUCES, against two fast timing baselines. The default 2s
// margin is used so the documented threshold is what fires.
func TestCheckSQLiTime_ProvesServerSideDelay(t *testing.T) {
	ps := &pauseServer{pause: 2200 * time.Millisecond, dialects: allDialects()}
	eng, base := engineFor(t, ps.handler())
	opts := TimeSQLiOptions{Delay: 100 * time.Millisecond, Margin: 2 * time.Second}

	f, err := CheckSQLiTime(context.Background(), eng, base+"/item?id=1", "id", "GET", "", opts)
	require.NoError(t, err)
	require.NotNil(t, f, "a reproduced pause over the configured delay + 2s must be proven")
	assert.Equal(t, SQLiTimeClass, f.Class)
	assert.Equal(t, "sql-injection-time", f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.Contains(t, f.Title, "time-based")
	assert.Equal(t, base+"/item?id=1", f.Endpoint)
	require.Len(t, f.Evidence, 4, "two timing baselines and the two delayed probes")
	assert.Contains(t, f.Evidence[0].Note, "timing baseline 1")
	assert.Contains(t, f.Evidence[1].Note, "timing baseline 2")
	assert.Contains(t, f.Evidence[2].Note, "MySQL/MariaDB SLEEP")
	assert.Contains(t, f.Evidence[2].Note, "threshold")
	assert.Contains(t, f.Evidence[3].Note, "reproduced on a repeat request")
	// The baselines were measured, so exactly two fast probes precede the pause.
	reqs := ps.snapshot()
	require.GreaterOrEqual(t, len(reqs), 4)
	assert.Equal(t, "1", reqs[0])
	assert.Equal(t, "1", reqs[1])
}

// B3(b): each dialect's payload is recognised and named in the evidence.
func TestCheckSQLiTime_ProvesEachDialect(t *testing.T) {
	for _, tc := range []struct {
		name    string
		dialect map[string]bool
		want    string
	}{
		{"mysql", map[string]bool{"mysql": true}, "MySQL/MariaDB SLEEP"},
		{"postgres", map[string]bool{"postgres": true}, "PostgreSQL pg_sleep"},
		{"mssql", map[string]bool{"mssql": true}, "MSSQL WAITFOR DELAY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ps := &pauseServer{pause: 80 * time.Millisecond, dialects: tc.dialect}
			eng, base := engineFor(t, ps.handler())
			opts := TimeSQLiOptions{Delay: 10 * time.Millisecond, Margin: 20 * time.Millisecond}
			f, err := CheckSQLiTime(context.Background(), eng, base+"/item?id=1", "id", "GET", "", opts)
			require.NoError(t, err)
			require.NotNil(t, f)
			assert.Equal(t, SQLiTimeClass, f.Class)
			assert.Contains(t, f.Evidence[2].Note, tc.want)
			assert.Contains(t, f.Consequence, tc.want)
		})
	}
}

// B3(c): a slow/jittery endpoint whose own latency varies yields NO finding —
// nothing reaches the threshold, so a pause is never claimed.
func TestCheckSQLiTime_NoFindingOnJitteryServer(t *testing.T) {
	var mu sync.Mutex
	n := 0
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		// Variable 20-120ms latency, well under the 500ms threshold.
		time.Sleep(time.Duration(20+rand.Intn(100)) * time.Millisecond)
		_, _ = fmt.Fprintf(w, "<p>item %d</p>", n)
	})
	opts := TimeSQLiOptions{Delay: 100 * time.Millisecond, Margin: 400 * time.Millisecond}
	f, err := CheckSQLiTime(context.Background(), eng, base+"/item?id=1", "id", "GET", "", opts)
	require.NoError(t, err)
	assert.Nil(t, f, "jitter under the threshold must not be reported as a pause")
}

// B3(c): an endpoint whose OWN latency already reaches the threshold is refused
// after the two timing baselines — no pause probe is sent at all, because a slow
// response could not be attributed to the injection.
func TestCheckSQLiTime_NoFindingWhenBaselinesReachThreshold(t *testing.T) {
	ps := &pauseServer{pause: 0, dialects: allDialects()}
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond) // the endpoint is simply slow
		ps.handler()(w, r)
	})
	opts := TimeSQLiOptions{Delay: 10 * time.Millisecond, Margin: 50 * time.Millisecond}
	f, err := CheckSQLiTime(context.Background(), eng, base+"/item?id=1", "id", "GET", "", opts)
	require.NoError(t, err)
	assert.Nil(t, f)
	assert.Len(t, ps.snapshot(), 2, "only the two timing baselines: no pause probe may be sent")
}

// B3(b): the pause must REPRODUCE — a single slow response proves nothing.
func TestCheckSQLiTime_RequiresReproducedDelay(t *testing.T) {
	var mu sync.Mutex
	pauses := 0
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("id")
		if strings.Contains(v, "SLEEP(") || strings.Contains(v, "pg_sleep(") || strings.Contains(v, "WAITFOR DELAY") {
			mu.Lock()
			pauses++
			once := pauses == 1
			mu.Unlock()
			if once {
				time.Sleep(200 * time.Millisecond) // a one-off hiccup, not an injected pause
			}
		}
		_, _ = w.Write([]byte("<p>item</p>"))
	})
	opts := TimeSQLiOptions{Delay: 10 * time.Millisecond, Margin: 50 * time.Millisecond}
	f, err := CheckSQLiTime(context.Background(), eng, base+"/item?id=1", "id", "GET", "", opts)
	require.NoError(t, err)
	assert.Nil(t, f, "a delay that does not reproduce must not be reported")
}

// A fast endpoint with no injectable pause yields no finding (and never claims
// one from ordinary latency).
func TestCheckSQLiTime_NoFindingOnFastServer(t *testing.T) {
	ps := &pauseServer{pause: 0, dialects: nil}
	eng, base := engineFor(t, ps.handler())
	f, err := CheckSQLiTime(context.Background(), eng, base+"/item?id=1", "id", "GET", "", DefaultTimeSQLiOptions())
	require.NoError(t, err)
	assert.Nil(t, f)
	// Two baselines plus all six probes: nothing paused, so nothing was repeated.
	assert.Len(t, ps.snapshot(), 8)
}

// The oracle threads the acting identity: every probe carries the account's
// credentials and the finding records who acted.
func TestCheckSQLiTime_AccountIdentityThreaded(t *testing.T) {
	var mu sync.Mutex
	var auths []string
	ps := &pauseServer{pause: 80 * time.Millisecond, dialects: allDialects()}
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		ps.handler()(w, r)
	})
	opts := TimeSQLiOptions{Delay: 10 * time.Millisecond, Margin: 20 * time.Millisecond}
	f, err := CheckSQLiTime(context.Background(), eng, base+"/item?id=1", "id", "GET", "alice", opts)
	require.NoError(t, err)
	require.NotNil(t, f)
	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, auths)
	for _, a := range auths {
		assert.Equal(t, "Bearer a", a, "every time probe must be sent as the named account")
	}
	for _, ev := range f.Evidence {
		assert.Contains(t, ev.Note, `probe sent as account "alice"`)
	}
}

// The body location injects the pause payload into a urlencoded form field.
func TestCheckSQLiTime_BodyLocation(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	ps := &pauseServer{pause: 80 * time.Millisecond, dialects: allDialects()}
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		bodies = append(bodies, r.PostForm.Get("id"))
		mu.Unlock()
		ps.handler()(w, r)
	})
	opts := TimeSQLiOptions{Delay: 10 * time.Millisecond, Margin: 20 * time.Millisecond}
	f, err := CheckSQLiTime(context.Background(), eng, base+"/search?id=1", "id", "POST", "", opts)
	require.NoError(t, err)
	require.NotNil(t, f)
	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, bodies)
	assert.Equal(t, "1", bodies[0], "the baselines submit the original value")
	var paused []string
	for _, b := range bodies {
		if strings.Contains(b, "SLEEP(") || strings.Contains(b, "pg_sleep(") || strings.Contains(b, "WAITFOR DELAY") {
			paused = append(paused, b)
		}
	}
	assert.NotEmpty(t, paused, "the pause payload must ride in the request body")
}

// Usage and engine errors.
func TestCheckSQLiTime_UsageAndEngineErrors(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {})
	_, err := CheckSQLiTime(context.Background(), eng, base+"/item?id=1", "", "GET", "", DefaultTimeSQLiOptions())
	require.Error(t, err, "an empty param is a usage error")
	_, err = CheckSQLiTime(context.Background(), eng, base+"/item?id=1", "id", "GET", "", TimeSQLiOptions{})
	require.Error(t, err, "a non-positive delay is a usage error")

	pol := policy.New(config.Scope{InScope: []string{"127.0.0.1"}}, config.PolicyConfig{})
	blocked := httpengine.New(nil, pol, 100)
	f, err := CheckSQLiTime(context.Background(), blocked, "http://example.com/item?id=1", "id", "GET", "", DefaultTimeSQLiOptions())
	require.Error(t, err)
	assert.ErrorIs(t, err, httpengine.ErrBlocked)
	assert.Nil(t, f)
}

// The finding's notes must report MEASURED latencies: the two baseline notes
// carry the baseline durations (below the threshold) and the reproduction note
// carries the REPRODUCTION latency — not a baseline, and not the first probe's.
func TestCheckSQLiTime_NotesReportMeasuredDurations(t *testing.T) {
	ps := &pauseServer{pause: 2200 * time.Millisecond, dialects: allDialects()}
	eng, base := engineFor(t, ps.handler())
	opts := TimeSQLiOptions{Delay: 100 * time.Millisecond, Margin: 2 * time.Second}

	f, err := CheckSQLiTime(context.Background(), eng, base+"/item?id=1", "id", "GET", "", opts)
	require.NoError(t, err)
	require.NotNil(t, f)
	require.Len(t, f.Evidence, 4)

	parse := func(note string) time.Duration {
		m := regexp.MustCompile(`(\d+(?:\.\d+)?)(ms|s)`).FindAllStringSubmatch(note, -1)
		require.NotEmpty(t, m, "note must state a duration: %q", note)
		last := m[len(m)-1]
		v, err := strconv.ParseFloat(last[1], 64)
		require.NoError(t, err)
		if last[2] == "s" {
			return time.Duration(v * float64(time.Second))
		}
		return time.Duration(v * float64(time.Millisecond))
	}

	// Both baselines are fast: their stated durations are below the threshold.
	for i := 0; i < 2; i++ {
		d := parse(f.Evidence[i].Note)
		assert.Less(t, d, 100*time.Millisecond+2*time.Second, "baseline note %d must state a sub-threshold duration", i)
	}
	// The reproduction note states a REPRODUCTION latency, i.e. over the pause.
	repro := f.Evidence[3].Note
	assert.Contains(t, repro, "reproduced on a repeat request")
	d := parse(strings.Split(repro, "reproduced on a repeat request")[1])
	assert.GreaterOrEqual(t, d, 2200*time.Millisecond, "the reproduction note must state the measured repeat latency")
}
