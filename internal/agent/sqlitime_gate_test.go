package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cntunglam/rat/internal/browserrecon"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the dispatch-level gating of the payload wave (PR-2 test rows
// B3 and B4): the time-based SQLi family inside test_sqli and the test_stored_xss
// tool. Both are destructive-capable, so with the gate closed they must send ZERO
// probes — the copy-the-rate-limit-gate pattern: allow_destructive first, then an
// explicitly approved MUTATING item of the tool-derived class.

// payloadAgent builds an execute-phase agent over srv with the given approved
// plan items, destructive switch, accounts, surface and (optional) browser.
func payloadAgent(t *testing.T, srv *httptest.Server, items []plan.Item, allowDestructive bool, accounts []config.Account, surface recon.Surface, fb browserrecon.Browser) *Agent {
	t.Helper()
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(accounts, pol, 200)
	return New(nil, eng, finding.NewStore(), surface, accounts, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{},
		PhaseOptions{Phase: "execute", Plan: items, AllowDestructive: allowDestructive, Browser: fb})
}

// isTimePayload reports whether an injected value is one of the database-pause
// probes of the time-based family.
func isTimePayload(v string) bool {
	return strings.Contains(v, "SLEEP(") || strings.Contains(v, "pg_sleep(") || strings.Contains(v, "WAITFOR DELAY")
}

// recordingServer captures every value the target saw (query or urlencoded body)
// and answers with a stable static page, so the read-class SQLi families stay
// inconclusive and the time-based family is what the assertions are about.
type recordingServer struct {
	mu     sync.Mutex
	values []string
	hits   int32
}

func (s *recordingServer) record(v string) {
	if v != "" {
		s.mu.Lock()
		s.values = append(s.values, v)
		s.mu.Unlock()
	}
}

func (s *recordingServer) timeProbes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, v := range s.values {
		if isTimePayload(v) {
			out = append(out, v)
		}
	}
	return out
}

func (s *recordingServer) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&s.hits, 1)
		if v := r.URL.Query().Get("id"); v != "" {
			s.record(v)
		}
		if r.Method != "GET" {
			_ = r.ParseForm()
			s.record(r.PostForm.Get("id"))
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<p>item</p>"))
	}
}

func sqliItem(srvURL, class string, mutating bool) plan.Item {
	return plan.Item{Class: class, Target: srvURL + "/item", Param: "id", Status: plan.StatusApproved, Mutating: mutating}
}

// B3(a): with allow_destructive OFF the time-based family sends zero probes, even
// though the read-class sql-injection families ran on an approved item. The skip
// is reported so "no finding" is never read as time-based coverage.
func TestDispatch_TimeSQLiZeroProbesWhenSwitchOff(t *testing.T) {
	rec := &recordingServer{}
	srv := httptest.NewServer(rec.handler())
	t.Cleanup(srv.Close)
	ag := payloadAgent(t, srv, []plan.Item{
		sqliItem(srv.URL, "sql-injection", false),
		sqliItem(srv.URL, "sql-injection-time", true), // approved, but the switch is off
	}, false, nil, recon.Surface{}, nil)

	out, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{"url": srv.URL + "/item?id=1", "param": "id"}))
	require.NoError(t, err)
	assert.Contains(t, out, "no finding")
	assert.Contains(t, out, "skipped")
	assert.Contains(t, out, "allow_destructive is not enabled")
	assert.Empty(t, rec.timeProbes(), "ZERO time probes may be sent with the switch off")
	assert.Greater(t, atomic.LoadInt32(&rec.hits), int32(0), "the read-class families still run on their own approval")
	assert.Empty(t, ag.candidates)
}

// B3(a): with the switch ON but no approved MUTATING sql-injection-time item, the
// family still sends zero probes. Neither a read-class sql-injection approval nor
// a non-mutating sql-injection-time item arms it.
func TestDispatch_TimeSQLiZeroProbesWithoutApprovedMutatingItem(t *testing.T) {
	for _, tc := range []struct {
		name  string
		items []plan.Item
	}{
		{"no time item at all", []plan.Item{sqliItem("URL", "sql-injection", false)}},
		{"time item not mutating", []plan.Item{sqliItem("URL", "sql-injection", false), sqliItem("URL", "sql-injection-time", false)}},
		{"mutating read-class item only", []plan.Item{sqliItem("URL", "sql-injection", true)}},
		{"time item still proposed", []plan.Item{sqliItem("URL", "sql-injection", false), {Class: "sql-injection-time", Target: "URL/item", Param: "id", Status: plan.StatusProposed, Mutating: true}}},
		{"time item for another param", []plan.Item{sqliItem("URL", "sql-injection", false), {Class: "sql-injection-time", Target: "URL/item", Param: "other", Status: plan.StatusApproved, Mutating: true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingServer{}
			srv := httptest.NewServer(rec.handler())
			t.Cleanup(srv.Close)
			items := make([]plan.Item, 0, len(tc.items))
			for _, it := range tc.items {
				it.Target = strings.Replace(it.Target, "URL", srv.URL, 1)
				items = append(items, it)
			}
			ag := payloadAgent(t, srv, items, true, nil, recon.Surface{}, nil)

			out, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{"url": srv.URL + "/item?id=1", "param": "id"}))
			require.NoError(t, err)
			assert.Contains(t, out, "no finding")
			assert.Contains(t, out, "sql-injection-time", "the skip names the gated class")
			assert.Empty(t, rec.timeProbes(), "no time probe may be sent without an approved mutating item")
			assert.Empty(t, ag.candidates)
		})
	}
}

// B3(a) inverted: with the switch on AND an approved mutating item, the time-based
// probes do reach the target (the finding itself needs a real pause, which the
// oracle tests in internal/checks cover), and the skip note is gone.
func TestDispatch_TimeSQLiRunsWhenGateOpen(t *testing.T) {
	rec := &recordingServer{}
	srv := httptest.NewServer(rec.handler())
	t.Cleanup(srv.Close)
	ag := payloadAgent(t, srv, []plan.Item{
		sqliItem(srv.URL, "sql-injection", false),
		sqliItem(srv.URL, "sql-injection-time", true),
	}, true, nil, recon.Surface{}, nil)

	out, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{"url": srv.URL + "/item?id=1", "param": "id"}))
	require.NoError(t, err)
	assert.Contains(t, out, "no finding")
	assert.NotContains(t, out, "skipped", "an open gate must not report a skip")
	probes := rec.timeProbes()
	assert.NotEmpty(t, probes, "the pause probes must reach the target when the gate is open")
	assert.Contains(t, probes[0], "SLEEP(", "a numeric original value probes the unquoted shapes first")
}

// A read-class finding short-circuits the time-based family: no pause probe is
// sent once the injection is already proven.
func TestDispatch_TimeSQLiSkippedWhenReadClassProves(t *testing.T) {
	var mu sync.Mutex
	var values []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		mu.Lock()
		values = append(values, id)
		mu.Unlock()
		if strings.Count(id, "'")%2 == 1 && !strings.Contains(id, "AND") {
			_, _ = w.Write([]byte("You have an error in your SQL syntax near '''"))
			return
		}
		_, _ = w.Write([]byte("<p>item</p>"))
	}))
	t.Cleanup(srv.Close)
	ag := payloadAgent(t, srv, []plan.Item{
		sqliItem(srv.URL, "sql-injection", false),
		sqliItem(srv.URL, "sql-injection-time", true),
	}, true, nil, recon.Surface{}, nil)

	out, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{"url": srv.URL + "/item?id=1", "param": "id"}))
	require.NoError(t, err)
	assert.Contains(t, out, `"class":"sql-injection"`)
	require.Len(t, ag.candidates, 1)
	assert.Equal(t, "sql-injection", ag.candidates[0].Class, "the read-class proof is what is reported")
	mu.Lock()
	defer mu.Unlock()
	for _, v := range values {
		assert.False(t, isTimePayload(v), "no pause probe may follow a proven read-class finding: %q", v)
	}
}

// The time-based gate consults an installed approval source (the MCP elicitation
// path) with the tool-derived class and Destructive=true, and the switch still
// runs first.
func TestDispatch_TimeSQLiApprovalSourceIsDestructive(t *testing.T) {
	rec := &recordingServer{}
	srv := httptest.NewServer(rec.handler())
	t.Cleanup(srv.Close)

	off := payloadAgent(t, srv, nil, false, nil, recon.Surface{}, nil)
	var offGot []GateRequest
	off.SetApprovalSource(func(r GateRequest) bool { offGot = append(offGot, r); return true })
	out, err := off.dispatch(context.Background(), call("1", "test_sqli", map[string]string{"url": srv.URL + "/item?id=1", "param": "id"}))
	require.NoError(t, err)
	assert.Contains(t, out, "allow_destructive is not enabled")
	for _, g := range offGot {
		assert.NotEqual(t, sqlInjectionTimeClass, g.Class, "the time-based gate is never consulted when the switch is off")
	}
	assert.Empty(t, rec.timeProbes())

	on := payloadAgent(t, srv, nil, true, nil, recon.Surface{}, nil)
	var got []GateRequest
	on.SetApprovalSource(func(r GateRequest) bool {
		got = append(got, r)
		return r.Class == "sql-injection" || r.Class == sqlInjectionTimeClass
	})
	out, err = on.dispatch(context.Background(), call("2", "test_sqli", map[string]string{"url": srv.URL + "/item?id=1", "param": "id"}))
	require.NoError(t, err)
	assert.NotContains(t, out, "skipped")
	assert.NotEmpty(t, rec.timeProbes(), "an approving source arms the family exactly like an approved item")
	var sawTime bool
	for _, g := range got {
		if g.Class == sqlInjectionTimeClass {
			sawTime = true
			assert.True(t, g.Destructive, "the time-based class is a destructive gate")
			assert.Equal(t, "id", g.Param)
		}
	}
	assert.True(t, sawTime, "the gate must be asked about the time-based class")
	assert.True(t, isDestructiveClass(sqlInjectionTimeClass))
	assert.True(t, isDestructiveClass(storedXSSClass))
}
