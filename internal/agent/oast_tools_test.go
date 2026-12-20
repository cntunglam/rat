package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/oast"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/cntunglam/rat/internal/toolexec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the OAST-wave tool dispatch (PR-3): the test_ssrf /
// test_command_injection / test_xxe gates (row C4(d), row C5 gate refusals),
// the fail-closed skip without a collaborator, and the run_nuclei
// -interactsh-url wiring at the dispatch level (row C7).

// fakeCollab is a scripted oast.Collaborator for dispatch tests.
type fakeCollab struct {
	mu      sync.Mutex
	n       int
	hits    []oast.Hit
	waitErr error
}

var _ oast.Collaborator = (*fakeCollab)(nil)

func (f *fakeCollab) NewMarker() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return fmt.Sprintf("m%07d", f.n), nil
}

func (f *fakeCollab) PayloadURL(marker string) (string, error) {
	return "https://" + marker + ".corr.oast.test/", nil
}

func (f *fakeCollab) CallbackHost(marker string) (string, error) {
	return marker + ".corr.oast.test", nil
}

func (f *fakeCollab) WaitForHits(ctx context.Context, markers []string) (oast.Hit, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.waitErr != nil {
		return oast.Hit{}, f.waitErr
	}
	want := map[string]bool{}
	for _, m := range markers {
		want[m] = true
	}
	for _, h := range f.hits {
		if want[h.Marker] {
			return h, nil
		}
	}
	return oast.Hit{}, oast.ErrTimeout
}

func (f *fakeCollab) ServerURL() string { return "https://oast.test" }

func (f *fakeCollab) simulate(hitType, marker string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits = append(f.hits, oast.Hit{Type: hitType, Marker: marker, Detail: marker + ".corr.oast.test"})
}

var collabMarkerRe = regexp.MustCompile(`(m\d{7})\.corr\.`)

func collabMarkerOf(s string) string {
	if m := collabMarkerRe.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

// oastTestAgent builds an execute-phase agent against a probe-counting server.
func oastTestAgent(t *testing.T, col oast.Collaborator, handler http.HandlerFunc, opts PhaseOptions) (*Agent, *httptest.Server, *int) {
	t.Helper()
	var probes int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		probes++
		mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	store := finding.NewStore()
	opts.Phase = "execute"
	opts.OAST = col
	ag := New(nil, httpengine.New([]config.Account{{ID: "alice", BearerToken: "a"}, {ID: "bob", BearerToken: "b"}}, pol, 100),
		store, recon.Surface{}, []config.Account{{ID: "alice"}, {ID: "bob"}}, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, opts)
	return ag, srv, &probes
}

func probeCount(p *int) int { return *p }

// ssrfVulnHandler simulates a server that fetches the injected collaborator URL.
func ssrfVulnHandler(col *fakeCollab, param string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if m := collabMarkerOf(r.URL.Query().Get(param)); m != "" {
			col.simulate("http", m)
		}
		_, _ = w.Write([]byte("fetched"))
	}
}

func TestToolDefsFor_ExecuteAdvertisesOASTTools(t *testing.T) {
	exe := map[string]bool{}
	for _, d := range toolDefsFor("execute") {
		exe[d.Name] = true
	}
	assert.True(t, exe["test_ssrf"])
	assert.True(t, exe["test_command_injection"])
	assert.True(t, exe["test_xxe"])

	dis := map[string]bool{}
	for _, d := range toolDefsFor("discover") {
		dis[d.Name] = true
	}
	assert.False(t, dis["test_ssrf"], "the OAST tools are execute-only")
	assert.False(t, dis["test_command_injection"])
	assert.False(t, dis["test_xxe"])
}

// test_ssrf is hard-gated: without an approved ssrf plan item the dispatch
// refuses fail-closed — zero probes, nothing recorded.
func TestDispatchSSRF_RefusedWithoutApproval(t *testing.T) {
	col := &fakeCollab{}
	ag, srv, probes := oastTestAgent(t, col, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}, PhaseOptions{})
	out, err := ag.dispatch(context.Background(), call("1", "test_ssrf", map[string]string{
		"url": srv.URL + "/fetch?url=x", "param": "url",
	}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Equal(t, 0, probeCount(probes))
	assert.Empty(t, ag.candidates)
}

// Without a collaborator the tool skips fail-closed EVEN with an approved
// item: zero probes, a benign skip result, no claim.
func TestDispatchSSRF_SkippedWithoutCollaborator(t *testing.T) {
	ag, srv, probes := oastTestAgent(t, nil, func(w http.ResponseWriter, r *http.Request) {
		t.Error("no probe may be sent without a collaborator")
	}, PhaseOptions{})
	ag.approvedPlan = []plan.Item{{Class: "ssrf", Target: srv.URL + "/fetch", Param: "url", Status: plan.StatusApproved}}
	out, err := ag.dispatch(context.Background(), call("1", "test_ssrf", map[string]string{
		"url": srv.URL + "/fetch?url=x", "param": "url",
	}))
	require.NoError(t, err)
	assert.Contains(t, out, "skipped")
	assert.Contains(t, out, "collaborator")
	assert.NotContains(t, out, "refused")
	assert.Equal(t, 0, probeCount(probes))
	assert.Empty(t, ag.candidates)
}

// Approved + collaborator configured + a fetching server: a verified ssrf
// candidate is produced.
func TestDispatchSSRF_ApprovedWithCollaboratorVerifies(t *testing.T) {
	col := &fakeCollab{}
	ag, srv, probes := oastTestAgent(t, col, ssrfVulnHandler(col, "url"), PhaseOptions{})
	ag.approvedPlan = []plan.Item{{Class: "ssrf", Target: srv.URL + "/fetch", Param: "url", Status: plan.StatusApproved}}
	out, err := ag.dispatch(context.Background(), call("1", "test_ssrf", map[string]string{
		"url": srv.URL + "/fetch?url=x", "param": "url",
	}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	assert.Greater(t, probeCount(probes), 0)
	require.Len(t, ag.candidates, 1)
	assert.Equal(t, "ssrf", ag.candidates[0].Class)
	assert.Equal(t, "high", ag.candidates[0].Severity)
	assert.False(t, ag.candidates[0].Unverified)
}

// An unknown account is a tool error naming the configured ids — never a guess.
func TestDispatchSSRF_UnknownAccountRefused(t *testing.T) {
	col := &fakeCollab{}
	ag, srv, probes := oastTestAgent(t, col, ssrfVulnHandler(col, "url"), PhaseOptions{})
	ag.approvedPlan = []plan.Item{{Class: "ssrf", Target: srv.URL + "/fetch", Param: "url", Status: plan.StatusApproved}}
	_, err := ag.dispatch(context.Background(), call("1", "test_ssrf", map[string]string{
		"url": srv.URL + "/fetch?url=x", "param": "url", "account": "mallory",
	}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mallory")
	assert.Contains(t, err.Error(), "alice")
	assert.Equal(t, 0, probeCount(probes))
}

// C4(d): the BODY command-injection path is destructive-gated — ZERO probes
// without the allow_destructive switch, and ZERO probes without an approved
// MUTATING plan item even when the switch is on.
func TestDispatchCmdInjection_BodyGateZeroProbes(t *testing.T) {
	t.Run("switch off", func(t *testing.T) {
		col := &fakeCollab{}
		ag, srv, probes := oastTestAgent(t, col, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}, PhaseOptions{AllowDestructive: false})
		ag.approvedPlan = []plan.Item{{Class: "command-injection", Target: srv.URL + "/exec", Param: "job", Mutating: true, Status: plan.StatusApproved}}
		out, err := ag.dispatch(context.Background(), call("1", "test_command_injection", map[string]string{
			"url": srv.URL + "/exec", "param": "job", "method": "POST",
		}))
		require.NoError(t, err)
		assert.Contains(t, out, "refused")
		assert.Contains(t, out, "allow_destructive")
		assert.Equal(t, 0, probeCount(probes), "zero probes without the destructive switch")
		assert.Empty(t, ag.candidates)
	})
	t.Run("switch on, no approved mutating item", func(t *testing.T) {
		col := &fakeCollab{}
		ag, srv, probes := oastTestAgent(t, col, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}, PhaseOptions{AllowDestructive: true})
		out, err := ag.dispatch(context.Background(), call("1", "test_command_injection", map[string]string{
			"url": srv.URL + "/exec", "param": "job", "method": "POST",
		}))
		require.NoError(t, err)
		assert.Contains(t, out, "refused")
		assert.Contains(t, out, "approved mutating plan item")
		assert.Equal(t, 0, probeCount(probes), "zero probes without an approved mutating item")
		assert.Empty(t, ag.candidates)
	})
	t.Run("approved non-mutating item does not arm the body path", func(t *testing.T) {
		col := &fakeCollab{}
		ag, srv, probes := oastTestAgent(t, col, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}, PhaseOptions{AllowDestructive: true})
		ag.approvedPlan = []plan.Item{{Class: "command-injection", Target: srv.URL + "/exec", Param: "job", Mutating: false, Status: plan.StatusApproved}}
		out, err := ag.dispatch(context.Background(), call("1", "test_command_injection", map[string]string{
			"url": srv.URL + "/exec", "param": "job", "method": "POST",
		}))
		require.NoError(t, err)
		assert.Contains(t, out, "refused")
		assert.Equal(t, 0, probeCount(probes))
	})
	t.Run("switch on + approved mutating item runs", func(t *testing.T) {
		col := &fakeCollab{}
		ag, srv, probes := oastTestAgent(t, col, func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			if strings.Contains(r.PostFormValue("job"), "; curl ") {
				if m := collabMarkerOf(r.PostFormValue("job")); m != "" {
					col.simulate("http", m)
				}
			}
			_, _ = w.Write([]byte("ok"))
		}, PhaseOptions{AllowDestructive: true})
		ag.approvedPlan = []plan.Item{{Class: "command-injection", Target: srv.URL + "/exec", Param: "job", Mutating: true, Status: plan.StatusApproved}}
		out, err := ag.dispatch(context.Background(), call("1", "test_command_injection", map[string]string{
			"url": srv.URL + "/exec", "param": "job", "method": "POST",
		}))
		require.NoError(t, err)
		assert.NotContains(t, out, "refused")
		assert.Greater(t, probeCount(probes), 0)
		require.Len(t, ag.candidates, 1)
		assert.Equal(t, "command-injection", ag.candidates[0].Class)
	})
}

// The GET command-injection path is read-class: an approved (non-mutating)
// item is enough, no destructive switch needed — and without approval it
// refuses with zero probes.
func TestDispatchCmdInjection_GETGate(t *testing.T) {
	t.Run("refused without approval", func(t *testing.T) {
		col := &fakeCollab{}
		ag, srv, probes := oastTestAgent(t, col, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}, PhaseOptions{})
		out, err := ag.dispatch(context.Background(), call("1", "test_command_injection", map[string]string{
			"url": srv.URL + "/diag?cmd=x", "param": "cmd",
		}))
		require.NoError(t, err)
		assert.Contains(t, out, gateRefusalPrefix)
		assert.Equal(t, 0, probeCount(probes))
	})
	t.Run("skipped without collaborator", func(t *testing.T) {
		ag, srv, probes := oastTestAgent(t, nil, func(w http.ResponseWriter, r *http.Request) {
			t.Error("no probe may be sent without a collaborator")
		}, PhaseOptions{})
		ag.approvedPlan = []plan.Item{{Class: "command-injection", Target: srv.URL + "/diag", Param: "cmd", Status: plan.StatusApproved}}
		out, err := ag.dispatch(context.Background(), call("1", "test_command_injection", map[string]string{
			"url": srv.URL + "/diag?cmd=x", "param": "cmd",
		}))
		require.NoError(t, err)
		assert.Contains(t, out, "skipped")
		assert.Equal(t, 0, probeCount(probes))
	})
	t.Run("runs when approved", func(t *testing.T) {
		col := &fakeCollab{}
		ag, srv, _ := oastTestAgent(t, col, func(w http.ResponseWriter, r *http.Request) {
			v := r.URL.Query().Get("cmd")
			if strings.Contains(v, "$(curl ") {
				if m := collabMarkerOf(v); m != "" {
					col.simulate("http", m)
				}
			}
			_, _ = w.Write([]byte("ok"))
		}, PhaseOptions{})
		ag.approvedPlan = []plan.Item{{Class: "command-injection", Target: srv.URL + "/diag", Param: "cmd", Status: plan.StatusApproved}}
		out, err := ag.dispatch(context.Background(), call("1", "test_command_injection", map[string]string{
			"url": srv.URL + "/diag?cmd=x", "param": "cmd",
		}))
		require.NoError(t, err)
		assert.NotContains(t, out, "refused")
		require.Len(t, ag.candidates, 1)
		assert.Equal(t, "command-injection", ag.candidates[0].Class)
		assert.Equal(t, "critical", ag.candidates[0].Severity)
	})
}

// C5 gate rows: test_xxe is ALWAYS mutating — refused without the destructive
// switch, refused without an approved MUTATING xxe item, and it needs NO
// collaborator (the in-band family runs without one).
func TestDispatchXXE_Gate(t *testing.T) {
	xxeHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte("<result>root:x:0:0:root:/root:/bin/bash</result>"))
	}
	t.Run("switch off refuses with zero probes", func(t *testing.T) {
		ag, srv, probes := oastTestAgent(t, nil, func(w http.ResponseWriter, r *http.Request) {
			xxeHandler(w, r)
		}, PhaseOptions{AllowDestructive: false})
		ag.approvedPlan = []plan.Item{{Class: "xxe", Target: srv.URL + "/api/xml", Mutating: true, Status: plan.StatusApproved}}
		out, err := ag.dispatch(context.Background(), call("1", "test_xxe", map[string]string{"url": srv.URL + "/api/xml"}))
		require.NoError(t, err)
		assert.Contains(t, out, "refused")
		assert.Contains(t, out, "allow_destructive")
		assert.Equal(t, 0, probeCount(probes))
		assert.Empty(t, ag.candidates)
	})
	t.Run("switch on without approved mutating item refuses", func(t *testing.T) {
		ag, srv, probes := oastTestAgent(t, nil, xxeHandler, PhaseOptions{AllowDestructive: true})
		out, err := ag.dispatch(context.Background(), call("1", "test_xxe", map[string]string{"url": srv.URL + "/api/xml"}))
		require.NoError(t, err)
		assert.Contains(t, out, "refused")
		assert.Contains(t, out, "approved mutating plan item")
		assert.Equal(t, 0, probeCount(probes))
	})
	t.Run("approved NON-mutating item does not arm xxe", func(t *testing.T) {
		ag, srv, probes := oastTestAgent(t, nil, xxeHandler, PhaseOptions{AllowDestructive: true})
		ag.approvedPlan = []plan.Item{{Class: "xxe", Target: srv.URL + "/api/xml", Mutating: false, Status: plan.StatusApproved}}
		out, err := ag.dispatch(context.Background(), call("1", "test_xxe", map[string]string{"url": srv.URL + "/api/xml"}))
		require.NoError(t, err)
		assert.Contains(t, out, "refused")
		assert.Equal(t, 0, probeCount(probes))
	})
	t.Run("switch on + approved mutating item runs without a collaborator", func(t *testing.T) {
		ag, srv, probes := oastTestAgent(t, nil, xxeHandler, PhaseOptions{AllowDestructive: true})
		ag.approvedPlan = []plan.Item{{Class: "xxe", Target: srv.URL + "/api/xml", Mutating: true, Status: plan.StatusApproved}}
		out, err := ag.dispatch(context.Background(), call("1", "test_xxe", map[string]string{"url": srv.URL + "/api/xml"}))
		require.NoError(t, err)
		assert.NotContains(t, out, "refused")
		assert.Greater(t, probeCount(probes), 0)
		require.Len(t, ag.candidates, 1)
		assert.Equal(t, "xxe", ag.candidates[0].Class)
		assert.False(t, ag.candidates[0].Unverified)
	})
}

// C7 at the dispatch level: run_nuclei wires the configured collaborator via
// -interactsh-url; without one it keeps -no-interactsh.
func TestDispatchRunNuclei_InteractshWiring(t *testing.T) {
	newAgent := func(t *testing.T, col oast.Collaborator) (*Agent, *toolexec.FakeRunner) {
		t.Helper()
		r := &toolexec.FakeRunner{Avail: map[string]bool{"nuclei": true}}
		u, _ := url.Parse("http://a.test")
		pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
		ag := New(nil, httpengine.New(nil, pol, 10), finding.NewStore(), recon.Surface{}, nil, config.Budgets{}, pol,
			[]string{"http://a.test"}, "", r, NetworkOptions{}, PhaseOptions{OAST: col})
		return ag, r
	}
	t.Run("configured", func(t *testing.T) {
		ag, r := newAgent(t, &fakeCollab{})
		_, err := ag.dispatch(context.Background(), call("1", "run_nuclei", map[string]string{}))
		require.NoError(t, err)
		require.Len(t, r.Calls, 1)
		joined := strings.Join(r.Calls[0], " ")
		assert.Contains(t, joined, "-interactsh-url https://oast.test")
		assert.NotContains(t, joined, "-no-interactsh")
	})
	t.Run("not configured", func(t *testing.T) {
		ag, r := newAgent(t, nil)
		_, err := ag.dispatch(context.Background(), call("1", "run_nuclei", map[string]string{}))
		require.NoError(t, err)
		require.Len(t, r.Calls, 1)
		joined := strings.Join(r.Calls[0], " ")
		assert.Contains(t, joined, "-no-interactsh")
		assert.NotContains(t, joined, "-interactsh-url")
	})
}

// The tool_call audit for the new tools records the redacted target URL, the
// param and the account — never anything secret-bearing.
func TestToolCallAudit_OASTTools(t *testing.T) {
	target, summary, detail := toolCallAudit(call("1", "test_ssrf", map[string]string{
		"url": "http://h.test/fetch?url=x", "param": "url", "account": "alice",
	}))
	assert.Equal(t, "http://h.test/fetch?url=x", target)
	assert.Contains(t, summary, "test_ssrf")
	assert.Contains(t, detail, "param=url")
	assert.Contains(t, detail, "account=alice")

	_, summary2, detail2 := toolCallAudit(call("1", "test_xxe", map[string]string{"url": "http://h.test/api/xml"}))
	assert.Contains(t, summary2, "test_xxe")
	assert.Empty(t, detail2)
}
