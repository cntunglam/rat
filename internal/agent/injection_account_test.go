package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the authenticated-injection tool dispatch (PR-1 test rows
// A3, A4, A5): the optional account argument, its validation against the
// configured ids, and the dispatch-level 401 retry with the primary account.
// The retry lives HERE (tool dispatch), never inside the oracles.

// injectionPlanItems approves every read-class injection tool against srvURL so
// the execute-phase gates open for the dispatch tests below.
func injectionPlanItems(srvURL string) []plan.Item {
	specs := []struct{ class, path, param string }{
		{"sql-injection", "/item", "id"},
		{"reflected-xss", "/page", "q"},
		{"ssti", "/greet", "name"},
		{"open-redirect", "/go", "url"},
		{"crlf", "/redirect", "lang"},
		{"nosql-injection", "/users", "id"},
	}
	items := make([]plan.Item, 0, len(specs))
	for _, s := range specs {
		items = append(items, plan.Item{Class: s.class, Target: srvURL + s.path, Param: s.param, Status: plan.StatusApproved})
	}
	return items
}

// injectionAgent builds an execute-phase agent over srv with the given
// accounts, an approved plan item per injection class, and a fresh finding
// store.
func injectionAgent(t *testing.T, srv *httptest.Server, accounts []config.Account) *Agent {
	t.Helper()
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(accounts, pol, 100)
	return New(nil, eng, finding.NewStore(), recon.Surface{}, accounts, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: injectionPlanItems(srv.URL)})
}

// authRecorder records the Authorization header of every request the server
// saw, in order.
type authRecorder struct {
	mu    sync.Mutex
	auths []string
}

func (r *authRecorder) record(auth string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.auths = append(r.auths, auth)
}

func (r *authRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.auths...)
}

// A3 + A5: an anonymous probe that hits 401 triggers exactly one retry with the
// PRIMARY account (first configured) inside the tool dispatch; the finding is
// produced through the retry and records the acting identity in its evidence
// notes, with the raw Authorization header preserved in the evidence.
func TestDispatch_InjectionAuthRetryWithPrimary(t *testing.T) {
	var anonHits, authedHits int32
	rec := &authRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		rec.record(auth)
		switch auth {
		case "":
			atomic.AddInt32(&anonHits, 1)
			w.WriteHeader(http.StatusUnauthorized)
		case "Bearer tok-a":
			atomic.AddInt32(&authedHits, 1)
			if id := r.URL.Query().Get("id"); strings.Contains(id, "'") && !strings.Contains(id, "AND") {
				_, _ = w.Write([]byte(`Error: You have an error in your SQL syntax near "'"`))
				return
			}
			_, _ = w.Write([]byte("<p>item</p>"))
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	t.Cleanup(srv.Close)
	accounts := []config.Account{{ID: "a", BearerToken: "tok-a"}, {ID: "b", BearerToken: "tok-b"}}
	ag := injectionAgent(t, srv, accounts)

	out, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{"url": srv.URL + "/item?id=1", "param": "id"}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	assert.Contains(t, out, `"class":"sql-injection"`)
	require.Len(t, ag.candidates, 1, "the retry as the primary account must produce the finding")
	assert.Equal(t, "sql-injection", ag.candidates[0].Class)
	assert.Equal(t, int32(1), atomic.LoadInt32(&anonHits), "exactly one anonymous probe (the 401'd baseline) before the retry")
	assert.Equal(t, int32(2), atomic.LoadInt32(&authedHits), "exactly one retry run as the primary: baseline + quote probe")
	// A5: the identity is noted on the finding; the evidence stays raw.
	require.NotEmpty(t, ag.candidates[0].Evidence)
	for _, ev := range ag.candidates[0].Evidence {
		assert.Contains(t, ev.Note, `as account "a"`, "the finding must record the acting identity")
		assert.Equal(t, "Bearer tok-a", ev.Request.Headers["Authorization"], "the evidence stays raw")
	}
}

// A3 (single-probe check): the retry adds exactly ONE extra probe — the
// anonymous 401 plus one authenticated probe, no retry loop.
func TestDispatch_OpenRedirectAuthRetryExactlyOneExtraProbe(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("Authorization") != "Bearer tok-a" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, r.URL.Query().Get("url"), http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	accounts := []config.Account{{ID: "a", BearerToken: "tok-a"}}
	ag := injectionAgent(t, srv, accounts)

	out, err := ag.dispatch(context.Background(), call("1", "test_open_redirect", map[string]string{"url": srv.URL + "/go?url=x", "param": "url"}))
	require.NoError(t, err)
	assert.Contains(t, out, `"class":"open-redirect"`)
	require.Len(t, ag.candidates, 1)
	assert.Equal(t, "open-redirect", ag.candidates[0].Class)
	assert.Equal(t, int32(2), atomic.LoadInt32(&hits), "exactly one extra probe: anonymous 401 + primary's redirect probe")
	for _, ev := range ag.candidates[0].Evidence {
		assert.Contains(t, ev.Note, `as account "a"`)
	}
}

// A3 (negative): when the anonymous run succeeds there is NO retry — no probe
// ever carries credentials and the plain anonymous request count is unchanged.
func TestDispatch_NoAuthRetryWhenAnonymousSucceeds(t *testing.T) {
	var total, authed int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&total, 1)
		if r.Header.Get("Authorization") != "" {
			atomic.AddInt32(&authed, 1)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	accounts := []config.Account{{ID: "a", BearerToken: "tok-a"}}
	ag := injectionAgent(t, srv, accounts)

	out, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{"url": srv.URL + "/item?id=1", "param": "id"}))
	require.NoError(t, err)
	assert.Contains(t, out, "no finding")
	assert.Equal(t, int32(0), atomic.LoadInt32(&authed), "no probe may carry credentials when the anonymous run succeeds")
	// The plain anonymous sequence, pinned exactly by the golden in
	// internal/checks: baseline, quote, baseline2, the numeric family (arithmetic
	// control, AND-true, AND-false), the string family (AND-true, AND-false) and
	// the 16-probe UNION column ramp. A retry would double it.
	assert.Equal(t, int32(24), atomic.LoadInt32(&total), "no retry: only the anonymous read-class sequence")
	assert.Empty(t, ag.candidates)
}

// The value-returning tools keep their historical anonymous contract when no
// retry is possible or the retry also fails auth: an auth failure degrades to
// "no finding" (NOT a tool error), and the retry happens at most once.
func TestDispatch_AuthFailureWithoutSuccessfulRetryStaysNoFinding(t *testing.T) {
	t.Run("no accounts configured", func(t *testing.T) {
		var hits int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&hits, 1)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		t.Cleanup(srv.Close)
		ag := injectionAgent(t, srv, nil)

		out, err := ag.dispatch(context.Background(), call("1", "test_open_redirect", map[string]string{"url": srv.URL + "/go?url=x", "param": "url"}))
		require.NoError(t, err, "an auth failure without accounts stays a no-signal result, not a tool error")
		assert.Contains(t, out, "no finding")
		assert.Equal(t, int32(1), atomic.LoadInt32(&hits), "only the anonymous probe")
	})
	t.Run("primary also fails auth", func(t *testing.T) {
		var hits int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&hits, 1)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		t.Cleanup(srv.Close)
		ag := injectionAgent(t, srv, []config.Account{{ID: "a", BearerToken: "tok-a"}})

		out, err := ag.dispatch(context.Background(), call("1", "test_ssti", map[string]string{"url": srv.URL + "/greet?name=x", "param": "name"}))
		require.NoError(t, err, "a residual auth failure stays a no-signal result, not a tool error")
		assert.Contains(t, out, "no finding")
		assert.Equal(t, int32(2), atomic.LoadInt32(&hits), "exactly one retry (anonymous baseline + primary baseline), no loop")
		assert.Empty(t, ag.candidates)
	})
}

// A4: an unknown account id is a tool error naming the configured ids — never
// a guess — and sends zero probes, for every injection tool.
func TestDispatch_InjectionAccountUnknownIsToolError(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	accounts := []config.Account{{ID: "a", BearerToken: "tok-a"}, {ID: "b", BearerToken: "tok-b"}}
	ag := injectionAgent(t, srv, accounts)

	tools := []struct{ name, path, param string }{
		{"test_sqli", "/item?id=1", "id"},
		{"test_reflected_xss", "/page?q=x", "q"},
		{"test_ssti", "/greet?name=x", "name"},
		{"test_open_redirect", "/go?url=x", "url"},
		{"test_crlf", "/redirect?lang=en", "lang"},
		{"test_nosqli", "/users?id=1", "id"},
	}
	for _, tl := range tools {
		t.Run(tl.name, func(t *testing.T) {
			_, err := ag.dispatch(context.Background(), call("1", tl.name, map[string]string{
				"url": srv.URL + tl.path, "param": tl.param, "account": "zzz",
			}))
			require.Error(t, err, "an unknown account id must be a tool error")
			assert.Contains(t, err.Error(), `unknown account "zzz"`)
			assert.Contains(t, err.Error(), "configured accounts: a, b", "the error must name the configured ids")
			assert.Empty(t, ag.candidates)
		})
	}
	assert.Equal(t, int32(0), atomic.LoadInt32(&hits), "an unknown account must send no probe at all (never a guess)")

	t.Run("no accounts configured", func(t *testing.T) {
		ag0 := injectionAgent(t, srv, nil)
		_, err := ag0.dispatch(context.Background(), call("1", "test_sqli", map[string]string{
			"url": srv.URL + "/item?id=1", "param": "id", "account": "zzz",
		}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), `unknown account "zzz"`)
		assert.Contains(t, err.Error(), "no accounts are configured")
	})
}

// A4 (valid id): an explicit account sends EVERY probe as that account — no
// anonymous probe first, no retry — and the finding notes that identity.
func TestDispatch_InjectionExplicitAccountProbesOnlyAsAccount(t *testing.T) {
	rec := &authRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		rec.record(auth)
		if auth != "Bearer tok-b" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if id := r.URL.Query().Get("id"); strings.Contains(id, "'") && !strings.Contains(id, "AND") {
			_, _ = w.Write([]byte(`Error: You have an error in your SQL syntax near "'"`))
			return
		}
		_, _ = w.Write([]byte("<p>item</p>"))
	}))
	t.Cleanup(srv.Close)
	accounts := []config.Account{{ID: "a", BearerToken: "tok-a"}, {ID: "b", BearerToken: "tok-b"}}
	ag := injectionAgent(t, srv, accounts)

	out, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{
		"url": srv.URL + "/item?id=1", "param": "id", "account": "b",
	}))
	require.NoError(t, err)
	assert.Contains(t, out, `"class":"sql-injection"`)
	require.Len(t, ag.candidates, 1)
	auths := rec.snapshot()
	require.NotEmpty(t, auths)
	for _, a := range auths {
		assert.Equal(t, "Bearer tok-b", a, "an explicit account must send every probe as that account (no anonymous probe, no retry)")
	}
	for _, ev := range ag.candidates[0].Evidence {
		assert.Contains(t, ev.Note, `as account "b"`)
	}
}

// A4 (omitted): omitting the account keeps the anonymous default — no probe
// carries credentials.
func TestDispatch_InjectionAccountOmittedProbesAnonymous(t *testing.T) {
	rec := &authRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r.Header.Get("Authorization"))
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	accounts := []config.Account{{ID: "a", BearerToken: "tok-a"}}
	ag := injectionAgent(t, srv, accounts)

	out, err := ag.dispatch(context.Background(), call("1", "test_crlf", map[string]string{
		"url": srv.URL + "/redirect?lang=en", "param": "lang",
	}))
	require.NoError(t, err)
	assert.Contains(t, out, "no finding")
	auths := rec.snapshot()
	require.NotEmpty(t, auths)
	for _, a := range auths {
		assert.Empty(t, a, "an omitted account must probe anonymously")
	}
}

// An explicit account whose credentials fail auth is a tool error (the model
// chose that identity and must learn it does not work); no silent retry.
func TestDispatch_InjectionExplicitAccountAuthFailureIsToolError(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	accounts := []config.Account{{ID: "a", BearerToken: "tok-a"}}
	ag := injectionAgent(t, srv, accounts)

	_, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{
		"url": srv.URL + "/item?id=1", "param": "id", "account": "a",
	}))
	require.Error(t, err)
	assert.ErrorIs(t, err, httpengine.ErrAuthFailed)
	assert.Equal(t, int32(1), atomic.LoadInt32(&hits), "an explicit account is never retried as another identity")
	assert.Empty(t, ag.candidates)
}

// The agent-side contract the provider model sees: every injection tool exposes
// an OPTIONAL account property in its schema (the MCP schema is snapshot-tested
// separately; deleting accountArgSchema here would otherwise leave the suite
// green while silently removing authenticated injection from the model).
func TestInjectionToolSchemas_ExposeOptionalAccount(t *testing.T) {
	names := []string{"test_sqli", "test_reflected_xss", "test_ssti", "test_open_redirect", "test_crlf", "test_nosqli"}
	defs := map[string]string{}
	for _, d := range toolDefs() {
		defs[d.Name] = string(d.Schema)
	}
	for _, n := range names {
		schema, ok := defs[n]
		require.True(t, ok, "tool %s missing from toolDefs", n)
		var s struct {
			Properties map[string]json.RawMessage `json:"properties"`
			Required   []string                   `json:"required"`
		}
		require.NoError(t, json.Unmarshal([]byte(schema), &s), n)
		assert.Contains(t, s.Properties, "account", "%s schema must expose account", n)
		assert.NotContains(t, s.Required, "account", "%s: account must stay optional", n)
	}
}

// The chosen injection identity is part of the tool_call audit detail; the
// anonymous default keeps the historical detail verbatim.
func TestToolCallAudit_InjectionAccountDetail(t *testing.T) {
	_, _, detail := toolCallAudit(llm.ToolCall{ID: "1", Name: "test_sqli", Args: json.RawMessage(`{"url":"http://t/x","param":"q","account":"alice"}`)})
	assert.Equal(t, "param=q account=alice", detail)
	_, _, detail = toolCallAudit(llm.ToolCall{ID: "2", Name: "test_sqli", Args: json.RawMessage(`{"url":"http://t/x","param":"q"}`)})
	assert.Equal(t, "param=q", detail)
}
