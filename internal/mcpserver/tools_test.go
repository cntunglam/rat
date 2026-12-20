package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cntunglam/rat/internal/agent"
	"github.com/cntunglam/rat/internal/config"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func connect(t *testing.T, srvURL string) *mcp.ClientSession {
	t.Helper()
	e, err := NewEngagement(context.Background(), cfgFor(t, srvURL))
	require.NoError(t, err)
	ct, st := mcp.NewInMemoryTransports()
	ctx := context.Background()
	_, err = New(e).Connect(ctx, st, nil)
	require.NoError(t, err)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, ct, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func text(t *testing.T, r *mcp.CallToolResult) string {
	t.Helper()
	require.NotEmpty(t, r.Content)
	tc, ok := r.Content[0].(*mcp.TextContent)
	require.True(t, ok)
	return tc.Text
}

func TestServer_ListsNonDestructiveTools(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	cs := connect(t, srv.URL)
	res, err := cs.ListTools(context.Background(), nil)
	require.NoError(t, err)
	got := map[string]bool{}
	for _, tl := range res.Tools {
		got[tl.Name] = true
	}
	for _, n := range []string{"recon", "http_request", "scan_ports", "enumerate_dns", "run_nuclei", "run_stack_check",
		"scan_frontend_secrets", "scan_source_secrets", "compare_access", "test_unauthenticated_access",
		"test_sqli", "test_reflected_xss", "test_ssti", "test_open_redirect", "test_crlf", "test_nosqli",
		"record_finding"} {
		assert.True(t, got[n], "missing %s", n)
	}
	for _, n := range []string{"propose_action", "execute",
		"run_dom_xss", "test_session", "test_rate_limit", "test_reset_rate_limit", "test_registration_rate_limit"} {
		assert.False(t, got[n], "must not expose %s", n)
	}
}

func TestServer_HTTPRequestInScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello-in-scope"))
	}))
	t.Cleanup(srv.Close)
	cs := connect(t, srv.URL)
	r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "http_request", Arguments: map[string]any{"url": srv.URL + "/x"}})
	require.NoError(t, err)
	assert.False(t, r.IsError, text(t, r))
	assert.Contains(t, text(t, r), "hello-in-scope")
}

func TestServer_OutOfScopeRefused(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	t.Cleanup(srv.Close)
	cs := connect(t, srv.URL)
	atomic.StoreInt32(&hits, 0) // discard recon-time requests
	// Distinct hostname that is not in scope (the in-scope host is 127.0.0.1).
	r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "http_request", Arguments: map[string]any{"url": "http://out-of-scope.invalid/x"}})
	require.NoError(t, err)
	assert.True(t, r.IsError)
	assert.Zero(t, atomic.LoadInt32(&hits), "refusal must not reach the in-scope server either")
}

// Passive-discovery tools were dead over MCP (phase "execute" excludes them);
// AllTools makes them callable without changing the phase.
func TestServer_PassiveToolCallable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	cs := connect(t, srv.URL)
	rr, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "recon", Arguments: map[string]any{}})
	require.NoError(t, err)
	assert.False(t, rr.IsError, "recon must be callable over MCP")
	for _, n := range []string{"scan_frontend_secrets", "scan_source_secrets"} {
		r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: n, Arguments: map[string]any{}})
		require.NoError(t, err)
		if len(r.Content) > 0 {
			assert.NotContains(t, text(t, r), "is not available in the", n)
		}
	}
}

func TestServer_ResultRedacted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"password":"hunter2-secret-value","api_key":"sk-live-ABCDEF123456"}`))
	}))
	t.Cleanup(srv.Close)
	cs := connect(t, srv.URL)
	r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "http_request", Arguments: map[string]any{"url": srv.URL + "/x"}})
	require.NoError(t, err)
	out := text(t, r)
	assert.False(t, strings.Contains(out, "hunter2-secret-value"), out)
	assert.False(t, strings.Contains(out, "sk-live-ABCDEF123456"), out)
}

// --- destructive tools -------------------------------------------------------

func destructiveJWT(t *testing.T) string {
	t.Helper()
	enc := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
	pl, _ := json.Marshal(map[string]any{"sub": "alice", "role": "user"})
	return enc.EncodeToString(hdr) + "." + enc.EncodeToString(pl) + "." + enc.EncodeToString([]byte("sig"))
}

// jwtOracle accepts an alg:none forgery or the exact real token, rejects the rest.
func jwtOracle(t *testing.T, real string, hits *int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		parts := strings.Split(tok, ".")
		alg := ""
		if len(parts) == 3 {
			if raw, err := base64.RawURLEncoding.DecodeString(parts[0]); err == nil {
				var m map[string]any
				_ = json.Unmarshal(raw, &m)
				alg, _ = m["alg"].(string)
			}
		}
		if strings.EqualFold(alg, "none") || tok == real {
			_, _ = w.Write([]byte("TOP SECRET DASHBOARD DATA for the signed-in user"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("unauthorized"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// connectElicit wires a server for cfg and a client whose elicitation handler
// answers with action; asked counts elicitation round-trips.
func connectElicit(t *testing.T, cfg *config.Engagement, action string, asked *int32) (*mcp.ClientSession, *Engagement) {
	t.Helper()
	e, err := NewEngagement(context.Background(), cfg)
	require.NoError(t, err)
	ct, st := mcp.NewInMemoryTransports()
	ctx := context.Background()
	_, err = New(e).Connect(ctx, st, nil)
	require.NoError(t, err)
	cl := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, _ *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			atomic.AddInt32(asked, 1)
			return &mcp.ElicitResult{Action: action}, nil
		},
	})
	cs, err := cl.Connect(ctx, ct, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })
	return cs, e
}

func jwtCfg(t *testing.T, srvURL, real string, allow, prod bool) *config.Engagement {
	cfg := cfgFor(t, srvURL)
	cfg.Accounts = []config.Account{{ID: "alice", BearerToken: real}}
	cfg.AllowDestructive = allow
	cfg.IsProduction = prod
	return cfg
}

func callJWT(t *testing.T, cs *mcp.ClientSession, srvURL string) *mcp.CallToolResult {
	r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "test_jwt", Arguments: map[string]any{"target": srvURL + "/me"}})
	require.NoError(t, err)
	return r
}

func TestDestructive_ToolsRegistered(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	cs := connect(t, srv.URL)
	res, err := cs.ListTools(context.Background(), nil)
	require.NoError(t, err)
	got := map[string]bool{}
	for _, tl := range res.Tools {
		got[tl.Name] = true
	}
	assert.True(t, got["test_jwt"], "missing test_jwt")
	for _, n := range []string{"test_rate_limit", "test_reset_rate_limit", "test_registration_rate_limit"} {
		assert.False(t, got[n], "browser-only tool %s must not be registered", n)
	}
}

func TestDestructive_NoApprovalRefused(t *testing.T) {
	real := destructiveJWT(t)
	var hits, asked int32
	srv := jwtOracle(t, real, &hits)
	cs, e := connectElicit(t, jwtCfg(t, srv.URL, real, true, false), "decline", &asked)
	atomic.StoreInt32(&hits, 0) // discard recon-time requests
	r := callJWT(t, cs, srv.URL)
	assert.True(t, r.IsError, text(t, r))
	assert.Contains(t, text(t, r), "refused")
	assert.EqualValues(t, 1, atomic.LoadInt32(&asked), "the human must have been asked")
	assert.Zero(t, atomic.LoadInt32(&hits), "no probe may be sent without approval")
	assert.Empty(t, e.Store.List())
}

func TestDestructive_ProductionForcesOff(t *testing.T) {
	real := destructiveJWT(t)
	// config.Load rejects allow_destructive together with is_production, so a
	// production engagement always has the switch off.
	var hits, asked int32
	srv := jwtOracle(t, real, &hits)
	// The only valid production config has the switch off.
	cs, e := connectElicit(t, jwtCfg(t, srv.URL, real, false, true), "accept", &asked)
	atomic.StoreInt32(&hits, 0) // discard recon-time requests
	r := callJWT(t, cs, srv.URL)
	assert.True(t, r.IsError, text(t, r))
	assert.Contains(t, text(t, r), "allow_destructive")
	assert.Zero(t, atomic.LoadInt32(&asked), "the switch refuses before any elicitation")
	assert.Zero(t, atomic.LoadInt32(&hits), "no forged token may be minted or sent")
	assert.Empty(t, e.Store.List())
}

func TestDestructive_ApprovedRuns(t *testing.T) {
	real := destructiveJWT(t)
	var hits, asked int32
	srv := jwtOracle(t, real, &hits)
	cs, e := connectElicit(t, jwtCfg(t, srv.URL, real, true, false), "accept", &asked)
	atomic.StoreInt32(&hits, 0) // discard recon-time requests
	r := callJWT(t, cs, srv.URL)
	assert.False(t, r.IsError, text(t, r))
	assert.EqualValues(t, 1, atomic.LoadInt32(&asked))
	assert.Greater(t, atomic.LoadInt32(&hits), int32(0), "approved check must send probes")
	require.Len(t, e.Store.List(), 1)
	assert.Equal(t, "jwt-forgery", e.Store.List()[0].Class)
	assert.NotContains(t, text(t, r), real, "token must not leak")
}

func TestDestructive_SwitchOffRefusedEvenIfApproved(t *testing.T) {
	real := destructiveJWT(t)
	var hits, asked int32
	srv := jwtOracle(t, real, &hits)
	cs, _ := connectElicit(t, jwtCfg(t, srv.URL, real, false, false), "accept", &asked)
	atomic.StoreInt32(&hits, 0) // discard recon-time requests
	r := callJWT(t, cs, srv.URL)
	assert.True(t, r.IsError)
	assert.Zero(t, atomic.LoadInt32(&hits))
}

func TestDestructive_NoElicitationSupportRefused(t *testing.T) {
	real := destructiveJWT(t)
	var hits int32
	srv := jwtOracle(t, real, &hits)
	cs := connectWith(t, jwtCfg(t, srv.URL, real, true, false))
	atomic.StoreInt32(&hits, 0) // discard recon-time requests
	atomic.StoreInt32(&hits, 0)
	r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "test_jwt", Arguments: map[string]any{"target": srv.URL + "/me"}})
	assert.True(t, err != nil || r.IsError, "client without elicitation must not get an approved run")
	assert.Zero(t, atomic.LoadInt32(&hits))
}

func connectWith(t *testing.T, cfg *config.Engagement) *mcp.ClientSession {
	t.Helper()
	e, err := NewEngagement(context.Background(), cfg)
	require.NoError(t, err)
	ct, st := mcp.NewInMemoryTransports()
	ctx := context.Background()
	_, err = New(e).Connect(ctx, st, nil)
	require.NoError(t, err)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, ct, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func TestDestructive_AllowlistSkipsElicitation(t *testing.T) {
	real := destructiveJWT(t)
	var hits, asked int32
	srv := jwtOracle(t, real, &hits)
	cfg := jwtCfg(t, srv.URL, real, true, false)
	cfg.MCPAllowlist = []config.MCPAllow{{Class: "jwt-forgery", Target: srv.URL + "/me"}}
	cs, e := connectElicit(t, cfg, "decline", &asked)
	r := callJWT(t, cs, srv.URL)
	assert.False(t, r.IsError, text(t, r))
	assert.Zero(t, atomic.LoadInt32(&asked))
	assert.Len(t, e.Store.List(), 1)
}

func TestDestructive_ApprovalIsSingleUse(t *testing.T) {
	d := &dispatcher{}
	g := agent.GateRequest{Class: "jwt-forgery", Target: "http://x/me", Destructive: true}

	// First ask: refuses and issues a nonce'd request.
	a1 := newApprover(d, nil, "test_jwt")
	ok, _ := a1.elicit(g)
	require.False(t, ok)
	require.Len(t, a1.pending, 1)
	var id string
	for k := range a1.pending {
		id = k
	}
	accept := mcp.InputResponseMap{id: &mcp.ElicitResult{Action: "accept"}}

	// Answer to the issued nonce is honoured once.
	a2 := newApprover(d, nil, "test_jwt")
	a2.answers = accept
	ok, _ = a2.elicit(g)
	assert.True(t, ok)

	// Replaying the same answer is refused and triggers a fresh ask.
	a3 := newApprover(d, nil, "test_jwt")
	a3.answers = accept
	ok, _ = a3.elicit(g)
	assert.False(t, ok, "replayed approval must be refused")
	assert.Len(t, a3.pending, 1)

	// An unsolicited accept (never issued by the server) is refused.
	a4 := newApprover(d, nil, "test_jwt")
	a4.answers = mcp.InputResponseMap{approvalKey("test_jwt", g) + "-deadbeef": &mcp.ElicitResult{Action: "accept"}}
	ok, _ = a4.elicit(g)
	assert.False(t, ok, "unsolicited accept must be refused")

	// A nonce for one target cannot authorize another.
	g2 := agent.GateRequest{Class: "jwt-forgery", Target: "http://x/other", Destructive: true}
	a5 := newApprover(d, nil, "test_jwt")
	a5.answers = mcp.InputResponseMap{id: &mcp.ElicitResult{Action: "accept"}}
	ok, _ = a5.elicit(g2)
	assert.False(t, ok)
}

func TestNewEngagement_RejectsProductionWithDestructive(t *testing.T) {
	cfg := cfgFor(t, "http://127.0.0.1:1")
	cfg.AllowDestructive, cfg.IsProduction = true, true
	_, err := NewEngagement(context.Background(), cfg)
	require.Error(t, err)
}

// --- authenticated-injection account parity (PR-1 row A6) ---------------------

// The six injection tools re-exposed over MCP carry the SAME optional account
// argument as the agent tool schemas; no other tool gained it, and the rest of
// the surface (names, elicitation/gating registrations) is untouched.
func TestServer_InjectionToolsExposeOptionalAccount(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	cs := connect(t, srv.URL)
	res, err := cs.ListTools(context.Background(), nil)
	require.NoError(t, err)
	byName := map[string]*mcp.Tool{}
	for _, tl := range res.Tools {
		byName[tl.Name] = tl
	}
	for _, name := range []string{"test_sqli", "test_reflected_xss", "test_ssti", "test_open_redirect", "test_crlf", "test_nosqli"} {
		tl, ok := byName[name]
		require.True(t, ok, "missing %s", name)
		schema, ok := tl.InputSchema.(map[string]any)
		require.True(t, ok, "%s: client-side input schema must be an object", name)
		props, ok := schema["properties"].(map[string]any)
		require.True(t, ok, "%s: schema must expose properties", name)
		acct, ok := props["account"].(map[string]any)
		require.True(t, ok, "%s must expose an account property (agent schema parity)", name)
		assert.Equal(t, "string", acct["type"], "%s: account must be a string", name)
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				assert.NotEqual(t, "account", r, "%s: account must stay optional", name)
			}
		}
	}
	// Non-injection tools did not gain the argument.
	for _, name := range []string{"test_unauthenticated_access", "compare_access", "record_finding", "http_request"} {
		tl, ok := byName[name]
		require.True(t, ok, "missing %s", name)
		schema, ok := tl.InputSchema.(map[string]any)
		require.True(t, ok, name)
		props, _ := schema["properties"].(map[string]any)
		assert.NotContains(t, props, "account", "%s must not gain an account property", name)
	}
}

// The account validation is the agent's (shared dispatch): an unknown id is a
// tool error naming the configured ids and sends no probe; a valid id sends
// every probe as that account.
func TestServer_InjectionAccountValidationParity(t *testing.T) {
	var mu sync.Mutex
	var auths []string
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	cfg := cfgFor(t, srv.URL)
	cfg.Accounts = []config.Account{{ID: "alice", BearerToken: "tok"}}
	e, err := NewEngagement(context.Background(), cfg)
	require.NoError(t, err)
	ct, st := mcp.NewInMemoryTransports()
	_, err = New(e).Connect(context.Background(), st, nil)
	require.NoError(t, err)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(context.Background(), ct, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })

	before := atomic.LoadInt32(&hits)
	r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "test_sqli", Arguments: map[string]any{
		"url": srv.URL + "/x?id=1", "param": "id", "account": "zzz",
	}})
	require.NoError(t, err)
	assert.True(t, r.IsError, "an unknown account id must be a tool error")
	body := text(t, r)
	assert.Contains(t, body, `unknown account "zzz"`)
	assert.Contains(t, body, "alice", "the error must name the configured ids")
	assert.Equal(t, before, atomic.LoadInt32(&hits), "an unknown account must send no probe (never a guess)")

	// A valid id flows through the same dispatch: every probe is authenticated.
	mu.Lock()
	mark := len(auths)
	mu.Unlock()
	r, err = cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "test_sqli", Arguments: map[string]any{
		"url": srv.URL + "/x?id=1", "param": "id", "account": "alice",
	}})
	require.NoError(t, err)
	assert.False(t, r.IsError, text(t, r))
	mu.Lock()
	defer mu.Unlock()
	probeAuths := auths[mark:]
	require.NotEmpty(t, probeAuths, "the check must have sent probes")
	for _, a := range probeAuths {
		assert.Equal(t, "Bearer tok", a, "every probe must be sent as the named account")
	}
}
