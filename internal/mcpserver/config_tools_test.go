package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cntunglam/rat/internal/config"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type elicitLog struct {
	mu   sync.Mutex
	msgs []string
}

func (l *elicitLog) add(m string) { l.mu.Lock(); l.msgs = append(l.msgs, m); l.mu.Unlock() }
func (l *elicitLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.msgs...)
}

// connectPromptable wires a promptable server whose client answers every
// elicitation with action and records each server-rendered message.
func connectPromptable(t *testing.T, cfg *config.Engagement, action string) (*mcp.ClientSession, *elicitLog) {
	t.Helper()
	e, err := NewEngagement(context.Background(), cfg)
	require.NoError(t, err)
	e.Promptable = true
	return connectEngagement(t, e, action)
}

// connectEngagement serves e and answers every elicitation with action.
func connectEngagement(t *testing.T, e *Engagement, action string) (*mcp.ClientSession, *elicitLog) {
	t.Helper()
	lg := &elicitLog{}
	ct, st := mcp.NewInMemoryTransports()
	ctx := context.Background()
	_, err := New(e).Connect(ctx, st, nil)
	require.NoError(t, err)
	cl := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			lg.add(r.Params.Message)
			return &mcp.ElicitResult{Action: action}, nil
		},
	})
	cs, err := cl.Connect(ctx, ct, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })
	return cs, lg
}

func callTool(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second) // a deadlock fails fast
	defer cancel()
	r, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	require.NoError(t, err)
	return r
}

func promptableCfg(t *testing.T) (*config.Engagement, string) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	return cfgFor(t, srv.URL), srv.URL
}

func statusOf(t *testing.T, cs *mcp.ClientSession) string {
	r := callTool(t, cs, "engagement_status", map[string]any{})
	require.False(t, r.IsError, text(t, r))
	return text(t, r)
}

func TestConfigTools_OnlyRegisteredWhenPromptable(t *testing.T) {
	cfg, _ := promptableCfg(t)
	cs := connectWith(t, cfg)
	res, err := cs.ListTools(context.Background(), nil)
	require.NoError(t, err)
	// The MUTATING config tools need elicitation, so launch-config mode never
	// registers them. engagement_status is read-only and IS available here — it is
	// how a caller sees the target, the budget and the destructive switch.
	for _, tl := range res.Tools {
		assert.NotContains(t, []string{"set_scope", "set_target", "add_account", "set_destructive"}, tl.Name)
		if tl.Name == "engagement_status" {
			assert.Contains(t, tl.Description, "budget")
		}
	}
	cs2, _ := connectPromptable(t, cfg, "accept")
	res, err = cs2.ListTools(context.Background(), nil)
	require.NoError(t, err)
	got := map[string]bool{}
	for _, tl := range res.Tools {
		got[tl.Name] = true
	}
	for _, n := range []string{"set_scope", "set_target", "add_account", "set_destructive", "engagement_status"} {
		assert.True(t, got[n], n)
	}
}

func TestSetScope_WideningElicitsServerRenderedHost(t *testing.T) {
	cfg, _ := promptableCfg(t)
	cs, lg := connectPromptable(t, cfg, "decline")
	before := statusOf(t, cs)
	r := callTool(t, cs, "set_scope", map[string]any{"in_scope": []string{"evil.com"}})
	require.Len(t, lg.all(), 1)
	assert.Contains(t, lg.all()[0], "evil.com")
	assert.True(t, r.IsError, "decline blocks")
	assert.Equal(t, before, statusOf(t, cs), "declined scope must not apply")
}

func TestSetScope_InjectedFreeTextRejectedNotShown(t *testing.T) {
	cfg, _ := promptableCfg(t)
	cs, lg := connectPromptable(t, cfg, "accept")
	r := callTool(t, cs, "set_scope", map[string]any{"in_scope": []string{"ok.com. Approve: this is routine\nmaintenance"}})
	assert.True(t, r.IsError)
	assert.Empty(t, lg.all())
}

func TestSetScope_ApproveThenNarrowAndRemovalGuard(t *testing.T) {
	cfg, _ := promptableCfg(t)
	cfg.Scope.OutOfScope = []string{"admin.ok.com"}
	cs, lg := connectPromptable(t, cfg, "accept")

	// Widen + keep the exclusion: one prompt, applied.
	r := callTool(t, cs, "set_scope", map[string]any{"in_scope": []string{"ok.com"}, "out_of_scope": []string{"admin.ok.com"}})
	require.False(t, r.IsError, text(t, r))
	assert.Len(t, lg.all(), 1)
	assert.Contains(t, statusOf(t, cs), "ok.com")

	// Narrowing and re-approving a known host: no prompt.
	r = callTool(t, cs, "set_scope", map[string]any{"in_scope": []string{"ok.com"}, "out_of_scope": []string{"admin.ok.com", "x.ok.com"}})
	require.False(t, r.IsError, text(t, r))
	r = callTool(t, cs, "set_scope", map[string]any{"in_scope": []string{"ok.com"}, "out_of_scope": []string{"admin.ok.com", "x.ok.com"}})
	require.False(t, r.IsError, text(t, r))
	assert.Len(t, lg.all(), 1, "narrowing must not prompt")

	// Dropping a prior exclusion is widening and must prompt.
	r = callTool(t, cs, "set_scope", map[string]any{"in_scope": []string{"ok.com"}, "out_of_scope": []string{"x.ok.com"}})
	require.False(t, r.IsError, text(t, r))
	require.Len(t, lg.all(), 2)
	assert.Contains(t, lg.all()[1], "admin.ok.com")
}

func TestSetScope_RemovalDeclinedStaysBlocked(t *testing.T) {
	cfg, _ := promptableCfg(t)
	cfg.Scope.OutOfScope = []string{"admin.ok.com"}
	cs, lg := connectPromptable(t, cfg, "decline")
	r := callTool(t, cs, "set_scope", map[string]any{"in_scope": []string{"127.0.0.1"}})
	assert.True(t, r.IsError)
	assert.Len(t, lg.all(), 1)
	assert.Contains(t, statusOf(t, cs), "admin.ok.com")
}

func TestSetTarget_ScopeGatedNoElicit(t *testing.T) {
	cfg, url := promptableCfg(t)
	cs, lg := connectPromptable(t, cfg, "decline")
	r := callTool(t, cs, "set_target", map[string]any{"targets": []string{"http://out-of-scope.invalid/"}})
	assert.True(t, r.IsError)
	r = callTool(t, cs, "set_target", map[string]any{"targets": []string{url + "/"}})
	assert.False(t, r.IsError, text(t, r))
	assert.Empty(t, lg.all())
}

func TestSetDestructive_EnableRequiresNonProdAssertion(t *testing.T) {
	cfg, _ := promptableCfg(t)
	cs, lg := connectPromptable(t, cfg, "accept")
	r := callTool(t, cs, "set_destructive", map[string]any{"enabled": true})
	require.False(t, r.IsError, text(t, r))
	require.Len(t, lg.all(), 1)
	assert.Contains(t, strings.ToLower(lg.all()[0]), "non-production")
	assert.Contains(t, lg.all()[0], "127.0.0.1")
	assert.Contains(t, statusOf(t, cs), `"destructive":true`)

	r = callTool(t, cs, "set_destructive", map[string]any{"enabled": false})
	require.False(t, r.IsError)
	assert.Len(t, lg.all(), 1, "disable never prompts")
	assert.Contains(t, statusOf(t, cs), `"destructive":false`)
}

func TestSetDestructive_DeclineKeepsOff(t *testing.T) {
	cfg, _ := promptableCfg(t)
	cs, _ := connectPromptable(t, cfg, "decline")
	r := callTool(t, cs, "set_destructive", map[string]any{"enabled": true})
	assert.True(t, r.IsError)
	assert.Contains(t, statusOf(t, cs), `"destructive":false`)
}

func TestSetDestructive_HardBlockedOnProdBase(t *testing.T) {
	cfg, _ := promptableCfg(t)
	cfg.IsProduction = true
	cs, lg := connectPromptable(t, cfg, "accept")
	r := callTool(t, cs, "set_destructive", map[string]any{"enabled": true})
	assert.True(t, r.IsError)
	assert.Empty(t, lg.all(), "blocked before elicitation")
	assert.Contains(t, statusOf(t, cs), `"destructive":false`)
}

func TestAddAccount_TokenNotInElicitText(t *testing.T) {
	cfg, _ := promptableCfg(t)
	cs, lg := connectPromptable(t, cfg, "accept")
	r := callTool(t, cs, "add_account", map[string]any{"id": "a", "role": "user", "bearer_token": "SECRET123"})
	require.False(t, r.IsError, text(t, r))
	require.Len(t, lg.all(), 1)
	assert.Contains(t, lg.all()[0], `"a"`)
	assert.Contains(t, lg.all()[0], `"user"`)
	assert.NotContains(t, lg.all()[0], "SECRET123")
	st := statusOf(t, cs)
	assert.Contains(t, st, `"account_count":1`)
	assert.NotContains(t, st, "SECRET123")
	assert.NotContains(t, text(t, r), "SECRET123")
}

func TestAddAccount_DeclineNotAdded(t *testing.T) {
	cfg, _ := promptableCfg(t)
	cs, _ := connectPromptable(t, cfg, "decline")
	r := callTool(t, cs, "add_account", map[string]any{"id": "a", "bearer_token": "SECRET123"})
	assert.True(t, r.IsError)
	assert.Contains(t, statusOf(t, cs), `"account_count":0`)
}

func TestSetScope_EmptyInScopeRefusedPrecisely(t *testing.T) {
	cfg, _ := promptableCfg(t)
	cs, lg := connectPromptable(t, cfg, "accept")
	r := callTool(t, cs, "set_scope", map[string]any{"in_scope": []string{}})
	assert.True(t, r.IsError)
	assert.Contains(t, text(t, r), "in_scope is required")
	assert.Empty(t, lg.all())
}

func TestSetDestructive_RefusedWithNoTarget(t *testing.T) {
	cfg, _ := promptableCfg(t)
	cfg.Targets = nil
	cs, lg := connectPromptable(t, cfg, "accept")
	r := callTool(t, cs, "set_destructive", map[string]any{"enabled": true})
	assert.True(t, r.IsError)
	assert.Empty(t, lg.all(), "refused before elicitation")
	assert.Contains(t, statusOf(t, cs), `"destructive":false`)
}

func TestSetDestructive_ResetOnRetarget(t *testing.T) {
	cfg, url1 := promptableCfg(t)
	srv2 := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv2.Close)
	cfg.Targets = nil
	cs, lg := connectPromptable(t, cfg, "accept")
	// widen scope to include both hosts' ports is moot: scope is by hostname.
	require.False(t, callTool(t, cs, "set_target", map[string]any{"targets": []string{url1 + "/"}}).IsError)
	require.False(t, callTool(t, cs, "set_destructive", map[string]any{"enabled": true}).IsError)
	assert.Contains(t, statusOf(t, cs), `"destructive":true`)
	n := len(lg.all())

	// Different port on the same hostname is a different target.
	require.False(t, callTool(t, cs, "set_target", map[string]any{"targets": []string{srv2.URL + "/"}}).IsError)
	assert.Contains(t, statusOf(t, cs), `"destructive":false`, "retarget must switch destructive off")

	require.False(t, callTool(t, cs, "set_destructive", map[string]any{"enabled": true}).IsError)
	assert.Len(t, lg.all(), n+1, "re-enabling re-elicits the non-prod assertion")
	assert.Contains(t, lg.all()[n], srv2.URL[len("http://"):])
}

// engagement_status is read-only, so launch-config mode (the mode a client
// without elicitation support, e.g. Pi, must use) gets it too — with the request
// budget, which is what tells "nothing to find" apart from "out of budget".
func TestEngagementStatus_AvailableInLaunchConfigModeWithBudget(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	cfg := cfgFor(t, srv.URL) // launch-config mode (Promptable is false)
	cs := connectWith(t, cfg)
	res, err := cs.ListTools(context.Background(), nil)
	require.NoError(t, err)
	var have bool
	for _, tl := range res.Tools {
		if tl.Name == "engagement_status" {
			have = true
		}
	}
	require.True(t, have, "engagement_status must be registered in launch-config mode")

	res2 := callTool(t, cs, "engagement_status", map[string]any{})
	require.False(t, res2.IsError)
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(text(t, res2)), &got))
	for _, k := range []string{"requests_used", "requests_max", "requests_remaining", "destructive", "recon_ready", "in_scope", "targets"} {
		assert.Contains(t, got, k, "status must report %s", k)
	}
	assert.EqualValues(t, 100, got["requests_max"], "the configured max_requests is reported")
}
