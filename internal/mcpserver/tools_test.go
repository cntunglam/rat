package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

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
		"run_dom_xss", "test_session"} {
		assert.True(t, got[n], "missing %s", n)
	}
	for _, n := range []string{"test_jwt", "propose_action", "record_finding", "execute", "test_rate_limit"} {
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
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	t.Cleanup(other.Close)
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	cs := connect(t, srv.URL)
	// Both servers are 127.0.0.1; use a distinct hostname that is not in scope.
	r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "http_request", Arguments: map[string]any{"url": "http://out-of-scope.invalid/x"}})
	require.NoError(t, err)
	assert.True(t, r.IsError)
	assert.Zero(t, atomic.LoadInt32(&hits))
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
