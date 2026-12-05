package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/cntunglam/rat/internal/mcpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mcpToolNames(t *testing.T, eng *mcpserver.Engagement) []string {
	t.Helper()
	ctx := context.Background()
	ct, st := mcp.NewInMemoryTransports()
	_, err := mcpserver.New(eng).Connect(ctx, st, nil)
	require.NoError(t, err)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, ct, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })
	res, err := cs.ListTools(ctx, nil)
	require.NoError(t, err)
	var names []string
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
	}
	return names
}

func TestMCP_NoConfig_IsPromptable(t *testing.T) {
	eng, err := buildMCPEngagement(context.Background(), "")
	require.NoError(t, err)
	assert.True(t, eng.Promptable)
	tools := mcpToolNames(t, eng)
	assert.Contains(t, tools, "set_scope")
	assert.Contains(t, tools, "test_jwt")
}

func TestMCP_WithConfig_NoConfigTools(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	t.Cleanup(srv.Close)
	cfg := "targets: [" + srv.URL + "/]\n" +
		"scope:\n  in_scope: [127.0.0.1]\n" +
		"authorization_ack: true\n" +
		"budgets:\n  max_requests: 50\n" +
		"accounts:\n  - {id: a, role: user, bearer_token: x}\n  - {id: b, role: user, bearer_token: y}\n"
	path := filepath.Join(t.TempDir(), "eng.yaml")
	require.NoError(t, os.WriteFile(path, []byte(cfg), 0o600))
	eng, err := buildMCPEngagement(context.Background(), path)
	require.NoError(t, err)
	assert.False(t, eng.Promptable)
	assert.NotContains(t, mcpToolNames(t, eng), "set_scope")
	assert.NotZero(t, atomic.LoadInt32(&hits), "launch recon must still run in --config mode")
}
