package mcpserver

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/recon"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func resClient(t *testing.T, e *Engagement) *mcp.ClientSession {
	t.Helper()
	ct, st := mcp.NewInMemoryTransports()
	ctx := context.Background()
	_, err := New(e).Connect(ctx, st, nil)
	require.NoError(t, err)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, ct, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func readRes(t *testing.T, cs *mcp.ClientSession, uri string) string {
	t.Helper()
	r, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: uri})
	require.NoError(t, err)
	require.Len(t, r.Contents, 1)
	return r.Contents[0].Text
}

func TestResources_FindingsPartition(t *testing.T) {
	st := finding.NewStore()
	ev := []finding.Evidence{{
		Request:  finding.CapturedRequest{Method: "GET", URL: "http://x/a?token=abc123secretvalue", Headers: map[string]string{"Authorization": "Bearer sekrit.jwt.value"}},
		Response: finding.CapturedResponse{Status: 200, Headers: map[string]string{"Set-Cookie": "sid=topsecret"}, Body: "password=hunter2hunter2"},
	}}
	st.Add(context.Background(), finding.Finding{Title: "verified one", Class: "idor", Severity: "high", Endpoint: "http://x/a", Evidence: ev, Verification: "verified", Active: true})
	st.Add(context.Background(), finding.Finding{Title: "a concern", Class: "injection-risk", Severity: "low", Endpoint: "http://x/b", Verification: "concern"})
	cs := resClient(t, &Engagement{Store: st})

	body := readRes(t, cs, "aipentest://findings")
	var got struct {
		Reported   []finding.Finding `json:"reported"`
		Unresolved []finding.Finding `json:"unresolved"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &got))
	require.Len(t, got.Reported, 1)
	require.Len(t, got.Unresolved, 1)
	assert.Equal(t, "verified one", got.Reported[0].Title)
	assert.Equal(t, "a concern", got.Unresolved[0].Title)
	for _, s := range []string{"sekrit.jwt.value", "topsecret", "hunter2hunter2", "abc123secretvalue"} {
		assert.NotContains(t, body, s)
		assert.NotContains(t, readRes(t, cs, "aipentest://report"), s)
	}
	assert.Contains(t, readRes(t, cs, "aipentest://report"), "verified one")
}

func TestResources_SurfaceJSON(t *testing.T) {
	e := &Engagement{Store: finding.NewStore(), Surface: recon.Surface{
		Endpoints:       []string{"http://x/api/users", "http://x/login"},
		FrontendSecrets: []recon.SecretCandidate{{Value: "AKIAREALSECRETVALUE1", Kind: "aws", SourceURL: "http://x/app.js"}},
	}}
	cs := resClient(t, e)
	body := readRes(t, cs, "aipentest://surface")
	assert.Contains(t, body, "http://x/api/users")
	assert.Contains(t, body, "http://x/login")
	assert.NotContains(t, body, "AKIAREALSECRETVALUE1")
}
