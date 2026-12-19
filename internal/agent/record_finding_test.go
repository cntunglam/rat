package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gatedAgent returns an agent with a real policy engine (in scope:
// 127.0.0.1) over the given store. record_finding sends no requests, so no
// server is needed.
func gatedAgent(pol *policy.Engine, store *finding.Store) *Agent {
	return New(nil, httpengine.New(nil, pol, 10), store, recon.Surface{}, nil, config.Budgets{}, pol, nil, "", nil, NetworkOptions{}, PhaseOptions{})
}

func recordJSON(t *testing.T, class, endpoint string) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(map[string]string{
		"title": "t", "class": class, "severity": "high", "endpoint": endpoint,
		"consequence": "c", "remediation": "r",
	})
	require.NoError(t, err)
	return b
}

// record_finding refuses endpoints that fail the policy scope check: an
// off-scope or hostless endpoint is rejected and nothing is stored, while an
// in-scope endpoint records normally.
func TestRecordFinding_RejectsOffScopeEndpoint(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"127.0.0.1"}}, config.PolicyConfig{})
	store := finding.NewStore()
	ag := gatedAgent(pol, store)
	ctx := context.Background()

	_, err := ag.DispatchTool(ctx, "record_finding", recordJSON(t, "sql-injection", "https://not-in-scope.invalid/x/1"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "out of scope")
	assert.Empty(t, store.List())

	_, err = ag.DispatchTool(ctx, "record_finding", recordJSON(t, "sql-injection", "/relative/x"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "out of scope")
	assert.Empty(t, store.List())

	out, err := ag.DispatchTool(ctx, "record_finding", recordJSON(t, "sql-injection", "http://127.0.0.1:9999/x"))
	require.NoError(t, err)
	assert.Contains(t, out, "recorded")
	require.Len(t, store.List(), 1)
	assert.True(t, store.List()[0].Unverified, "no native candidate => unverified")
}

// record_finding caps the unverified review tier at maxUnverifiedRecords:
// beyond the cap an unverified record is refused with a clear error, while a
// native-proven record is never capped.
func TestRecordFinding_UnverifiedCap(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"127.0.0.1"}}, config.PolicyConfig{})
	store := finding.NewStore()
	ag := gatedAgent(pol, store)
	ctx := context.Background()

	for i := 0; i < maxUnverifiedRecords; i++ {
		store.Add(ctx, finding.Finding{
			Class: fmt.Sprintf("class-%d", i), Endpoint: fmt.Sprintf("http://127.0.0.1:9999/x/%d", i),
			Unverified: true,
		})
	}

	_, err := ag.DispatchTool(ctx, "record_finding", recordJSON(t, "sql-injection", "http://127.0.0.1:9999/over"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unverified record cap")
	assert.Len(t, store.List(), maxUnverifiedRecords, "a refused record must not be stored")

	ag.candidates = []finding.Finding{{
		Title: "native", Class: "broken-access-control", Severity: "high",
		Endpoint: "http://127.0.0.1:9999/proven",
		Evidence: []finding.Evidence{{Note: "proof"}},
	}}
	out, err := ag.DispatchTool(ctx, "record_finding", recordJSON(t, "idor", "http://127.0.0.1:9999/proven"))
	require.NoError(t, err)
	assert.Contains(t, out, "recorded")
	require.Len(t, store.List(), maxUnverifiedRecords+1, "a proven record is not capped")
	last := store.List()[maxUnverifiedRecords]
	assert.False(t, last.Unverified)
	assert.Equal(t, "native", last.Title, "proven records carry the native text")
}
