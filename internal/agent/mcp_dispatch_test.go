package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/lamcao/aipentest/internal/recon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newMCPTestAgent(t *testing.T, srvURL string, opts PhaseOptions) *Agent {
	t.Helper()
	u, _ := url.Parse(srvURL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	return New(nil, httpengine.New(nil, pol, 20), finding.NewStore(), recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{srvURL}, "", nil, NetworkOptions{}, opts)
}

// With an approval source installed, the execute gate consults it INSTEAD of
// the approved plan: no plan item is needed, and a false answer refuses.
func TestAgent_ApprovalSourceGatesExecute(t *testing.T) {
	hits := 0
	srv := sqliHitServer(t, &hits)
	args := map[string]string{"url": srv.URL + "/item?id=1", "param": "id"}

	var got []GateRequest
	deny := newMCPTestAgent(t, srv.URL, PhaseOptions{Phase: "execute"})
	deny.SetApprovalSource(func(r GateRequest) bool { got = append(got, r); return false })
	out, err := deny.dispatch(context.Background(), call("1", "test_sqli", args))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Equal(t, 0, hits, "no probe may be sent when the source refuses")
	require.Len(t, got, 1)
	assert.Equal(t, "sql-injection", got[0].Class)
	assert.Equal(t, "id", got[0].Param)
	assert.False(t, got[0].Destructive)

	allow := newMCPTestAgent(t, srv.URL, PhaseOptions{Phase: "execute"})
	allow.SetApprovalSource(func(GateRequest) bool { return true })
	out, err = allow.dispatch(context.Background(), call("2", "test_sqli", args))
	require.NoError(t, err)
	assert.NotContains(t, out, gateRefusalPrefix)
	assert.Greater(t, hits, 0, "an approving source lets the check run")
}

// The source never bypasses allow_destructive: a destructive gate still refuses
// when the switch is off, and flags Destructive=true when it is on.
func TestAgent_ApprovalSourceKeepsDestructiveSwitch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	asked := 0
	src := func(r GateRequest) bool { asked++; assert.True(t, r.Destructive); return true }

	off := newMCPTestAgent(t, srv.URL, PhaseOptions{Phase: "execute"})
	off.SetApprovalSource(src)
	out, err := off.dispatch(context.Background(), call("1", "http_request", map[string]string{"method": "POST", "url": srv.URL + "/x"}))
	require.NoError(t, err)
	assert.Contains(t, out, httpGateRefusalPrefix)
	assert.Contains(t, out, "allow_destructive")
	assert.Equal(t, 0, asked, "source is not consulted when the switch is off")

	on := newMCPTestAgent(t, srv.URL, PhaseOptions{Phase: "execute", AllowDestructive: true})
	on.SetApprovalSource(src)
	out, err = on.dispatch(context.Background(), call("2", "http_request", map[string]string{"method": "POST", "url": srv.URL + "/x"}))
	require.NoError(t, err)
	assert.NotContains(t, out, httpGateRefusalPrefix)
	assert.Equal(t, 1, asked)
}

func TestAgent_DispatchTool(t *testing.T) {
	hits := 0
	srv := sqliHitServer(t, &hits)
	ag := newMCPTestAgent(t, srv.URL, PhaseOptions{})
	raw, err := json.Marshal(map[string]string{"url": srv.URL + "/item?id=1", "param": "id"})
	require.NoError(t, err)
	out, err := ag.DispatchTool(context.Background(), "test_sqli", raw)
	require.NoError(t, err)
	assert.NotEmpty(t, out)
	assert.Greater(t, hits, 0)
}
