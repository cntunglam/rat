package mcpserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/lamcao/aipentest/internal/agent"
	"github.com/lamcao/aipentest/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNonDestructiveApproval(t *testing.T) {
	assert.True(t, nonDestructiveApproval(agent.GateRequest{Class: "sqli", Target: "http://x/", Param: "q"}))
	assert.False(t, nonDestructiveApproval(agent.GateRequest{Class: "jwt_forgery", Target: "http://x/", Destructive: true}))
}

func TestDispatcher_SerializesCalls(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	e, err := NewEngagement(context.Background(), cfgFor(t, srv.URL))
	require.NoError(t, err)
	d := &dispatcher{eng: e}
	args := []byte(`{"endpoint":"` + srv.URL + `/a","param":"q"}`)

	// While the lock is held, a call must block.
	d.mu.Lock()
	done := make(chan struct{})
	go func() {
		_, _ = d.call(context.Background(), "test_sqli", args, refuseElicit)
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("call ran while the dispatcher lock was held")
	case <-time.After(100 * time.Millisecond):
	}
	d.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("call did not proceed after unlock")
	}

	// Concurrent calls complete without racing on the agent (run with -race).
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = d.call(context.Background(), "test_sqli", args, refuseElicit)
		}()
	}
	wg.Wait()
}

func hybridDispatcher(allow ...config.MCPAllow) *dispatcher {
	return &dispatcher{eng: &Engagement{Cfg: &config.Engagement{MCPAllowlist: allow}}}
}

func TestHybridApproval_AllowlistAccepts(t *testing.T) {
	d := hybridDispatcher(config.MCPAllow{Class: "jwt_forgery", Target: "http://x/"})
	called := false
	ok := d.hybridApproval(func(agent.GateRequest) (bool, error) { called = true; return false, nil })(
		agent.GateRequest{Class: "jwt_forgery", Target: "http://x/", Destructive: true})
	assert.True(t, ok)
	assert.False(t, called, "elicit must not run for an allowlisted check")
}

func TestHybridApproval_ElicitDecline(t *testing.T) {
	d := hybridDispatcher(config.MCPAllow{Class: "jwt_forgery", Target: "http://other/"})
	f := d.hybridApproval(func(agent.GateRequest) (bool, error) { return false, nil })
	assert.False(t, f(agent.GateRequest{Class: "jwt_forgery", Target: "http://x/", Destructive: true}))
	f = d.hybridApproval(func(agent.GateRequest) (bool, error) { return true, errors.New("boom") })
	assert.False(t, f(agent.GateRequest{Class: "jwt_forgery", Target: "http://x/", Destructive: true}), "elicit error refuses")
}

func TestHybridApproval_ElicitAccept(t *testing.T) {
	d := hybridDispatcher()
	f := d.hybridApproval(func(agent.GateRequest) (bool, error) { return true, nil })
	assert.True(t, f(agent.GateRequest{Class: "sqli", Target: "http://x/", Destructive: true}))
}

func TestHybridApproval_NonDestructive(t *testing.T) {
	d := &dispatcher{} // nil eng: allowlist must not be consulted
	f := d.hybridApproval(func(agent.GateRequest) (bool, error) { t.Fatal("elicit called"); return false, nil })
	assert.True(t, f(agent.GateRequest{Class: "sqli", Target: "http://x/"}))
}
