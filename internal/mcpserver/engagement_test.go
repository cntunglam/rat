package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func cfgFor(t *testing.T, srvURL string) *config.Engagement {
	t.Helper()
	u, err := url.Parse(srvURL)
	require.NoError(t, err)
	return &config.Engagement{
		Targets: []string{srvURL + "/"},
		Scope:   config.Scope{InScope: []string{u.Hostname()}},
		Budgets: config.Budgets{MaxRequests: 100},
	}
}

func TestNewEngagement_BootstrapsRecon(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "TestSrv/1.0")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><a href="/api/search?q=x">s</a></html>`))
	}))
	t.Cleanup(srv.Close)
	cfg := cfgFor(t, srv.URL)

	e, err := NewEngagement(context.Background(), cfg)
	require.NoError(t, err)
	require.NotNil(t, e)
	assert.NotNil(t, e.Store)
	assert.NotNil(t, e.Pol)
	assert.NotNil(t, e.Eng)
	assert.Same(t, cfg, e.Cfg)
	assert.NotEmpty(t, e.Surface.Signals, "host signals captured by discovery")
	assert.Contains(t, e.Surface.Endpoints, "/api/search?q=x")

	// Execute phase: gates enforce, so a check with no approved plan item is refused.
	out, err := e.Agent.DispatchTool(context.Background(), "test_sqli", []byte(`{"endpoint":"`+srv.URL+`/api/search","param":"q"}`))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(out, "refused: no approved plan item"), out)
}

func TestNewEngagement_ReconEmptyStillServes(t *testing.T) {
	// Dead target: discovery fails or yields nothing; engagement must still be usable.
	srv := httptest.NewServer(http.NotFoundHandler())
	cfg := cfgFor(t, srv.URL)
	srv.Close()

	e, err := NewEngagement(context.Background(), cfg)
	require.NoError(t, err)
	require.NotNil(t, e)
	assert.NotNil(t, e.Agent)
	assert.Empty(t, e.Surface.Endpoints)
}

func TestNewEngagement_RefusesProduction(t *testing.T) {
	cfg := cfgFor(t, "http://127.0.0.1:1")
	cfg.IsProduction, cfg.RefuseOnProduction = true, true
	_, err := NewEngagement(context.Background(), cfg)
	require.Error(t, err)

	// Production without refuse_on_production only warns.
	cfg.RefuseOnProduction = false
	_, err = NewEngagement(context.Background(), cfg)
	require.NoError(t, err)
}
