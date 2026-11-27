package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newEngine(t *testing.T, srvURL string) *httpengine.Engine {
	t.Helper()
	u, err := url.Parse(srvURL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	return httpengine.New(nil, pol, 100)
}

func site(t *testing.T, html, js string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(html))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(js))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestDiscover_ExtractsLinkedEndpoints(t *testing.T) {
	srv := site(t, `<html><script src="/app.js"></script></html>`,
		`var a="/api/users/{id}"; fetch("/api/orders"); axios.get('/api/orders'); var b="/api/users/{id}";`)
	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	assert.Contains(t, s.Endpoints, "/api/users/{id}")
	assert.Contains(t, s.Endpoints, "/api/orders")
	count := 0
	for _, e := range s.Endpoints {
		if e == "/api/orders" {
			count++
		}
	}
	assert.Equal(t, 1, count, "endpoints deduplicated")
}

func TestDiscover_ExtractsFrontendSecretCandidate(t *testing.T) {
	srv := site(t, `<script src="app.js"></script>`, `var cfg = {api_key:"AKIAABCDEFGHIJKLMNOP"};`)
	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	require.NotEmpty(t, s.FrontendSecrets)
	var found bool
	for _, c := range s.FrontendSecrets {
		if c.Value == "AKIAABCDEFGHIJKLMNOP" {
			found = true
			assert.Equal(t, srv.URL+"/app.js", c.SourceURL)
			assert.NotEmpty(t, c.Kind)
		}
	}
	assert.True(t, found, "raw secret value kept")
}

func TestDiscover_MergesOpenAPISpecEndpoints(t *testing.T) {
	srv := site(t, `<html></html>`, ``)
	spec := filepath.Join(t.TempDir(), "spec.yaml")
	require.NoError(t, os.WriteFile(spec, []byte("openapi: 3.0.0\npaths:\n  /v1/accounts/{id}:\n    get: {}\n  /v1/ping:\n    get: {}\n"), 0o600))
	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, spec)
	require.NoError(t, err)
	assert.Contains(t, s.Endpoints, "/v1/accounts/{id}")
	assert.Contains(t, s.Endpoints, "/v1/ping")
}

func TestDiscover_StaysInScope(t *testing.T) {
	var offHits int
	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offHits++
		_, _ = w.Write([]byte(`<script>fetch("/api/offscope")</script>`))
	}))
	defer off.Close()
	// Different hostname for the off-scope server: localhost vs 127.0.0.1.
	offURL := "http://localhost:" + off.Listener.Addr().String()[len("127.0.0.1:"):]
	srv := site(t, `<a href="`+offURL+`/x">x</a><a href="/in">in</a>`, ``)
	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	assert.Equal(t, 0, offHits, "off-scope host must not be contacted")
	assert.NotContains(t, s.Endpoints, "/api/offscope")
}
