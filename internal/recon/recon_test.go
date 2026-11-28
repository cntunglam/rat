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

func TestDiscover_SurfacesAnchorOnlyEndpoints(t *testing.T) {
	// Endpoints reachable ONLY via an HTML anchor (referenced in no JS) must be
	// surfaced WITH their query params, so later param-based checks can target
	// them. Static assets must not pollute the surface, and cross-origin links
	// must not be recorded as endpoints.
	srv := site(t, `<html><head><script src="/app.js"></script></head><body>
<a href="/api/search?q=shoes">search</a>
<a href="/api/greet?name=guest">greet</a>
<a href="http://offscope.example.com/x">x</a>
</body></html>`, ``)
	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	assert.Contains(t, s.Endpoints, "/api/search?q=shoes")
	assert.Contains(t, s.Endpoints, "/api/greet?name=guest")
	for _, e := range s.Endpoints {
		assert.NotContains(t, e, "offscope.example.com", "cross-origin link must not be surfaced as an endpoint")
	}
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
	// An absolute link to a genuinely out-of-scope (non-loopback) host must be
	// refused by the engine, not crawled. (Loopback aliases like localhost vs
	// 127.0.0.1 are treated as in scope by design, so the off-scope host here is
	// a real external name.)
	srv := site(t, `<a href="http://offscope.example.com/x">x</a><a href="/in">in</a>`, ``)
	eng := newEngine(t, srv.URL)
	_, err := Discover(context.Background(), eng, []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	assert.Positive(t, eng.BlockedOutOfScope(),
		"the off-scope link must be blocked by the engine, not silently skipped")
}
