package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/policy"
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

// A hash-routed SPA lists its views as href="#/route": the static crawler cannot
// render them, but they must still appear in the surface, or a hash-routed app
// collapses to the one document the crawler can fetch. The fragment is recorded,
// never fetched — re-fetching the same document per route would only burn budget
// — and an in-page anchor or a bare "#/" root fragment is not a route.
func TestDiscover_SurfacesHashRoutes(t *testing.T) {
	var rootHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			rootHits.Add(1)
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>
<a href="#/route">route</a>
<a href="#/search?q=cat">search</a>
<a href="/app#/orders/1">orders</a>
<a href="#top">in-page anchor</a>
<a href="#/">root fragment</a>
</body></html>`))
	}))
	t.Cleanup(srv.Close)

	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	assert.Contains(t, s.Endpoints, "/#/route")
	assert.Contains(t, s.Endpoints, "/#/search?q=cat")
	assert.Contains(t, s.Endpoints, "/app#/orders/1", "a route on a sub-path keeps its path and query")
	assert.Contains(t, s.Endpoints, "/app", "the document behind a route is still surfaced")
	for _, e := range s.Endpoints {
		assert.NotContains(t, e, "top", "an in-page anchor is not a route and must not enter the surface")
	}
	assert.NotContains(t, s.Endpoints, "/#/", "a bare root fragment is the document itself, not a route")
	assert.Equal(t, int32(1), rootHits.Load(), "fragment links must not re-fetch the document")
}

// A route's percent-encoding survives into the recorded endpoint. Decoding the
// fragment on the way out would invent a parameter out of an escaped "&" and turn
// an escaped "%" into a string url.Parse rejects, dropping the route.
func TestDiscover_KeepsHashRoutePercentEncoding(t *testing.T) {
	srv := site(t, `<html><body>
<a href="#/search?q=a%26b%3Dc">search</a>
<a href="#/off?pct=100%25">off</a>
</body></html>`, ``)
	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	assert.Contains(t, s.Endpoints, "/#/search?q=a%26b%3Dc")
	assert.Contains(t, s.Endpoints, "/#/off?pct=100%25")

	ep, err := url.Parse("/#/search?q=a%26b%3Dc")
	require.NoError(t, err)
	route, err := url.Parse(ep.EscapedFragment())
	require.NoError(t, err)
	assert.Equal(t, []string{"a&b=c"}, route.Query()["q"])
	assert.NotContains(t, route.Query(), "b=c", "an escaped & must not invent a parameter")

	pct, err := url.Parse("/#/off?pct=100%25")
	require.NoError(t, err)
	pctRoute, err := url.Parse(pct.EscapedFragment())
	require.NoError(t, err, "an escaped % must keep the endpoint parseable")
	assert.Equal(t, []string{"100%"}, pctRoute.Query()["pct"])
}

// IsHashRoute is the one predicate both crawlers use to tell a client-side route
// from an in-page anchor, so "fragment route" means the same thing everywhere.
func TestIsHashRoute(t *testing.T) {
	for _, route := range []string{"/orders", "/search?q=cat", "!/legacy", "orders/1", "search?q="} {
		assert.True(t, IsHashRoute(route), "hash-router route %q", route)
	}
	for _, anchor := range []string{"", "top", "section-1", "install", "v1.2.3"} {
		assert.False(t, IsHashRoute(anchor), "in-page anchor %q", anchor)
	}
	for _, root := range []string{"/", "!/"} {
		assert.False(t, IsHashRoute(root), "a bare root fragment is the document itself, %q", root)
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

func hostOf(t *testing.T, srvURL string) string {
	t.Helper()
	u, err := url.Parse(srvURL)
	require.NoError(t, err)
	return u.Host
}

func TestDiscover_CapturesHostSignals(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Server", "nginx")
		w.Header().Set("X-Powered-By", "PHP/8.1")
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "x"})
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><meta name="generator" content="WordPress 6.4">
<meta content="Other" name="generator"><script src="/wp-includes/js/jquery.js"></script></head></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	sig := s.Signals[hostOf(t, srv.URL)]
	assert.Equal(t, "nginx", sig.Headers["Server"])
	assert.Equal(t, "PHP/8.1", sig.Headers["X-Powered-By"])
	assert.Contains(t, sig.Cookies, "PHPSESSID")
	assert.Contains(t, sig.Metas, "WordPress 6.4")
	assert.Contains(t, sig.Metas, "Other")
	assert.Contains(t, sig.ScriptSrcs, "/wp-includes/js/jquery.js")
}

func TestCaptureSignals_Subresources(t *testing.T) {
	body := `
<script src="https://cdn.x/a.js"></script>
<script src="https://cdn.x/b.js" integrity="sha384-abc"></script>
<script src="/local.js"></script>
<script>inline()</script>
<script src="https://cdn.x/e.js" integrity=""></script>
<script integrity="sha384-zzz" src="https://cdn.x/f.js"></script>
<link rel="stylesheet" href="https://cdn.x/s.css">
<link rel="stylesheet" href="https://cdn.x/t.css" integrity="sha256-xyz">
<link href="https://cdn.x/u.css" rel="stylesheet preload">
<link rel="preload" as="script" href="https://cdn.x/p.js">
<link rel="icon" href="/favicon.ico">`
	c := &collector{}
	c.captureSignals("app.test", map[string]string{"Content-Type": "text/html"}, body, true)
	subs := c.out.Signals["app.test"].Subresources
	want := []Subresource{
		{URL: "https://cdn.x/a.js", Kind: "script", HasIntegrity: false},
		{URL: "https://cdn.x/b.js", Kind: "script", HasIntegrity: true},
		{URL: "/local.js", Kind: "script", HasIntegrity: false},
		{URL: "https://cdn.x/e.js", Kind: "script", HasIntegrity: false}, // empty integrity == absent
		{URL: "https://cdn.x/f.js", Kind: "script", HasIntegrity: true},  // integrity before src
		{URL: "https://cdn.x/s.css", Kind: "stylesheet", HasIntegrity: false},
		{URL: "https://cdn.x/t.css", Kind: "stylesheet", HasIntegrity: true},
		{URL: "https://cdn.x/u.css", Kind: "stylesheet", HasIntegrity: false}, // multi-value rel
	}
	// ElementsMatch asserts the exact set: inline script, preload, and icon
	// link must NOT appear.
	assert.ElementsMatch(t, want, subs)
}

func TestCaptureSignals_Subresources_InertAndHyphenated(t *testing.T) {
	body := `
<script type="text/plain" data-src="https://cdn.x/lazy.js"></script>
<script src="https://cdn.x/real.js" data-integrity="x"></script>
<script src="https://cdn.x/on.js" onload="a>b" integrity="sha384-ok"></script>
<!-- <script src="https://cdn.x/commented.js"></script> -->
<template><script src="https://cdn.x/tpl.js"></script></template>
<script src='https://cdn.x/sq.js' integrity='sha384-sq'></script>
<script src="https://cdn.x/ws.js" integrity="   "></script>
<link rel="stylesheet">
<link rel="alternate stylesheet" href="https://cdn.x/alt.css">`
	c := &collector{}
	c.captureSignals("app.test", map[string]string{"Content-Type": "text/html"}, body, true)
	want := []Subresource{
		{URL: "https://cdn.x/real.js", Kind: "script", HasIntegrity: false}, // data-integrity must NOT count
		{URL: "https://cdn.x/on.js", Kind: "script", HasIntegrity: true},    // '>' inside onload, integrity after
		{URL: "https://cdn.x/sq.js", Kind: "script", HasIntegrity: true},    // single-quoted attrs
		{URL: "https://cdn.x/ws.js", Kind: "script", HasIntegrity: false},   // whitespace-only integrity == absent
	}
	// Excluded: data-src lazy loader, commented-out and templated tags, a
	// stylesheet link with no href, and an alternate (inactive) stylesheet.
	assert.ElementsMatch(t, want, c.out.Signals["app.test"].Subresources)
}

func TestDiscover_FaviconProbeHashed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ICONBYTES")) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<html></html>`))
	})
	with := httptest.NewServer(mux)
	t.Cleanup(with.Close)
	s, err := Discover(context.Background(), newEngine(t, with.URL), []string{with.URL + "/"}, "")
	require.NoError(t, err)
	assert.NotEmpty(t, s.Signals[hostOf(t, with.URL)].FaviconHash)

	none := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<html></html>`))
	}))
	t.Cleanup(none.Close)
	s, err = Discover(context.Background(), newEngine(t, none.URL), []string{none.URL + "/"}, "")
	require.NoError(t, err)
	assert.Empty(t, s.Signals[hostOf(t, none.URL)].FaviconHash)
}

func TestDiscover_ProbesStayInScope(t *testing.T) {
	// A link to an out-of-scope host is blocked by the engine; no signals (and
	// hence no probes) may exist for that host, and every request the engine
	// actually sent must have reached the in-scope server.
	var hits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><a href="http://offscope.example.com/x">x</a></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	eng := newEngine(t, srv.URL)
	s, err := Discover(context.Background(), eng, []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	assert.Equal(t, 1, eng.BlockedOutOfScope(), "only the crawl link is blocked; probes never target off-scope hosts")
	assert.Equal(t, int(atomic.LoadInt32(&hits)), eng.RequestsUsed(), "every request sent reached the in-scope server")
	assert.Greater(t, eng.RequestsUsed(), 1, "probes ran against the in-scope host")
	require.Len(t, s.Signals, 1)
	assert.Contains(t, s.Signals, hostOf(t, srv.URL))
	assert.NotContains(t, s.Signals, "offscope.example.com")
}

func TestDiscover_ProbePathsRecorded(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/wp-login.php", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("login")) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<html></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	sig := s.Signals[hostOf(t, srv.URL)]
	assert.Contains(t, sig.ProbePaths, "/wp-login.php")
	assert.NotContains(t, sig.ProbePaths, "/actuator/health")
	assert.False(t, sig.Soft404)
}

func TestDiscover_Soft404SkipsPathProbes(t *testing.T) {
	// site() answers 200 text/html for every path.
	srv := site(t, `<html></html>`, ``)
	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	sig := s.Signals[hostOf(t, srv.URL)]
	assert.True(t, sig.Soft404)
	assert.Empty(t, sig.ProbePaths)
	assert.Empty(t, sig.FaviconHash, "an HTML soft-404 favicon must not be hashed")
}

func TestProbeHost_BudgetExhaustionKeepsPartialSignals(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ICON")) })
	mux.HandleFunc("/wp-login.php", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("x")) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 3) // canary, favicon, /wp-login.php, then exhausted
	c := &collector{}
	err := c.probeHost(context.Background(), eng, u.Host, srv.URL)
	require.ErrorIs(t, err, httpengine.ErrBudget)
	sig := c.out.Signals[u.Host]
	assert.NotEmpty(t, sig.FaviconHash)
	assert.Equal(t, []string{"/wp-login.php"}, sig.ProbePaths)
}

func TestDiscover_ProbesSkippedWhenBudgetLow(t *testing.T) {
	var probeHits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			atomic.AddInt32(&probeHits, 1)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Server", "nginx")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 10) // 9 left - 7 probe cost < 5 reserve
	s, err := Discover(context.Background(), eng, []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	assert.Zero(t, atomic.LoadInt32(&probeHits))
	assert.Equal(t, "nginx", s.Signals[u.Host].Headers["Server"], "passive signals still captured")
}

func TestDiscover_HTMLHeadersBeatAssetHeaders(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`var a=1;`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Server", "nginx")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	// The JS asset is fetched first; the HTML page's Server must still win.
	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/app.js", srv.URL + "/"}, "")
	require.NoError(t, err)
	assert.Equal(t, "nginx", s.Signals[hostOf(t, srv.URL)].Headers["Server"])
}

// TestAddUniqueSub_MixedIntegrityKeepsWorse pins SRI-M2: when the same
// URL+Kind appears both with and without an integrity attribute, the deduped
// entry must be the unprotected one, so a mixed duplicate still reports (the
// dedup must not hide a vulnerable occurrence behind a protected one).
func TestAddUniqueSub_MixedIntegrityKeepsWorse(t *testing.T) {
	cases := [][]bool{{true, false}, {false, true}}
	for _, order := range cases {
		var l []Subresource
		for _, hasInt := range order {
			l = addUniqueSub(l, Subresource{URL: "https://cdn/x.js", Kind: "script", HasIntegrity: hasInt})
		}
		if len(l) != 1 {
			t.Fatalf("order %v: want 1 deduped entry, got %d", order, len(l))
		}
		if l[0].HasIntegrity {
			t.Errorf("order %v: a duplicate lacking integrity must downgrade the entry to unprotected", order)
		}
	}
}

// TestDiscover_CapturesAllCookieNames pins the fix for the Set-Cookie newline-join
// regression: when a host sets several cookies on one response (engine flattens
// them with "\n"), recon must harvest EVERY cookie name, not just the first — the
// cookie names feed tech-fingerprint signatures, so dropping later cookies
// (e.g. JSESSIONID behind a session cookie) silently misses a tech profile.
func TestDiscover_CapturesAllCookieNames(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "a"})
		http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "b"})
		http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: "c"})
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	sig := s.Signals[hostOf(t, srv.URL)]
	assert.Contains(t, sig.Cookies, "sid")
	assert.Contains(t, sig.Cookies, "csrftoken")
	assert.Contains(t, sig.Cookies, "JSESSIONID", "a cookie after the first must still be harvested")
}

// A spec's per-operation (and path-level) QUERY parameters are the only place
// those names are known when no link or bundle carries them, so they are folded
// into the endpoint's query string — which is what feeds the injection sweep.
// Non-query parameters (path/header/cookie) must NOT be mined.
func TestDiscover_MinesOpenAPIQueryParameters(t *testing.T) {
	srv := site(t, `<html></html>`, ``)
	spec := filepath.Join(t.TempDir(), "spec.yaml")
	require.NoError(t, os.WriteFile(spec, []byte(`openapi: 3.0.0
paths:
  /v1/search:
    get:
      parameters:
        - {name: q, in: query}
        - {name: limit, in: query}
        - {name: X-Trace, in: header}
        - {name: id, in: path}
  /v1/items/{id}:
    parameters:
      - {name: expand, in: query}
    get: {}
  /v1/ping:
    get: {}
`), 0o600))
	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, spec)
	require.NoError(t, err)
	assert.Contains(t, s.Endpoints, "/v1/search?limit=&q=", "declared query params are mined, sorted, and omit non-query params")
	assert.Contains(t, s.Endpoints, "/v1/items/{id}?expand=", "path-level parameters apply to the operations below")
	assert.Contains(t, s.Endpoints, "/v1/ping", "a path with no query params stays a bare path")
}
