package browserrecon

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
)

func harvestPolicy() *policy.Engine {
	return policy.New(config.Scope{InScope: []string{"app.example.com", "app.example.com/*"}}, config.PolicyConfig{BlockedPaths: []string{"/logout"}})
}

func TestHarvest_SurfacesRuntimeXHREndpoints(t *testing.T) {
	b := NewFakeBrowser(map[string]FakePage{
		"https://app.example.com/": {Requests: []Request{
			{Method: "GET", URL: "https://app.example.com/api/x?id=1", ResourceType: "Fetch"},
			{Method: "GET", URL: "https://app.example.com/logo.png", ResourceType: "Image"},
			{Method: "GET", URL: "https://evil.example.com/api/y", ResourceType: "XHR"},
		}},
	})
	s, err := Harvest(context.Background(), b, []string{"https://app.example.com/"}, harvestPolicy(), 1)
	require.NoError(t, err)
	require.Equal(t, []string{"/api/x?id=1"}, s.Endpoints)
}

func TestHarvest_FollowsSameOriginLinksBounded(t *testing.T) {
	b := NewFakeBrowser(map[string]FakePage{
		"https://app.example.com/": {LinkList: []string{"https://app.example.com/a", "https://evil.example.com/z", "https://app.example.com/logout", "https://app.example.com/search?q=1#frag", "https://app.example.com/app.css"}},
		"https://app.example.com/a": {LinkList: []string{"https://app.example.com/b"},
			Requests: []Request{{Method: "GET", URL: "https://app.example.com/api/a", ResourceType: "XHR"}}},
		"https://app.example.com/b": {Requests: []Request{{Method: "GET", URL: "https://app.example.com/api/b", ResourceType: "XHR"}}},
	})
	s, err := Harvest(context.Background(), b, []string{"https://app.example.com/"}, harvestPolicy(), 1)
	require.NoError(t, err)
	require.Contains(t, s.Endpoints, "/api/a")
	require.NotContains(t, s.Endpoints, "/api/b")
	require.Contains(t, s.Endpoints, "/a")
	require.Contains(t, s.Endpoints, "/search?q=1")
	require.NotContains(t, s.Endpoints, "/b")
	require.NotContains(t, s.Endpoints, "/logout")
	require.NotContains(t, s.Endpoints, "/z")
	require.NotContains(t, s.Endpoints, "/app.css")
	require.NotContains(t, b.Rendered, "https://app.example.com/b")
}

func TestHarvest_HarvestsScriptSecrets(t *testing.T) {
	b := NewFakeBrowser(map[string]FakePage{
		"https://app.example.com/": {ScriptList: []ScriptBody{{URL: "https://app.example.com/app.js", Body: `var k="AKIAIOSFODNN7EXAMPLE"; fetch("/api/s")`}}},
	})
	s, err := Harvest(context.Background(), b, []string{"https://app.example.com/"}, harvestPolicy(), 0)
	require.NoError(t, err)
	require.Len(t, s.FrontendSecrets, 1)
	require.Equal(t, "AKIAIOSFODNN7EXAMPLE", s.FrontendSecrets[0].Value)
	require.Contains(t, s.Endpoints, "/api/s")
}

func TestMergeSurface_Dedups(t *testing.T) {
	st := recon.Surface{Endpoints: []string{"/a", "/b"},
		FrontendSecrets: []recon.SecretCandidate{{Value: "S1", Kind: "k"}},
		Signals:         map[string]recon.HostSignals{"h": {Cookies: []string{"c"}}}}
	br := recon.Surface{Endpoints: []string{"/b", "/c"},
		FrontendSecrets: []recon.SecretCandidate{{Value: "S1", Kind: "k2"}, {Value: "S2", Kind: "k"}},
		Signals:         map[string]recon.HostSignals{"h": {Cookies: []string{"zzz"}}, "h2": {}}}
	m := MergeSurface(st, br)
	require.Equal(t, []string{"/a", "/b", "/c"}, m.Endpoints)
	require.Len(t, m.FrontendSecrets, 2)
	require.Equal(t, []string{"c"}, m.Signals["h"].Cookies)
	require.Contains(t, m.Signals, "h2")
}

// A hash-routed SPA resolves every route link to the same document, so pre-fix
// both #/a and #/b collapsed onto the start URL and the crawl rendered exactly
// ONE page. Each fragment route must be a distinct crawl item (rendered and
// recorded with its fragment); an in-page anchor is not a route.
func TestHarvest_CrawlsFragmentRoutesAsDistinctPages(t *testing.T) {
	b := NewFakeBrowser(map[string]FakePage{
		"https://app.example.com/": {LinkList: []string{
			"https://app.example.com/#/a",
			"https://app.example.com/#/b",
			"https://app.example.com/#top",
		}},
		"https://app.example.com/#/a": {Requests: []Request{{Method: "GET", URL: "https://app.example.com/api/a", ResourceType: "XHR"}}},
		"https://app.example.com/#/b": {Requests: []Request{{Method: "GET", URL: "https://app.example.com/api/b", ResourceType: "Fetch"}}},
	})
	s, err := Harvest(context.Background(), b, []string{"https://app.example.com/"}, harvestPolicy(), 1)
	require.NoError(t, err)

	// Both routes rendered as distinct pages, proven by the XHR each fired.
	require.Contains(t, b.Rendered, "https://app.example.com/#/a")
	require.Contains(t, b.Rendered, "https://app.example.com/#/b")
	require.Contains(t, s.Endpoints, "/api/a")
	require.Contains(t, s.Endpoints, "/api/b")
	// Each route is surfaced WITH its fragment.
	require.Contains(t, s.Endpoints, "/#/a")
	require.Contains(t, s.Endpoints, "/#/b")
	// An in-page anchor is not a route: no fragment endpoint, no extra render.
	require.NotContains(t, s.Endpoints, "/#top")
	require.NotContains(t, b.Rendered, "https://app.example.com/#top")
}

// A route observed with its own query keeps both in the recorded endpoint, in
// the canonical path[?query]#route form: it must stay a resolvable relative
// reference so downstream url.Parse/ResolveReference and query-param extraction
// keep working.
func TestHarvest_FragmentRouteEndpointStaysResolvable(t *testing.T) {
	b := NewFakeBrowser(map[string]FakePage{
		"https://app.example.com/":                  {LinkList: []string{"https://app.example.com/app#/search?q=cat"}},
		"https://app.example.com/app#/search?q=cat": {},
	})
	s, err := Harvest(context.Background(), b, []string{"https://app.example.com/"}, harvestPolicy(), 1)
	require.NoError(t, err)
	require.Contains(t, b.Rendered, "https://app.example.com/app#/search?q=cat")
	require.Contains(t, s.Endpoints, "/app#/search?q=cat")

	base, err := url.Parse("https://app.example.com/")
	require.NoError(t, err)
	ep, err := url.Parse("/app#/search?q=cat")
	require.NoError(t, err)
	abs := base.ResolveReference(ep)
	require.Equal(t, "https://app.example.com/app#/search?q=cat", abs.String())
	require.Equal(t, "/search?q=cat", abs.Fragment, "the route (and its query) survives resolution")
}

// A link farm must not be able to spend the page budget on fragment variants of
// one document: at most maxFragmentRoutesPerPage routes are recorded/rendered
// per page, and links past the cap fall back to the fragment-less document.
func TestHarvest_CapsFragmentRoutesPerPage(t *testing.T) {
	const over = 2
	links := make([]string, 0, maxFragmentRoutesPerPage+over)
	pages := map[string]FakePage{}
	for i := 1; i <= maxFragmentRoutesPerPage+over; i++ {
		route := fmt.Sprintf("https://app.example.com/#/r%d", i)
		links = append(links, route)
		pages[route] = FakePage{}
	}
	pages["https://app.example.com/"] = FakePage{LinkList: links}
	b := NewFakeBrowser(pages)

	s, err := Harvest(context.Background(), b, []string{"https://app.example.com/"}, harvestPolicy(), 1)
	require.NoError(t, err)

	routes := 0
	for _, e := range s.Endpoints {
		if strings.HasPrefix(e, "/#/r") {
			routes++
		}
	}
	require.Equal(t, maxFragmentRoutesPerPage, routes, "fragment routes per page are capped")
	require.Contains(t, b.Rendered, "https://app.example.com/#/r1")
	require.Contains(t, b.Rendered, fmt.Sprintf("https://app.example.com/#/r%d", maxFragmentRoutesPerPage))
	require.NotContains(t, b.Rendered, fmt.Sprintf("https://app.example.com/#/r%d", maxFragmentRoutesPerPage+1),
		"routes past the cap are not rendered")
	require.Len(t, b.Rendered, maxFragmentRoutesPerPage+1, "the start page plus exactly the capped routes")
}
