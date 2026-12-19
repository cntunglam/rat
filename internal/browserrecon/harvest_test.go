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

// A hash-routed SPA resolves every route link to the same document, so each
// fragment route has to be a distinct crawl item — rendered and recorded with its
// fragment — or the whole app collapses onto the start URL. An in-page anchor is
// not a route.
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

// A route's percent-encoding is preserved in the crawl URL and the recorded
// endpoint. Decoding the fragment on the way out would turn "q=a%26b%3Dc" into a
// second, invented parameter and "pct=100%25" into a string url.Parse rejects,
// which drops the route from the crawl entirely.
func TestHarvest_KeepsFragmentPercentEncoding(t *testing.T) {
	b := NewFakeBrowser(map[string]FakePage{
		"https://app.example.com/": {LinkList: []string{
			"https://app.example.com/#/search?q=a%26b%3Dc",
			"https://app.example.com/#/off?pct=100%25",
		}},
		"https://app.example.com/#/search?q=a%26b%3Dc": {},
		"https://app.example.com/#/off?pct=100%25":     {},
	})
	s, err := Harvest(context.Background(), b, []string{"https://app.example.com/"}, harvestPolicy(), 1)
	require.NoError(t, err)

	require.Contains(t, s.Endpoints, "/#/search?q=a%26b%3Dc")
	require.Contains(t, s.Endpoints, "/#/off?pct=100%25")
	require.Contains(t, b.Rendered, "https://app.example.com/#/search?q=a%26b%3Dc")
	require.Contains(t, b.Rendered, "https://app.example.com/#/off?pct=100%25")

	// Both endpoints still parse, and the escaped characters stay inside the one
	// parameter the app reads.
	escaped, err := url.Parse("/#/search?q=a%26b%3Dc")
	require.NoError(t, err)
	route, err := url.Parse(escaped.EscapedFragment())
	require.NoError(t, err)
	require.Equal(t, []string{"a&b=c"}, route.Query()["q"])
	require.NotContains(t, route.Query(), "b=c", "an escaped & must not invent a parameter")

	pct, err := url.Parse("/#/off?pct=100%25")
	require.NoError(t, err)
	pctRoute, err := url.Parse(pct.EscapedFragment())
	require.NoError(t, err, "an escaped % must keep the endpoint parseable")
	require.Equal(t, []string{"100%"}, pctRoute.Query()["pct"])
}

// A bare "#/" (or "#!/") fragment is the document itself, so it is not a route:
// rendering it again would spend a page slot and a fragment slot on a duplicate
// of the start URL.
func TestHarvest_RootFragmentIsNotARoute(t *testing.T) {
	b := NewFakeBrowser(map[string]FakePage{
		"https://app.example.com/": {LinkList: []string{
			"https://app.example.com/#/",
			"https://app.example.com/#!/",
			"https://app.example.com/#/real",
		}},
		"https://app.example.com/#/real": {},
	})
	s, err := Harvest(context.Background(), b, []string{"https://app.example.com/"}, harvestPolicy(), 1)
	require.NoError(t, err)
	require.Equal(t, []string{"https://app.example.com/", "https://app.example.com/#/real"}, b.Rendered)
	require.NotContains(t, s.Endpoints, "/#/")
}

// Only routes the crawl has not already seen count toward the per-page cap, so a
// page that repeats one route link ten times still renders and records its other
// routes.
func TestHarvest_FragmentCapCountsOnlyNewRoutes(t *testing.T) {
	links := make([]string, 0, maxFragmentRoutesPerPage+1)
	for i := 0; i < maxFragmentRoutesPerPage; i++ {
		links = append(links, "https://app.example.com/#/home")
	}
	links = append(links, "https://app.example.com/#/search?q=x")
	b := NewFakeBrowser(map[string]FakePage{
		"https://app.example.com/":             {LinkList: links},
		"https://app.example.com/#/home":       {},
		"https://app.example.com/#/search?q=x": {},
	})
	s, err := Harvest(context.Background(), b, []string{"https://app.example.com/"}, harvestPolicy(), 1)
	require.NoError(t, err)
	require.Equal(t, []string{
		"https://app.example.com/",
		"https://app.example.com/#/home",
		"https://app.example.com/#/search?q=x",
	}, b.Rendered, "duplicate links to one route must not use up the page's fragment slots")
	require.Contains(t, s.Endpoints, "/#/search?q=x")
}

// A link farm must not be able to spend the page budget on fragment variants of
// one document: at most maxFragmentRoutesPerPage routes per page are rendered.
// Every recognized route is still recorded as an endpoint, so a route the crawl
// cannot afford to render remains visible surface.
func TestHarvest_CapsFragmentRoutesPerPage(t *testing.T) {
	const over = 2
	total := maxFragmentRoutesPerPage + over
	links := make([]string, 0, total)
	pages := map[string]FakePage{}
	for i := 1; i <= total; i++ {
		route := fmt.Sprintf("https://app.example.com/#/r%d", i)
		links = append(links, route)
		pages[route] = FakePage{}
	}
	pages["https://app.example.com/"] = FakePage{LinkList: links}
	b := NewFakeBrowser(pages)

	s, err := Harvest(context.Background(), b, []string{"https://app.example.com/"}, harvestPolicy(), 1)
	require.NoError(t, err)

	require.Len(t, b.Rendered, maxFragmentRoutesPerPage+1, "the start page plus exactly the capped routes")
	require.Contains(t, b.Rendered, "https://app.example.com/#/r1")
	require.Contains(t, b.Rendered, fmt.Sprintf("https://app.example.com/#/r%d", maxFragmentRoutesPerPage))
	require.NotContains(t, b.Rendered, fmt.Sprintf("https://app.example.com/#/r%d", total),
		"routes past the cap are not rendered")

	routes := 0
	for _, e := range s.Endpoints {
		if strings.HasPrefix(e, "/#/r") {
			routes++
		}
	}
	require.Equal(t, total, routes, "every recognized route is recorded, capped or not")
	require.Contains(t, s.Endpoints, fmt.Sprintf("/#/r%d", total))
}
