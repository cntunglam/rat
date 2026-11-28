package browserrecon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/lamcao/aipentest/internal/recon"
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
