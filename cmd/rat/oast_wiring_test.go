package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/cntunglam/rat/internal/workspace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the PR-3 wiring row: with oast.server_url configured
// (against a fake interactsh on httptest) the discover-phase builder produces a
// non-nil collaborator client and the promoted ssrf/command-injection/xxe
// proposals appear in the plan; without oast the client is nil, ZERO such
// proposals are made, and the tools refuse fail-closed (the tool-level
// fail-closed rows live in internal/agent/oast_tools_test.go).

// fakeInteractshRegister is the minimal register endpoint of the interactsh
// wire protocol (echoes the client-generated correlation-id/secret-key).
func fakeInteractshRegister(t *testing.T, hits *int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/register" {
			http.NotFound(w, r)
			return
		}
		*hits++
		body, _ := io.ReadAll(r.Body)
		var req struct {
			SecretKey     string `json:"secret-key"`
			CorrelationID string `json:"correlation-id"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad registration", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": true, "correlation-id": req.CorrelationID, "secret-key": req.SecretKey,
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestBuildOAST_ConfiguredRegistersClient(t *testing.T) {
	out := swapStderr(t)
	var hits int
	srv := fakeInteractshRegister(t, &hits)
	cfg := &config.Engagement{OAST: config.OASTConfig{
		ServerURL: srv.URL, PollInterval: 10 * time.Millisecond, Wait: 50 * time.Millisecond,
	}}
	col := buildOAST(context.Background(), cfg, nil)
	require.NotNil(t, col, "a reachable fake interactsh must produce a registered client")
	assert.Equal(t, 1, hits, "exactly one registration")
	assert.Equal(t, srv.URL, col.ServerURL())
	assert.Empty(t, out.String(), "a successful registration prints no note")
}

func TestBuildOAST_UnconfiguredIsNil(t *testing.T) {
	out := swapStderr(t)
	var hits int
	srv := fakeInteractshRegister(t, &hits)
	_ = srv
	col := buildOAST(context.Background(), &config.Engagement{}, nil)
	assert.Nil(t, col)
	assert.Equal(t, 0, hits, "an unconfigured collaborator never registers")
	assert.Empty(t, out.String())
}

func TestBuildOAST_TokenEnvMissingFailsClosed(t *testing.T) {
	out := swapStderr(t)
	var hits int
	srv := fakeInteractshRegister(t, &hits)
	cfg := &config.Engagement{OAST: config.OASTConfig{ServerURL: srv.URL, APITokenEnv: "RAT_OAST_TOKEN_ABSENT_XYZ"}}
	col := buildOAST(context.Background(), cfg, nil)
	assert.Nil(t, col, "a named-but-unset token env var must fail closed")
	assert.Equal(t, 0, hits, "no registration is attempted without the token")
	assert.Contains(t, out.String(), "RAT_OAST_TOKEN_ABSENT_XYZ")
	assert.Contains(t, out.String(), "disabled")
}

func TestBuildOAST_RegistrationFailureFailsClosed(t *testing.T) {
	out := swapStderr(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	cfg := &config.Engagement{OAST: config.OASTConfig{ServerURL: srv.URL}}
	col := buildOAST(context.Background(), cfg, nil)
	assert.Nil(t, col, "a failed registration must fail closed")
	assert.Contains(t, out.String(), "registration failed")
}

func TestOastProposals_ScopeFilteredAndGated(t *testing.T) {
	surface := recon.Surface{Endpoints: []string{
		"https://app.test/fetch?url=x",
		"https://evil.test/fetch?url=x", // out of scope: never proposed
		"/diag?cmd=ls",                  // relative: resolved against the target
		"/img?src=y",                    // relative: a second URL-ish param
	}}
	pol := policy.New(config.Scope{InScope: []string{"app.test"}}, config.PolicyConfig{})
	targets := []string{"https://app.test"}

	items := oastProposals(surface, targets, pol, true)
	classes := map[string]int{}
	for _, it := range items {
		classes[it.Class]++
		assert.Equal(t, plan.StatusProposed, it.Status)
		assert.NotEmpty(t, it.ID)
		assert.NotContains(t, it.Target, "evil.test", "out-of-scope endpoints are never proposed")
		if it.Class == "xxe" {
			assert.True(t, it.Mutating)
		} else {
			assert.False(t, it.Mutating, "GET ssrf/command-injection items are read class")
		}
	}
	assert.GreaterOrEqual(t, classes["ssrf"], 2, "the url= params (absolute + resolved) promote")
	assert.GreaterOrEqual(t, classes["command-injection"], 1, "the cmd= param promotes")

	// Disabled: zero proposals (the candidates stay concern-only).
	assert.Nil(t, oastProposals(surface, targets, pol, false))
}

// The end-to-end discover wiring: with oast configured the merged plan carries
// the promoted items; without it the plan carries none of the three classes.
func TestDiscover_ProposesOASTItemsOnlyWhenConfigured(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>` +
			`<a href="/fetch?url=http://example.com">fetch</a>` +
			`<a href="/diag?cmd=ls">diag</a>` +
			`<a href="/data.xml">xml</a>` +
			`</body></html>`))
	}))
	defer app.Close()

	oastClasses := map[string]bool{"ssrf": true, "command-injection": true, "xxe": true}

	t.Run("configured", func(t *testing.T) {
		var hits int
		col := fakeInteractshRegister(t, &hits)
		w, err := workspace.Create(t.TempDir(), "d")
		require.NoError(t, err)
		cfg := testCfg(app.URL, t.TempDir())
		cfg.InjectionConcerns = false
		cfg.OAST = config.OASTConfig{ServerURL: col.URL, PollInterval: 10 * time.Millisecond, Wait: 50 * time.Millisecond}

		fake := llm.NewFake(llm.Response{Text: "discovery done"})
		require.NoError(t, runDiscover(context.Background(), w, cfg, fake))
		assert.GreaterOrEqual(t, hits, 1, "discover must register the collaborator")

		items, err := w.LoadPlan()
		require.NoError(t, err)
		byClass := map[string][]plan.Item{}
		for _, it := range items {
			if oastClasses[plan.CanonClass(it.Class)] {
				byClass[plan.CanonClass(it.Class)] = append(byClass[plan.CanonClass(it.Class)], it)
			}
		}
		require.NotEmpty(t, byClass["ssrf"], "the url= endpoint must promote to an ssrf item")
		ssrf := byClass["ssrf"][0]
		assert.Equal(t, "url", ssrf.Param)
		assert.False(t, ssrf.Mutating)
		assert.True(t, plan.AutoApprovable(ssrf), "a GET ssrf item is --all-safe-approvable")

		require.NotEmpty(t, byClass["command-injection"])
		cmdi := byClass["command-injection"][0]
		assert.Equal(t, "cmd", cmdi.Param)
		assert.True(t, plan.AutoApprovable(cmdi))

		require.NotEmpty(t, byClass["xxe"], "the .xml endpoint must promote to an xxe item")
		xxe := byClass["xxe"][0]
		assert.True(t, xxe.Mutating, "an xxe item is always mutating")
		assert.False(t, plan.AutoApprovable(xxe), "an xxe item is never auto-approvable")
	})

	t.Run("not configured", func(t *testing.T) {
		w, err := workspace.Create(t.TempDir(), "d")
		require.NoError(t, err)
		cfg := testCfg(app.URL, t.TempDir())
		cfg.InjectionConcerns = false

		fake := llm.NewFake(llm.Response{Text: "discovery done"})
		require.NoError(t, runDiscover(context.Background(), w, cfg, fake))

		items, err := w.LoadPlan()
		require.NoError(t, err)
		for _, it := range items {
			assert.False(t, oastClasses[plan.CanonClass(it.Class)],
				"without a collaborator no ssrf/command-injection/xxe item may be proposed, got %s", it.Class)
		}
	})
}
