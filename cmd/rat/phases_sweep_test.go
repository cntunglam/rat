package main

// Tests for PR-5: the deterministic, risk-ranked injection sweep. Every test is
// hermetic (httptest / fakes only) and pins one row of the sweep's test plan:
// E1 candidate mining, E2 ranking order, E3 budget reservation, E4 per-class
// cap, E5 the authenticated variant, E6 class gating, E7 the coverage line.

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cntunglam/rat/internal/browserrecon"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/oast"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/cntunglam/rat/internal/report"
	"github.com/cntunglam/rat/internal/verifier"
	"github.com/cntunglam/rat/internal/workspace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sweepTestPolicy scopes exactly one host, like the rest of the phase tests.
func sweepTestPolicy(host string) *policy.Engine {
	return policy.New(config.Scope{InScope: []string{host}}, config.PolicyConfig{})
}

// sweepParams lists a candidate list's (target, param) pairs in order, so a test
// can assert the exact ranking.
func sweepParams(cands []sweepCandidate) []string {
	out := make([]string, 0, len(cands))
	for _, c := range cands {
		out = append(out, c.Param+"@"+c.Target)
	}
	return out
}

// sweepClasses lists an item list's distinct classes in first-seen order.
func sweepClasses(items []plan.Item) []string {
	seen := map[string]bool{}
	var out []string
	for _, it := range items {
		if !seen[it.Class] {
			seen[it.Class] = true
			out = append(out, it.Class)
		}
	}
	return out
}

// E1: candidate mining takes EVERY query parameter of the captured endpoints
// (which is how the OpenAPI-spec-declared query params and the JS-mined literals
// arrive), and EVERY field of a captured GET form — not just its first — deduped
// by (endpoint, param).
// POST-form fields are excluded: they can only be injected mutably.
func TestSweepCandidates_MinesEveryEndpointParamAndEveryFormField(t *testing.T) {
	const host = "app.example.com"
	pol := sweepTestPolicy(host)
	surface := recon.Surface{Endpoints: []string{
		"/api/users?id=1&sort=asc",      // two query params on one endpoint
		"/rest/products/search?q=apple", // a JS/OpenAPI-mined style endpoint
		"/no-params",                    // no query: nothing to inject into
		"/#/search?q=",                  // a hash route: its query lives in the fragment
		"/api/users?id=1&sort=asc",      // duplicate: must dedupe
	}}
	forms := []browserrecon.Form{
		// A multi-field GET form: every field is a candidate, not just the first.
		{PageURL: "http://app.example.com/search", Action: "http://app.example.com/search", Method: "get",
			Fields: []string{"term", "category", "page"}},
		// A POST form: its fields can only be reached with a mutating request, so
		// the read-class sweep must not propose them.
		{PageURL: "http://app.example.com/comment", Action: "http://app.example.com/comment", Method: "POST",
			Fields: []string{"body"}},
	}

	got := sweepParams(sweepCandidates(surface, forms, []string{"http://app.example.com"}, "alice", pol))

	assert.ElementsMatch(t, []string{
		"id@http://app.example.com/api/users?id=1&sort=asc",
		"sort@http://app.example.com/api/users?id=1&sort=asc",
		"q@http://app.example.com/rest/products/search?q=apple",
		"category@http://app.example.com/search",
		"page@http://app.example.com/search",
		"term@http://app.example.com/search",
	}, got, "all endpoint params and ALL GET-form fields, deduped, no POST fields")
	assert.Len(t, got, 6, "the duplicate endpoint and the POST form contribute nothing")
}

// E1 (out-of-scope half): a candidate whose target is out of scope is never
// mined — the sweep must not spend budget on an off-scope host.
func TestSweepCandidates_DropsOutOfScopeTargets(t *testing.T) {
	pol := sweepTestPolicy("app.example.com")
	surface := recon.Surface{Endpoints: []string{"/api/users?id=1"}}
	forms := []browserrecon.Form{{Action: "http://evil.example.org/x", Method: "GET", Fields: []string{"q"}}}

	got := sweepCandidates(surface, forms, []string{"http://app.example.com"}, "alice", pol)
	require.Len(t, got, 1)
	assert.Equal(t, "http://app.example.com/api/users?id=1", got[0].Target)
}

// E2: risk ranking puts injection-signal parameters and admin/auth path shapes
// first, and the order is deterministic — a stable sort with an explicit
// (score, target, param) tiebreak, never map iteration order.
func TestSweepCandidates_RanksSignalsFirstDeterministically(t *testing.T) {
	const host = "app.example.com"
	pol := sweepTestPolicy(host)
	endpoints := []string{
		"/misc?note=hi",        // no signal at all
		"/admin/users?plain=1", // auth-ish path shape
		"/search?q=x",          // injection-signal param
		"/api/users?id=1",      // injection-signal param
		"/api/fetch?url=x",     // injection-signal param, sorts first on the tiebreak
	}

	// Built once forwards, once reversed: a stable, totally-ordered sort must give
	// byte-identical output for both.
	forward := sweepParams(sweepCandidates(recon.Surface{Endpoints: endpoints}, nil, []string{"http://" + host}, "", pol))
	reversed := append([]string(nil), endpoints...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	backward := sweepParams(sweepCandidates(recon.Surface{Endpoints: reversed}, nil, []string{"http://" + host}, "", pol))

	assert.Equal(t, []string{
		"url@http://app.example.com/api/fetch?url=x",
		"id@http://app.example.com/api/users?id=1",
		"q@http://app.example.com/search?q=x",
		"plain@http://app.example.com/admin/users?plain=1",
		"note@http://app.example.com/misc?note=hi",
	}, forward, "signal params first, then the auth-shaped path, then the signal-free param")
	assert.Equal(t, forward, backward, "the order must not depend on the captured endpoint order")

	// The scores are the documented weights, and the reasons are recorded.
	cands := sweepCandidates(recon.Surface{Endpoints: endpoints}, nil, []string{"http://" + host}, "", pol)
	byParam := map[string]sweepCandidate{}
	for _, c := range cands {
		byParam[c.Param] = c
	}
	assert.Equal(t, sweepScoreParamSignal, byParam["q"].Score)
	assert.Contains(t, byParam["q"].Signals, "param=q")
	assert.Equal(t, sweepScorePathAuth, byParam["plain"].Score)
	assert.Contains(t, byParam["plain"].Signals, "auth-path=admin")
	assert.Zero(t, byParam["note"].Score)
	assert.Empty(t, byParam["note"].Signals)
}

// E2 (401 variant): an endpoint the crawl observed answering 401 anonymously
// ranks above an equally-signalled one that did not.
func TestSweepCandidates_AuthGatedEndpointOutranksPlain(t *testing.T) {
	const host = "app.example.com"
	pol := sweepTestPolicy(host)
	surface := recon.Surface{
		Endpoints:    []string{"/a/x?id=1", "/b/x?id=1"},
		AuthRequired: []string{"http://app.example.com/b/x?id=1"},
	}
	cands := sweepCandidates(surface, nil, []string{"http://" + host}, "alice", pol)
	require.Len(t, cands, 2)
	assert.Equal(t, "http://app.example.com/b/x?id=1", cands[0].Target,
		"the 401-observed endpoint ranks first and keeps its absolute form")
	assert.Contains(t, cands[0].Signals, "observed-401-anonymously")
	assert.Equal(t, sweepScoreParamSignal+sweepScoreAuthGated, cands[0].Score)
	assert.Equal(t, "alice", cands[0].AccountID)
	assert.Equal(t, "http://app.example.com/a/x?id=1", cands[1].Target)
	assert.Empty(t, cands[1].AccountID, "the non-401 endpoint keeps the anonymous identity")
}

// E3: the sweep reserves at most 40% of the remaining budget with exact integer
// math, and no remaining budget yields zero proposals and no error.
func TestInjectionSweep_BudgetReservationMath(t *testing.T) {
	// 900 total, 300 used => 600 remaining => a 240-request reservation.
	assert.Equal(t, 240, plan.SweepBudgetRequests(900-300))

	for _, tc := range []struct{ remaining, want int }{
		{0, 0}, {1, 0}, {2, 0}, {4, 1}, {5, 2}, {10, 4}, {600, 240},
	} {
		assert.Equal(t, tc.want, plan.SweepBudgetRequests(tc.remaining), "remaining=%d", tc.remaining)
	}
	assert.Zero(t, plan.SweepBudgetRequests(-5), "a negative remainder reserves nothing")

	cands := sweepCandidates(recon.Surface{Endpoints: []string{
		"/api/users?id=1", "/api/fetch?url=x", "/search?q=x",
	}}, nil, []string{"http://app.example.com"}, "", sweepTestPolicy("app.example.com"))
	require.Len(t, cands, 3)

	// Zero remaining: no proposals, no error, and the coverage record still says
	// how many candidates existed (so the report can state the miss).
	items, cov := injectionSweepProposals(cands, 0, false)
	assert.Empty(t, items, "no budget => no proposals")
	assert.Equal(t, 3, cov.Candidates)

	// A 240-request reservation fits items whose estimated costs sum to <= 240.
	items, cov = injectionSweepProposals(cands, 600, false)
	require.NotEmpty(t, items)
	assert.Equal(t, 3, cov.Candidates)
	spent := 0
	for _, it := range items {
		spent += sweepClassCostRequests[it.Class]
	}
	perCandidate := 0
	for _, class := range sweepReadClasses {
		perCandidate += sweepClassCostRequests[class]
	}
	assert.Equal(t, 3*perCandidate, spent, "three candidates fit: the estimate is exact arithmetic")
	assert.LessOrEqual(t, spent, 240, "the proposal list never exceeds the 40%% reservation")

	// A tighter budget stops partway: still bounded, and fewer items than the
	// three candidates could take.
	tight, tightCov := injectionSweepProposals(cands, 100 /* => 40 */, false)
	require.NotEmpty(t, tight)
	assert.Equal(t, 3, tightCov.Candidates)
	tightSpent := 0
	for _, it := range tight {
		tightSpent += sweepClassCostRequests[it.Class]
	}
	assert.LessOrEqual(t, tightSpent, 40, "never more than 40%% of the remaining budget")
	assert.Less(t, len(tight), len(items), "a smaller budget proposes fewer items")
}

// E4: one class may be proposed against at most 20 endpoints however large the
// surface is; the candidates beyond the cap are counted as skipped.
func TestInjectionSweep_PerClassCap(t *testing.T) {
	var endpoints []string
	for i := 0; i < 50; i++ {
		endpoints = append(endpoints, fmt.Sprintf("/api/item/%d?id=%d", i, i))
	}
	cands := sweepCandidates(recon.Surface{Endpoints: endpoints}, nil, []string{"http://app.example.com"}, "", sweepTestPolicy("app.example.com"))
	require.Len(t, cands, 50)

	// A generous budget, so the per-class cap (not the budget) is the binding limit.
	items, cov := injectionSweepProposals(cands, 20000, false)
	require.NotEmpty(t, items)

	perClass := map[string]int{}
	params := map[string]bool{}
	for _, it := range items {
		perClass[it.Class]++
		params[sweepParamKey(it)] = true
	}
	for _, class := range sweepReadClasses {
		assert.LessOrEqual(t, perClass[class], sweepMaxPerClass, "class %s exceeds the per-class cap", class)
		assert.Equal(t, sweepMaxPerClass, perClass[class], "class %s should fill its cap", class)
	}
	assert.Len(t, params, sweepMaxPerClass, "only the top-ranked endpoints are proposed")

	// The skipped candidates are what the coverage line reports.
	assert.Equal(t, 50, cov.Candidates)
	line := report.SweepCoverage{Candidates: cov.Candidates, Exercised: len(params)}.Line()
	assert.Contains(t, line, "20 of 50 candidate params exercised")
	assert.Contains(t, line, "30 skipped")
}

// E5: an endpoint observed answering 401 anonymously gets the primary account;
// every other candidate stays anonymous. Proven end-to-end through the floor:
// the same endpoint yields a verified finding only under the planned identity.
func TestSweepCandidates_AuthenticatedVariantFor401Endpoints(t *testing.T) {
	const host = "app.example.com"
	pol := sweepTestPolicy(host)
	surface := recon.Surface{
		Endpoints:    []string{"/admin/users?id=1", "/public/search?q=x"},
		AuthRequired: []string{"http://app.example.com/admin/users?id=1"},
	}

	cands := sweepCandidates(surface, nil, []string{"http://" + host}, "alice", pol)
	require.Len(t, cands, 2)
	byParam := map[string]sweepCandidate{}
	for _, c := range cands {
		byParam[c.Param] = c
	}
	assert.Equal(t, "alice", byParam["id"].AccountID, "a 401-observed endpoint is planned as the primary account")
	assert.Empty(t, byParam["q"].AccountID, "a non-401 endpoint stays anonymous")

	items, _ := injectionSweepProposals(cands, 2000, false)
	var authed, anon int
	for _, it := range items {
		if it.Param == "id" {
			authed++
			assert.Equal(t, "alice", it.AccountID, "every item for the 401 endpoint carries the account")
		} else {
			anon++
			assert.Empty(t, it.AccountID)
		}
	}
	assert.Positive(t, authed)
	assert.Positive(t, anon)
}

// E5 (floor half): the authenticated variant is what makes the finding reachable.
func TestRunInjectionSweep_AuthenticatedVariantReachesTheFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-a" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		// Reflecting the parameter unescaped is a genuine reflected-XSS sink.
		_, _ = fmt.Fprintf(w, "<html><body>%s</body></html>", r.URL.Query().Get("q"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	pol := sweepTestPolicy(u.Hostname())
	eng := httpengine.New([]config.Account{{ID: "alice", BearerToken: "tok-a"}}, pol, 1000)
	target := srv.URL + "/admin/users?q=1"

	run := func(accountID string) (*finding.Store, report.SweepCoverage) {
		store := finding.NewStore()
		cov := report.SweepCoverage{Candidates: 1}
		runInjectionSweep(context.Background(), []plan.Item{{
			ID: "s1", Class: "reflected-xss", Target: target, Param: "q", AccountID: accountID,
			Status: plan.StatusApproved,
		}}, eng, nil, store, &cov)
		return store, cov
	}

	authed, cov := run("alice")
	list := authed.List()
	require.Len(t, list, 1, "the 401-observed endpoint proves the XSS for the primary account")
	assert.Equal(t, "reflected-xss", list[0].Class)
	assert.Equal(t, 1, cov.Exercised)

	anon, _ := run("")
	assert.Empty(t, anon.List(), "the anonymous variant bounces off the 401: no proof, no false positive")
}

// E6: the sweep proposes read classes only, adds ssrf/command-injection ONLY
// when the OAST collaborator is configured, and never makes anything new
// auto-approvable mutating.
func TestInjectionSweep_ClassGating(t *testing.T) {
	cands := sweepCandidates(recon.Surface{Endpoints: []string{"/api/users?id=1"}}, nil,
		[]string{"http://app.example.com"}, "", sweepTestPolicy("app.example.com"))
	require.Len(t, cands, 1)

	withoutOast, _ := injectionSweepProposals(cands, 2000, false)
	assert.ElementsMatch(t, sweepReadClasses, sweepClasses(withoutOast), "without the collaborator: the six read classes only")

	for _, it := range withoutOast {
		assert.False(t, it.Mutating, "%s must be non-mutating", it.Class)
		assert.True(t, plan.AutoApprovable(it), "%s must ride --all-safe exactly as before", it.Class)
		assert.False(t, plan.IsSwitchGated(it.Class), "%s must not be switch-gated", it.Class)
	}

	withOast, _ := injectionSweepProposals(cands, 2000, true)
	classes := sweepClasses(withOast)
	for _, c := range sweepReadClasses {
		assert.Contains(t, classes, c)
	}
	assert.Contains(t, classes, "ssrf", "ssrf is proposed once the collaborator exists")
	assert.Contains(t, classes, "command-injection", "command-injection is proposed once the collaborator exists")
	for _, it := range withOast {
		assert.False(t, it.Mutating)
		assert.True(t, plan.AutoApprovable(it))
	}

	// Never proposed by the sweep, and still not auto-approvable.
	for _, forbidden := range []string{"sql-injection-time", "stored-xss", "xxe"} {
		assert.NotContains(t, classes, forbidden)
		assert.False(t, plan.AutoApprovable(plan.Item{Class: forbidden, Mutating: plan.Classify(forbidden, "GET")}),
			"%s must stay non-auto-approvable", forbidden)
	}
}

// E6 (floor half): an ssrf/command-injection item in the plan is skipped when no
// collaborator is configured — the floor never sends a probe it cannot prove.
func TestRunInjectionSweep_SkipsOASTClassesWithoutCollaborator(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	eng := httpengine.New(nil, sweepTestPolicy(u.Hostname()), 100)
	store := finding.NewStore()
	cov := report.SweepCoverage{Candidates: 1}

	runInjectionSweep(context.Background(), []plan.Item{
		{ID: "s1", Class: "ssrf", Target: srv.URL + "/fetch?url=x", Param: "url", Status: plan.StatusApproved},
		{ID: "s2", Class: "command-injection", Target: srv.URL + "/ping?host=x", Param: "host", Status: plan.StatusApproved},
	}, eng, nil /* no collaborator */, store, &cov)

	assert.Zero(t, hits, "no collaborator: no out-of-band probe may be sent")
	assert.Empty(t, store.List())
	assert.Zero(t, cov.Exercised)
}

// E6 (mutating half): the floor never sends a mutating probe, even if a plan
// item of a sweep class claims Mutating.
func TestRunInjectionSweep_NeverRunsMutatingItems(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	eng := httpengine.New(nil, sweepTestPolicy(u.Hostname()), 100)
	store := finding.NewStore()
	cov := report.SweepCoverage{Candidates: 1}

	runInjectionSweep(context.Background(), []plan.Item{
		{ID: "m1", Class: "sql-injection", Target: srv.URL + "/api?id=1", Param: "id", Mutating: true, Status: plan.StatusApproved},
	}, eng, nil, store, &cov)

	assert.Zero(t, hits)
	assert.Zero(t, cov.Exercised)
}

// E3/E7 (floor half): the floor stops at its 40% reservation and reports the
// reach it actually achieved.
func TestRunInjectionSweep_StopsAtBudgetReservation(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>static</body></html>"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	// 4 requests of budget: the reservation is 4*40% = 1, so after the first
	// item's probes the floor must stop.
	eng := httpengine.New(nil, sweepTestPolicy(u.Hostname()), 4)
	store := finding.NewStore()
	cov := report.SweepCoverage{Candidates: 2}

	runInjectionSweep(context.Background(), []plan.Item{
		{ID: "s1", Class: "reflected-xss", Target: srv.URL + "/a?q=1", Param: "q", Status: plan.StatusApproved},
		{ID: "s2", Class: "reflected-xss", Target: srv.URL + "/b?q=1", Param: "q", Status: plan.StatusApproved},
	}, eng, nil, store, &cov)

	assert.Equal(t, 1, cov.Exercised, "only the first candidate fits the reservation")
	assert.LessOrEqual(t, eng.RequestsUsed(), 4, "the engine budget is never exceeded")
	assert.NotZero(t, hits, "the first item's probes actually reached the target")

	line := cov.Line()
	assert.Contains(t, line, "1 of 2 candidate params exercised")
	assert.Contains(t, line, "1 skipped")
}

// E7: the end-to-end floor run prints the coverage line in the report with the
// numbers the run actually achieved.
func TestRunExecute_InjectionSweepCoverageLineInReport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			// The crawl surfaces /search?q=hello; the sink escapes, so no XSS is
			// provable and the numbers below come from coverage alone.
			_, _ = w.Write([]byte(`<html><body><a href="/search?q=hello">search</a></body></html>`))
		case "/search":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, "<html><body>%s</body></html>",
				strings.ReplaceAll(r.URL.Query().Get("q"), "<", "&lt;"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	out := t.TempDir()
	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	cfg := testCfg(srv.URL, out)
	cfg.Scope = config.Scope{InScope: []string{u.Hostname()}}
	cfg.Accounts = nil

	ctx := context.Background()
	require.NoError(t, runDiscover(ctx, w, cfg, llm.NewFake(llm.Response{Text: "done"})))
	require.Equal(t, workspace.PhaseDiscovered, w.State.Phase)

	// The surface offered exactly one candidate parameter, recorded at discover.
	assert.Equal(t, 1, w.State.InjectionSweep.Candidates, "one query param was mined")

	items, err := w.LoadPlan()
	require.NoError(t, err)
	sweepItems := 0
	for _, it := range items {
		if isSweepClass(it.Class) {
			sweepItems++
			assert.True(t, plan.AutoApprovable(it), "%s must ride --all-safe", it.Class)
			assert.False(t, it.Mutating)
		}
	}
	require.NotEmpty(t, sweepItems, "discover must propose the deterministic sweep items")

	require.NoError(t, runApprove(w, true /*allSafe*/, "", "", true /*done*/))

	ran, err := runExecute(ctx, w, cfg, llm.NewFake(llm.Response{Text: "done"}),
		&verifier.FakeVerifier{Plan: []verifier.Decision{{Action: "advance"}}}, &bytes.Buffer{})
	require.NoError(t, err)
	require.True(t, ran)
	require.Equal(t, workspace.PhaseExecuted, w.State.Phase)

	_, err = runVerify(w, true, "", "", 3)
	require.NoError(t, err)
	require.NoError(t, runReport(w, out))

	md, err := os.ReadFile(filepath.Join(out, "report.md"))
	require.NoError(t, err)
	line := report.SweepCoverage{Candidates: w.State.InjectionSweep.Candidates, Exercised: w.State.InjectionSweep.Exercised}.Line()
	require.Contains(t, line, "injection sweep: 1 of 1 candidate params exercised (budget-capped: 0 skipped)",
		"the single candidate param is exercised and nothing is skipped")
	assert.Contains(t, string(md), line, "the report prints the sweep's coverage line")
}

// E2: an observed anonymous 401 dominates every reachable stacking of the weaker
// signals — a param name carrying several signal tokens plus auth/write path
// tokens still cannot outrank it.
func TestSweepCandidates_AuthGatedOutranksStackedSignals(t *testing.T) {
	const host = "app.example.com"
	pol := sweepTestPolicy(host)
	surface := recon.Surface{
		// Many signal tokens in one name, on an admin write-ish path.
		Endpoints: []string{"/admin/users/delete?redirect_url_cmd_target=1", "/plain/api?x=1"},
		// The crawl recorded this one answering 401 anonymously.
		AuthRequired: []string{"http://app.example.com/plain/api?x=1"},
	}
	cands := sweepCandidates(surface, nil, []string{"http://" + host}, "alice", pol)
	require.Len(t, cands, 2)
	assert.Equal(t, "http://app.example.com/plain/api?x=1", cands[0].Target,
		"the 401-observed endpoint outranks stacked name/path signals")
	assert.Equal(t, "alice", cands[0].AccountID)
	assert.Greater(t, cands[0].Score, cands[1].Score)
}

// E7: an auth failure means no probe reached the target, so the parameter is NOT
// counted as exercised (otherwise N is inflated and skipped understated).
func TestRunInjectionSweep_AuthFailureIsNotExercised(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("login required"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	eng := httpengine.New(nil, sweepTestPolicy(u.Hostname()), 50)
	store := finding.NewStore()
	cov := report.SweepCoverage{Candidates: 1}

	runInjectionSweep(context.Background(), []plan.Item{
		{ID: "s1", Class: "reflected-xss", Target: srv.URL + "/a?q=1", Param: "q", Status: plan.StatusApproved},
	}, eng, nil, store, &cov)

	assert.Zero(t, cov.Exercised, "an auth failure exercises nothing")
	line := cov.Line()
	assert.Contains(t, line, "0 of 1 candidate params exercised")
	assert.Contains(t, line, "1 skipped")
}

// A blocking collaborator records how long each wait is allowed to run: the
// sweep must bound every out-of-band wait to its own short window instead of the
// engagement's configured wait, so N probes cannot block the floor for N minutes.
type blockingCollaborator struct {
	mu      sync.Mutex
	windows []time.Duration
	waits   int
}

func (b *blockingCollaborator) NewMarker() (string, error) { return "m1", nil }
func (b *blockingCollaborator) PayloadURL(m string) (string, error) {
	return "http://" + m + ".oast.test/", nil
}
func (b *blockingCollaborator) CallbackHost(m string) (string, error) { return m + ".oast.test", nil }
func (b *blockingCollaborator) ServerURL() string                     { return "https://oast.test" }

func (b *blockingCollaborator) WaitForHits(ctx context.Context, _ []string) (oast.Hit, error) {
	select {
	case <-time.After(20 * time.Second): // would block far past the sweep window
		return oast.Hit{}, oast.ErrTimeout
	case <-ctx.Done():
		return oast.Hit{}, oast.ErrTimeout
	}
}

func (b *blockingCollaborator) WaitForHitsWithin(ctx context.Context, markers []string, window time.Duration) (oast.Hit, error) {
	b.mu.Lock()
	b.windows = append(b.windows, window)
	b.waits++
	b.mu.Unlock()
	// Honour the window exactly as the real client does: bound the wait and
	// report our own expiry as ErrTimeout ("no interaction").
	ctxW, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	select {
	case <-time.After(20 * time.Second):
		return oast.Hit{}, oast.ErrTimeout
	case <-ctxW.Done():
		return oast.Hit{}, oast.ErrTimeout
	}
}

// E3/E7 (OOB half): the out-of-band items are capped and every wait uses the
// sweep's short window, so the phase's wall clock is bounded.
func TestRunInjectionSweep_BoundsTheOutOfBandPhase(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	// Shrink the bounds so the test is fast; the assertions below compare against
	// these same values.
	origWindow, origMax := sweepOOBWindow, sweepMaxOOBItems
	sweepOOBWindow, sweepMaxOOBItems = 50*time.Millisecond, 3
	t.Cleanup(func() { sweepOOBWindow, sweepMaxOOBItems = origWindow, origMax })

	col := &blockingCollaborator{}
	var items []plan.Item
	for i := 0; i < 30; i++ {
		items = append(items, plan.Item{
			ID:       strconv.Itoa(i),
			Class:    "ssrf",
			Target:   fmt.Sprintf("%s/x%d?url=1", srv.URL, i),
			Param:    "url",
			Status:   plan.StatusApproved,
			Mutating: false,
		})
	}
	eng := httpengine.New(nil, sweepTestPolicy(u.Hostname()), 500)
	store := finding.NewStore()
	cov := report.SweepCoverage{}
	start := time.Now()
	runInjectionSweep(context.Background(), items, eng, col, store, &cov)
	elapsed := time.Since(start)

	col.mu.Lock()
	waits, windows := col.waits, append([]time.Duration(nil), col.windows...)
	col.mu.Unlock()

	assert.LessOrEqual(t, waits, sweepMaxOOBItems, "the out-of-band items are capped")
	for _, w := range windows {
		assert.Equal(t, sweepOOBWindow, w, "every out-of-band wait uses the sweep window, not the configured one")
	}
	assert.Less(t, elapsed, time.Duration(sweepMaxOOBItems)*sweepOOBWindow+5*time.Second,
		"the out-of-band phase must be bounded by items x window")
	assert.Positive(t, hits, "the probes are still actually sent")
}

// Body SSRF: proposed only with allow_destructive AND a collaborator, only for
// URL-ish fields of non-GET forms, always mutating, never auto-approvable.
func TestSSRFBodyProposals_GatedAndScoped(t *testing.T) {
	pol := sweepTestPolicy("app.example.com")
	form := browserrecon.Form{
		PageURL: "https://app.example.com/profile",
		Action:  "https://app.example.com/profile/image",
		Method:  "POST",
		Fields:  []string{"imageUrl", "csrf", "nickname"},
		Index:   0,
	}
	getForm := form
	getForm.Method = "GET"
	offScope := form
	offScope.Action = "https://evil.example.org/profile/image"

	armed := &config.Engagement{AllowDestructive: true}

	got := ssrfBodyProposals([]browserrecon.Form{form}, armed, pol, true)
	require.Len(t, got, 1, "only the URL-ish field is a body-SSRF candidate")
	assert.Equal(t, "imageUrl", got[0].Param)
	assert.Equal(t, "ssrf", got[0].Class)
	assert.True(t, got[0].Mutating, "a body probe mutates")
	assert.False(t, plan.AutoApprovable(got[0]), "never auto-approvable")
	assert.Equal(t, plan.StatusProposed, got[0].Status)

	assert.Empty(t, ssrfBodyProposals([]browserrecon.Form{form}, armed, pol, false),
		"no proposal without a collaborator (the callback is the proof channel)")
	assert.Empty(t, ssrfBodyProposals([]browserrecon.Form{form}, &config.Engagement{}, pol, true),
		"no proposal without allow_destructive")
	assert.Empty(t, ssrfBodyProposals([]browserrecon.Form{getForm}, armed, pol, true),
		"a GET form cannot carry a body")
	assert.Empty(t, ssrfBodyProposals([]browserrecon.Form{offScope}, armed, pol, true),
		"an out-of-scope action is skipped")
}

// An approved body-SSRF item is executed by the floor and records the proof.
func TestRunSSRFBodyChecks_ProvenFromCLIPath(t *testing.T) {
	col := newBlockingOAST()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		col.fire(markerOfURL(r.PostForm.Get("imageUrl")))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	eng := httpengine.New(nil, sweepTestPolicy(u.Hostname()), 50)
	store := finding.NewStore()
	runSSRFBodyChecks(context.Background(), []plan.Item{{
		ID:       "ssrf1",
		Class:    "ssrf",
		Target:   srv.URL + "/profile/image",
		Param:    "imageUrl",
		Mutating: true,
		Status:   plan.StatusApproved,
	}}, eng, col, store, nil)

	var found bool
	for _, f := range store.List() {
		if f.Class == "ssrf" {
			found = true
		}
	}
	assert.True(t, found, "the approved body-SSRF item must be executed by the CLI floor")
}

// blockingOAST fires the marker when the fake target "fetches" the payload.
type blockingOAST struct {
	mu      sync.Mutex
	markers map[string]bool
}

func newBlockingOAST() *blockingOAST { return &blockingOAST{markers: map[string]bool{}} }

func (c *blockingOAST) NewMarker() (string, error) { return "mk" + strconv.Itoa(len(c.markers)+1), nil }
func (c *blockingOAST) PayloadURL(m string) (string, error) {
	return "http://" + m + ".corr.oast.test/", nil
}
func (c *blockingOAST) CallbackHost(m string) (string, error) { return m + ".corr.oast.test", nil }
func (c *blockingOAST) ServerURL() string                     { return "https://oast.test" }
func (c *blockingOAST) fire(marker string) {
	if marker == "" {
		return
	}
	c.mu.Lock()
	c.markers[marker] = true
	c.mu.Unlock()
}
func (c *blockingOAST) WaitForHits(_ context.Context, markers []string) (oast.Hit, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range markers {
		if c.markers[m] {
			return oast.Hit{Type: "http", Marker: m, Detail: m + ".corr.oast.test"}, nil
		}
	}
	return oast.Hit{}, oast.ErrTimeout
}

func markerOfURL(raw string) string {
	raw = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(raw), "http://"), "https://")
	if i := strings.IndexAny(raw, "/:"); i > 0 {
		raw = raw[:i]
	}
	if i := strings.Index(raw, "."); i > 0 {
		return raw[:i]
	}
	return ""
}
