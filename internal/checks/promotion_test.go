package checks

import (
	"fmt"
	"testing"

	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers PR-3 test row C6: concern -> oracle promotion. With the
// OAST collaborator configured, the deterministic candidates route to active
// oracle plan items (ssrf / command-injection read-class, xxe mutating); with
// it OFF, PromotedOracleItems returns nothing and the same candidates keep
// surfacing as concerns ONLY — the concern pipeline itself is untouched
// (byte-identical: InjectionConcernCandidates / SurfaceInjectionConcerns are
// not modified by the promotion and their existing tests pin them).

func promotionSurface() recon.Surface {
	return recon.Surface{
		Endpoints: []string{
			"https://app.test/fetch?url=http%3A%2F%2Fx", // ssrf param (url is also a cmdi param)
			"/diag?cmd=ls&host=a",                       // relative: resolved against targets; cmdi params cmd+host, ssrf param host
			"/data/report.xml",                          // xxe: .xml extension
			"/soap/Service?wsdl",                        // xxe: soap token + ?wsdl
			"/about",                                    // clean
			"/shipping/important/zip",                   // token look-alikes: must trip nothing
		},
		Signals: map[string]recon.HostSignals{
			"app.test": {Headers: map[string]string{"Content-Type": "application/xml"}},
			"www.test": {Headers: map[string]string{"Content-Type": "text/html"}}, // never promoted
		},
	}
}

type promotedKey struct{ class, target, param string }

func promotedSet(items []plan.Item) map[promotedKey]plan.Item {
	out := map[promotedKey]plan.Item{}
	for _, it := range items {
		out[promotedKey{it.Class, it.Target, it.Param}] = it
	}
	return out
}

func TestPromotedOracleItems_OASTOnRoutesToActiveOracles(t *testing.T) {
	targets := []string{"https://app.test"}
	items := PromotedOracleItems(promotionSurface(), targets, true)
	set := promotedSet(items)

	// ssrf: URL-ish params on discovered endpoints (absolute + target-resolved).
	ssrfFetch, ok := set[promotedKey{ClassSSRF, "https://app.test/fetch?url=http%3A%2F%2Fx", "url"}]
	require.True(t, ok, "the url= param must promote to an ssrf item: %v", items)
	assert.False(t, ssrfFetch.Mutating, "ssrf is a read class")
	assert.Equal(t, plan.StatusProposed, ssrfFetch.Status)
	assert.NotEmpty(t, ssrfFetch.ID)
	assert.NotEmpty(t, ssrfFetch.Rationale)
	_, ok = set[promotedKey{ClassSSRF, "https://app.test/diag?cmd=ls&host=a", "host"}]
	assert.True(t, ok, "the host= param of a target-resolved endpoint must promote")

	// command-injection: shell-ish params.
	_, ok = set[promotedKey{ClassCommandInjection, "https://app.test/diag?cmd=ls&host=a", "cmd"}]
	assert.True(t, ok, "the cmd= param must promote to a command-injection item")
	cmdiHost, ok := set[promotedKey{ClassCommandInjection, "https://app.test/diag?cmd=ls&host=a", "host"}]
	require.True(t, ok)
	assert.False(t, cmdiHost.Mutating, "the GET command-injection probes are read class")
	_, ok = set[promotedKey{ClassCommandInjection, "https://app.test/fetch?url=http%3A%2F%2Fx", "url"}]
	assert.True(t, ok, "url= is also a shell-ish param")

	// xxe: endpoint shapes are MUTATING (POST bodies, destructive-gated).
	xxeXML, ok := set[promotedKey{ClassXXE, "https://app.test/data/report.xml", ""}]
	require.True(t, ok, "the .xml endpoint must promote to an xxe item")
	assert.True(t, xxeXML.Mutating, "xxe is always mutating")
	_, ok = set[promotedKey{ClassXXE, "https://app.test/soap/Service?wsdl", ""}]
	assert.True(t, ok, "the soap/?wsdl endpoint must promote")
	// Content-type mining: the XML-serving HOST promotes the configured target.
	_, ok = set[promotedKey{ClassXXE, "https://app.test", ""}]
	assert.True(t, ok, "the XML-content-type host must promote its matching configured target")

	// Negatives: the clean endpoint and the token look-alikes promote nothing.
	for _, it := range items {
		assert.NotContains(t, it.Target, "/about", "a clean endpoint must not promote")
		assert.NotContains(t, it.Target, "/shipping", "token look-alikes must not promote")
		assert.NotEqual(t, "www.test", it.Target, "an HTML host must not promote")
	}
	// Classes are exactly the three oracle classes.
	for _, it := range items {
		assert.Contains(t, []string{ClassSSRF, ClassCommandInjection, ClassXXE}, it.Class)
	}
}

func TestPromotedOracleItems_OASTOffYieldsNothing(t *testing.T) {
	// OFF: zero proposals — the candidates keep surfacing as concerns only.
	assert.Nil(t, PromotedOracleItems(promotionSurface(), []string{"https://app.test"}, false))
}

func TestPromotedOracleItems_ConcernPipelineUnchanged(t *testing.T) {
	// The promotion never touches the concern miner: with the collaborator ON
	// or OFF, InjectionConcernCandidates returns exactly the same candidates
	// (the existing concern behavior is byte-identical).
	surface := promotionSurface()
	withOAST := InjectionConcernCandidates(surface)
	_ = PromotedOracleItems(surface, []string{"https://app.test"}, true)
	afterPromotion := InjectionConcernCandidates(surface)
	assert.Equal(t, withOAST, afterPromotion)
	// And the concern candidates still cover the cmdi/xxe signals.
	classes := map[string]bool{}
	for _, c := range withOAST {
		classes[c.Class] = true
	}
	assert.True(t, classes[ClassCommandInjection])
	assert.True(t, classes[ClassXXE])
}

func TestPromotedOracleItems_DeterministicAndDeduped(t *testing.T) {
	surface := promotionSurface()
	targets := []string{"https://app.test"}
	a := PromotedOracleItems(surface, targets, true)
	b := PromotedOracleItems(surface, targets, true)
	require.Equal(t, len(a), len(b))
	for i := range a {
		assert.Equal(t, a[i].Class, b[i].Class)
		assert.Equal(t, a[i].Target, b[i].Target)
		assert.Equal(t, a[i].Param, b[i].Param)
		assert.NotEqual(t, a[i].ID, b[i].ID, "IDs are fresh per run (plan.NewID)")
	}
	// Duplicate endpoints collapse onto one item per (class,target,param).
	dup := recon.Surface{Endpoints: []string{"/f?url=a", "https://app.test/f?url=b"}}
	items := PromotedOracleItems(dup, targets, true)
	count := map[string]int{}
	for _, it := range items {
		count[it.Class+"|"+plan.CanonTarget(it.Target)+"|"+it.Param]++
	}
	for k, n := range count {
		assert.Equal(t, 1, n, "duplicate candidate %s must dedupe", k)
	}
}

func TestPromotedOracleItems_PerClassCap(t *testing.T) {
	// More URL-ish endpoints than the cap: each class stays at
	// maxPromotedPerClass items, deterministically (sorted endpoints).
	var eps []string
	for i := 0; i < maxPromotedPerClass+5; i++ {
		eps = append(eps, fmt.Sprintf("https://app.test/e%02d?url=x", i))
	}
	items := PromotedOracleItems(recon.Surface{Endpoints: eps}, []string{"https://app.test"}, true)
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Class]++
	}
	assert.Equal(t, maxPromotedPerClass, counts[ClassSSRF])
	assert.Equal(t, maxPromotedPerClass, counts[ClassCommandInjection])
}

func TestPromotedOracleItems_NoTargetsResolvesNothingRelative(t *testing.T) {
	// A relative endpoint with no configured target base cannot become an
	// absolute plan target; absolute endpoints still promote.
	surface := recon.Surface{Endpoints: []string{"/diag?cmd=x", "https://app.test/fetch?url=x"}}
	items := PromotedOracleItems(surface, nil, true)
	for _, it := range items {
		assert.Contains(t, it.Target, "https://app.test/fetch", "only the absolute endpoint promotes")
	}
	assert.NotEmpty(t, items)
}
