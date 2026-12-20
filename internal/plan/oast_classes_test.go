package plan

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// PR-3 (OAST wave) plan-class rows: ssrf / command-injection are read classes
// (GET-only, auto-approvable), xxe stays mutating by absence from readClasses,
// and CanonClass folds the common synonyms onto the canonical classes.

func TestClassify_OASTWaveClasses(t *testing.T) {
	// Read-class GET probes: non-mutating, so `approve --all-safe` accepts them.
	assert.False(t, Classify("ssrf", "GET"))
	assert.False(t, Classify("ssrf", ""))
	assert.False(t, Classify("command-injection", "GET"))
	assert.False(t, Classify("command-injection", ""))

	// xxe is NEVER a read class: even a GET-method proposal classifies mutating
	// (the check POSTs an XML body), so it can never be auto-approved.
	assert.True(t, Classify("xxe", "GET"))
	assert.True(t, Classify("xxe", ""))
	assert.True(t, Classify("xxe", "POST"))

	// Body/method siblings of the read classes stay mutating by method.
	assert.True(t, Classify("ssrf", "POST"))
	assert.True(t, Classify("command-injection", "POST"))
}

func TestAutoApprovable_OASTWaveClasses(t *testing.T) {
	assert.True(t, AutoApprovable(Item{Class: "ssrf", Mutating: false}))
	assert.True(t, AutoApprovable(Item{Class: "command-injection", Mutating: false}))
	// An xxe item is always mutating (Classify), so it is never auto-approvable.
	assert.False(t, AutoApprovable(Item{Class: "xxe", Mutating: Classify("xxe", "GET")}))
	// None of the three is switch-gated: the destructive gating of xxe rides on
	// its mutating classification + the tool dispatch's allow_destructive check.
	assert.False(t, IsSwitchGated("ssrf"))
	assert.False(t, IsSwitchGated("command-injection"))
	assert.False(t, IsSwitchGated("xxe"))
}

func TestCanonClass_OASTWaveSynonyms(t *testing.T) {
	for _, in := range []string{"ssrf", "SSRF", "server-side-request-forgery", "Server Side Request Forgery"} {
		require.Equal(t, "ssrf", CanonClass(in), "input %q", in)
	}
	for _, in := range []string{"command-injection", "cmdi", "Command Injection", "os_command_injection", "command-execution"} {
		require.Equal(t, "command-injection", CanonClass(in), "input %q", in)
	}
	for _, in := range []string{"xxe", "XXE", "xml-external-entity", "xml_external_entity", "xxe-injection", "xml-injection"} {
		require.Equal(t, "xxe", CanonClass(in), "input %q", in)
	}
}

func TestMatches_OASTWaveItems(t *testing.T) {
	// A param-bound ssrf item matches only its own param; an xxe item carries no
	// param and matches the endpoint body.
	ssrf := Item{Class: "ssrf", Target: "https://h.test/fetch?url=x", Param: "url"}
	assert.True(t, Matches(ssrf, "server-side-request-forgery", "https://h.test/fetch", "url", ""))
	assert.False(t, Matches(ssrf, "ssrf", "https://h.test/fetch", "src", ""))

	xxe := Item{Class: "xxe", Target: "https://h.test/api/xml", Mutating: true}
	assert.True(t, Matches(xxe, "xml-external-entity", "https://h.test/api/xml?wsdl", "", ""))
	assert.False(t, Matches(xxe, "xxe", "https://h.test/api/other", "", ""))
}
