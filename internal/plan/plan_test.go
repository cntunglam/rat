package plan

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClassify_ReadClassGETIsSafe(t *testing.T) {
	assert.False(t, Classify("sql-injection", "GET"))
	assert.False(t, Classify("sqli", ""))
	assert.False(t, Classify("exposed-secret", "head"))
}

func TestClassify_WriteMethodIsMutating(t *testing.T) {
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "post"} {
		assert.True(t, Classify("sql-injection", m), m)
	}
}

func TestClassify_UnknownClassDefaultsMutating(t *testing.T) {
	assert.True(t, Classify("form-submit", ""))
	assert.True(t, Classify("form-submit", "GET"))
	assert.True(t, Classify("sql-injection", "TRACE"))
}

// Task 7: a body/mutating injection (a non-GET method on an injection class) is
// Mutating==true, so its plan item can never be auto-approved as safe and only
// runs under allow_destructive; the GET query injection of the same class stays
// non-mutating.
func TestMutatingInjectionItemsAreMutating(t *testing.T) {
	for _, class := range []string{"ssti", "nosql-injection", "sql-injection"} {
		assert.True(t, Classify(class, "POST"), "%s body injection (POST) must be mutating", class)
		assert.False(t, Classify(class, "GET"), "%s query injection (GET) stays non-mutating", class)
	}
}

// A dom-xss plan item is non-mutating: a marked-payload DOM read is
// non-destructive, so it is a read-oriented class. This lets `approve
// --all-safe` and the default-safe model gate accept a dom-xss proposal.
func TestDOMXSS_ClassifiedNonMutating(t *testing.T) {
	assert.False(t, Classify("dom-xss", ""), "a dom-xss test is non-mutating")
	assert.False(t, Classify("dom-xss", "GET"), "a dom-xss test is non-mutating at GET")
	// Canonicalisation still routes a synonym spelling to the same read class.
	assert.False(t, Classify("DOM-XSS", ""))
}

func TestCanonTarget_StripsQueryAndTrailingSlash(t *testing.T) {
	assert.Equal(t, "http://h/a", CanonTarget("http://H/a/?q=1"))
	assert.Equal(t, "http://h", CanonTarget("http://h/"))
}

func TestMatches_ParamBoundPayloadFree(t *testing.T) {
	item := Item{Class: "sql-injection", Target: "http://h/s", Param: "q"}
	assert.True(t, Matches(item, "sqli", "http://h/s?q=X'", "q", ""))
	assert.False(t, Matches(item, "sqli", "http://h/s?q=X'", "other", ""))
	assert.True(t, Matches(Item{Class: "xss", Target: "http://h/s"}, "reflected_xss", "http://h/s", "any", ""))
}

func TestMatches_DifferentTargetRefused(t *testing.T) {
	item := Item{Class: "sql-injection", Target: "http://h/s", Param: "q"}
	assert.False(t, Matches(item, "sql-injection", "http://h/other", "q", ""))
}

func TestMatches_DistinguishesByCheckID(t *testing.T) {
	// Two stack checks share class+target but differ by CheckID; an approved
	// item for one must not gate the other open.
	item := Item{Class: "exposed-vcs", Target: "http://h/", CheckID: "git-exposed"}
	assert.True(t, Matches(item, "exposed-vcs", "http://h/", "", "git-exposed"),
		"same class+target+CheckID must match")
	assert.False(t, Matches(item, "exposed-vcs", "http://h/", "", "env-exposed"),
		"same class+target but different CheckID must NOT match")
	assert.False(t, Matches(item, "exposed-vcs", "http://h/", "", ""),
		"an empty requested CheckID must not match a stack-check item")

	// Existing non-stack items have CheckID=="" and behave exactly as before:
	// an empty requested CheckID matches them.
	legacy := Item{Class: "sql-injection", Target: "http://h/s", Param: "q"}
	assert.True(t, Matches(legacy, "sqli", "http://h/s?q=X'", "q", ""),
		"a legacy item must still match with an empty CheckID")
}

func TestMerge_DedupsOnClassTargetParam(t *testing.T) {
	ex := []Item{{ID: "a", Class: "xss", Target: "http://h/s", Param: "q", Status: StatusApproved}}
	pr := []Item{
		{ID: "b", Class: "xss", Target: "http://h/s", Param: "q", Status: StatusProposed},
		{ID: "c", Class: "xss", Target: "http://h/t", Param: "q", Status: StatusProposed},
	}
	got := Merge(ex, pr)
	assert.Len(t, got, 2)
	assert.Equal(t, StatusApproved, got[0].Status)
	assert.Equal(t, "c", got[1].ID)
}

func TestNewID_UniqueAndShort(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := NewID()
		assert.Len(t, id, 16)
		assert.False(t, seen[id])
		seen[id] = true
	}
}
