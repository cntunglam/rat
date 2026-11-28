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

func TestCanonTarget_StripsQueryAndTrailingSlash(t *testing.T) {
	assert.Equal(t, "http://h/a", CanonTarget("http://H/a/?q=1"))
	assert.Equal(t, "http://h", CanonTarget("http://h/"))
}

func TestMatches_ParamBoundPayloadFree(t *testing.T) {
	item := Item{Class: "sql-injection", Target: "http://h/s", Param: "q"}
	assert.True(t, Matches(item, "sqli", "http://h/s?q=X'", "q"))
	assert.False(t, Matches(item, "sqli", "http://h/s?q=X'", "other"))
	assert.True(t, Matches(Item{Class: "xss", Target: "http://h/s"}, "reflected_xss", "http://h/s", "any"))
}

func TestMatches_DifferentTargetRefused(t *testing.T) {
	item := Item{Class: "sql-injection", Target: "http://h/s", Param: "q"}
	assert.False(t, Matches(item, "sql-injection", "http://h/other", "q"))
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
