package plan

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// This file pins the gating of the two classes the payload wave added (PR-2 test
// rows B3 and B4): sql-injection-time (the time-based SQLi oracle, whose probes
// deliberately stall the target's database) and stored-xss (whose proof SUBMITS a
// payload the target persists). Both are switch-gated AND mutating, so neither can
// ever be swept up by `approve --all-safe` nor auto-approved by the model gate —
// only an explicit operator approval arms them, and only with allow_destructive on.

func TestSQLiTime_SwitchGatedAndMutating(t *testing.T) {
	assert.True(t, IsSwitchGated("sql-injection-time"))
	assert.False(t, AutoApprovable(Item{Class: "sql-injection-time", Status: StatusProposed}),
		"a switch-gated class is never auto-approvable")
	assert.False(t, AutoApprovable(Item{Class: "sql-injection-time", Status: StatusProposed, Mutating: true}))
	// Mutating whatever the method: the probes are GETs, but they stall a database
	// worker on purpose, so the item must carry Mutating and need explicit approval.
	for _, m := range []string{"", "GET", "get", "POST"} {
		assert.True(t, Classify("sql-injection-time", m), "method %q", m)
	}
	// The read-class SQLi family is untouched by the split.
	assert.False(t, Classify("sql-injection", "GET"))
	assert.True(t, AutoApprovable(Item{Class: "sql-injection", Status: StatusProposed}))
	assert.False(t, IsSwitchGated("sql-injection"))
}

func TestStoredXSS_SwitchGatedAndMutating(t *testing.T) {
	assert.True(t, IsSwitchGated("stored-xss"))
	assert.False(t, AutoApprovable(Item{Class: "stored-xss", Status: StatusProposed}))
	assert.False(t, AutoApprovable(Item{Class: "stored-xss", Status: StatusProposed, Mutating: true}))
	for _, m := range []string{"", "GET", "POST", "post"} {
		assert.True(t, Classify("stored-xss", m), "method %q", m)
	}
	// The reflected-XSS read class is untouched by the split.
	assert.False(t, Classify("reflected-xss", "GET"))
	assert.True(t, AutoApprovable(Item{Class: "reflected-xss", Status: StatusProposed}))
}

func TestCanonClass_PayloadClassAliases(t *testing.T) {
	for _, alias := range []string{"sql-injection-time", "time_based_sql_injection", "time-based-sql-injection", "Time-Based SQLi", "sqli_time"} {
		assert.Equal(t, "sql-injection-time", CanonClass(alias), alias)
	}
	for _, alias := range []string{"stored-xss", "stored_xss", "persistent-xss", "Stored XSS", "second-order-xss"} {
		assert.Equal(t, "stored-xss", CanonClass(alias), alias)
	}
	// The new classes never collapse onto their read-class siblings (and the
	// siblings never collapse onto them), so an approval for one cannot arm the
	// other.
	assert.NotEqual(t, CanonClass("sql-injection"), CanonClass("sql-injection-time"))
	assert.NotEqual(t, CanonClass("sqli"), CanonClass("time-based-sqli"))
	assert.NotEqual(t, CanonClass("xss"), CanonClass("stored-xss"))
	assert.Equal(t, "sql-injection", CanonClass("sqli"))
	assert.Equal(t, "reflected-xss", CanonClass("xss"))
}

// An approved read-class sql-injection item never arms the time-based oracle, and
// a switch-gated item never arms the read-class tools: the classes are distinct
// keys for Matches (and therefore for the agent's approved-plan lookups).
func TestMatches_PayloadClassesDoNotRideSiblingApprovals(t *testing.T) {
	read := Item{Class: "sql-injection", Target: "https://app/item", Param: "id", Status: StatusApproved}
	assert.False(t, Matches(read, "sql-injection-time", "https://app/item", "id", ""))

	timed := Item{Class: "sql-injection-time", Target: "https://app/item", Param: "id", Status: StatusApproved, Mutating: true}
	assert.False(t, Matches(timed, "sql-injection", "https://app/item", "id", ""))
	assert.True(t, Matches(timed, "time-based-sqli", "https://app/item", "id", ""))

	reflected := Item{Class: "reflected-xss", Target: "https://app/page", Param: "q", Status: StatusApproved}
	assert.False(t, Matches(reflected, "stored-xss", "https://app/page", "q", ""))
	stored := Item{Class: "stored-xss", Target: "https://app/comments", Param: "2", Status: StatusApproved, Mutating: true}
	assert.False(t, Matches(stored, "reflected-xss", "https://app/comments", "2", ""))
	assert.True(t, Matches(stored, "persistent-xss", "https://app/comments", "2", ""))
}

// The two classes survive a Merge alongside their read-class siblings on the same
// canonical target: they are separate items, so approving the read-class probe
// never drops (or arms) the mutating one.
func TestMerge_PayloadClassesCoexistWithSiblings(t *testing.T) {
	existing := []Item{{ID: "a", Class: "sql-injection", Target: "https://app/item?id=1", Param: "id", Status: StatusApproved}}
	proposed := []Item{
		{ID: "b", Class: "sql-injection-time", Target: "https://app/item", Param: "id", Status: StatusProposed, Mutating: true},
		{ID: "c", Class: "sql-injection", Target: "https://app/item", Param: "id", Status: StatusProposed},
	}
	merged := Merge(existing, proposed)
	assert.Len(t, merged, 2, "the time-based item is distinct; the duplicate read-class item is deduped")
	assert.Equal(t, StatusApproved, merged[0].Status)
	assert.Equal(t, "sql-injection-time", merged[1].Class)
	assert.True(t, merged[1].Mutating)
}
