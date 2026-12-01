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

// Task 3 (A07): jwt synonyms canonicalise to the "jwt-forgery" class so the
// execute gate, CanonClass-based dedup and the recorded class all agree.
func TestCanonClass_JWTForgerySynonyms(t *testing.T) {
	for _, s := range []string{"jwt", "jwt-forgery", "jwt_forgery", "JWT", "JWT_Forgery", " jwt "} {
		assert.Equal(t, "jwt-forgery", CanonClass(s), s)
	}
}

// jwt-forgery replays only GET probes, so by method it is non-mutating exactly
// like a read class — the allow_destructive switch and the safe-sweep exclusion
// govern it, not the Mutating flag.
func TestClassify_JWTForgeryNonMutating(t *testing.T) {
	assert.False(t, Classify("jwt-forgery", "GET"), "jwt-forgery replays are GET → non-mutating")
	assert.False(t, Classify("jwt", ""), "jwt synonym at empty method is non-mutating")
	// A non-GET method still forces mutating, as for any class.
	assert.True(t, Classify("jwt-forgery", "POST"))
}

// jwt-forgery is switch-gated: even though it is non-mutating, `approve
// --all-safe` must NOT sweep it up — it runs only on an explicitly approved
// item. A plain read class (and a non-switch-gated item) stays auto-approvable.
func TestAutoApprovable_ExcludesSwitchGatedJWTForgery(t *testing.T) {
	jwtItem := Item{Class: "jwt-forgery", Target: "https://x/me", Status: StatusProposed, Mutating: Classify("jwt-forgery", "GET")}
	assert.False(t, jwtItem.Mutating, "jwt-forgery item is stored non-mutating")
	assert.False(t, AutoApprovable(jwtItem), "a switch-gated jwt-forgery item must be excluded from the safe sweep")

	// A synonym spelling is excluded just the same (CanonClass-normalised).
	assert.False(t, AutoApprovable(Item{Class: "jwt", Target: "https://x/me", Mutating: false}))

	// An ordinary non-mutating read item remains auto-approvable; a mutating item never is.
	assert.True(t, AutoApprovable(Item{Class: "sql-injection", Target: "https://x/i", Mutating: false}))
	assert.False(t, AutoApprovable(Item{Class: "sql-injection", Target: "https://x/i", Mutating: true}))
}

// Task 2 (A07 v1.1a): rate-limit synonyms canonicalise to the
// "missing-rate-limit" class so the switch gate and the execute gate agree on
// one spelling regardless of how a proposal names it.
func TestCanonClass_RateLimitAliases(t *testing.T) {
	for _, s := range []string{"rate-limit", "rate-limiting", "missing-rate-limit", "missing-rate-limiting", "no-rate-limit", "Rate_Limit", " MISSING-RATE-LIMIT "} {
		assert.Equal(t, "missing-rate-limit", CanonClass(s), s)
	}
}

// missing-rate-limit is switch-gated: it must never be swept up by `approve
// --all-safe` and IsSwitchGated reports it, exactly like jwt-forgery.
func TestMissingRateLimit_SwitchGatedNotAutoApprovable(t *testing.T) {
	it := Item{Class: "missing-rate-limit", Status: StatusProposed}
	if AutoApprovable(it) {
		t.Fatal("switch-gated class must not be auto-approvable")
	}
	if !IsSwitchGated("missing-rate-limit") {
		t.Fatal("expected switch-gated")
	}
}

// Task 2 (A07 v1.1b): the password-reset rate-limit synonyms canonicalise to the
// DISTINCT "missing-rate-limit-reset" class — never to the login class — so the
// switch gate, CanonTarget-based dedup and the recorded class all agree and never
// collide with the login rate-limit class.
func TestCanonClass_ResetRateLimitAliases(t *testing.T) {
	for _, s := range []string{"missing-rate-limit-reset", "reset-rate-limit", "missing-reset-rate-limit", "password-reset-rate-limit", "Missing_Reset_Rate_Limit", " PASSWORD-RESET-RATE-LIMIT "} {
		assert.Equal(t, "missing-rate-limit-reset", CanonClass(s), s)
	}
	// The reset class is a strict sibling of the login class, never equal to it.
	assert.NotEqual(t, CanonClass("missing-rate-limit"), CanonClass("missing-rate-limit-reset"))
}

// missing-rate-limit-reset is switch-gated and NOT auto-approvable, exactly like
// missing-rate-limit: it runs only on an explicitly approved item with the switch
// on, never via the `approve --all-safe` sweep.
func TestMissingRateLimitReset_SwitchGatedNotAutoApprovable(t *testing.T) {
	it := Item{Class: "missing-rate-limit-reset", Status: StatusProposed}
	if AutoApprovable(it) {
		t.Fatal("switch-gated reset class must not be auto-approvable")
	}
	if !IsSwitchGated("missing-rate-limit-reset") {
		t.Fatal("expected the reset class to be switch-gated")
	}
	// A synonym spelling is excluded just the same (CanonClass-normalised).
	assert.False(t, AutoApprovable(Item{Class: "reset-rate-limit", Status: StatusProposed}))
}

// CanonTarget strips a hash-routed SPA's fragment, so the login (/#/login) and
// reset (/#/forgot-password) pages canonicalise to the SAME target. The distinct
// class is what keeps the two rate-limit items apart: Matches must be false in
// BOTH directions, so an approved login item never arms the reset gate (and vice
// versa) even though their canonical targets are identical.
func TestMatches_LoginAndResetRateLimitDoNotCollide(t *testing.T) {
	const loginURL = "http://localhost:3000/#/login"
	const resetURL = "http://localhost:3000/#/forgot-password"
	assert.Equal(t, CanonTarget(loginURL), CanonTarget(resetURL), "precondition: the two SPA routes canonicalise identically")

	loginItem := Item{Class: "missing-rate-limit", Target: loginURL, Status: StatusApproved}
	resetItem := Item{Class: "missing-rate-limit-reset", Target: resetURL, Status: StatusApproved}

	// An approved login item does NOT satisfy the reset gate's request, nor vice versa.
	assert.False(t, Matches(loginItem, "missing-rate-limit-reset", resetURL, "", ""),
		"an approved login item must not arm the reset gate")
	assert.False(t, Matches(resetItem, "missing-rate-limit", loginURL, "", ""),
		"an approved reset item must not arm the login gate")
	// Each still matches its own gate request.
	assert.True(t, Matches(loginItem, "missing-rate-limit", loginURL, "", ""))
	assert.True(t, Matches(resetItem, "missing-rate-limit-reset", resetURL, "", ""))
}

// Task 4 (A07 v1.1c): the registration rate-limit synonyms canonicalise to the
// DISTINCT "missing-rate-limit-registration" class — never to the login or reset
// class — so the switch gate, CanonTarget-based dedup and the recorded class all
// agree and never collide with the sibling rate-limit classes.
func TestCanonClass_RegistrationRateLimitAliases(t *testing.T) {
	for _, s := range []string{"missing-rate-limit-registration", "registration-rate-limit", "missing-registration-rate-limit", "signup-rate-limit", "missing-signup-rate-limit", "Registration_Rate_Limit", " SIGNUP-RATE-LIMIT "} {
		assert.Equal(t, "missing-rate-limit-registration", CanonClass(s), s)
	}
	// The login and reset class mappings are unchanged by the registration split.
	assert.Equal(t, "missing-rate-limit", CanonClass("missing-rate-limit"))
	assert.Equal(t, "missing-rate-limit-reset", CanonClass("missing-rate-limit-reset"))
	// The registration class is a strict sibling, never equal to login or reset.
	assert.NotEqual(t, CanonClass("missing-rate-limit"), CanonClass("missing-rate-limit-registration"))
	assert.NotEqual(t, CanonClass("missing-rate-limit-reset"), CanonClass("missing-rate-limit-registration"))
}

// missing-rate-limit-registration is switch-gated and NOT auto-approvable, exactly
// like the login and reset siblings: it runs only on an explicitly approved item
// with the switch on, never via the `approve --all-safe` sweep.
func TestRegistrationRateLimit_SwitchGated_NotAutoApprovable(t *testing.T) {
	it := Item{Class: "missing-rate-limit-registration", Status: StatusProposed}
	if AutoApprovable(it) {
		t.Fatal("switch-gated registration class must not be auto-approvable")
	}
	if !IsSwitchGated("missing-rate-limit-registration") {
		t.Fatal("expected the registration class to be switch-gated")
	}
	// A synonym spelling is excluded just the same (CanonClass-normalised).
	assert.False(t, AutoApprovable(Item{Class: "registration-rate-limit", Status: StatusProposed}))
}

// The active CSRF proof replays a state-changing cross-origin request, so the
// csrf class must be switch-gated and never swept up by `approve --all-safe`.
func TestCSRF_SwitchGated(t *testing.T) {
	assert.True(t, IsSwitchGated("csrf"))
	assert.False(t, AutoApprovable(Item{Class: "csrf"}))
}

// CanonTarget strips a hash-routed SPA's fragment, so the login (/#/login), reset
// (/#/forgot-password) and registration (/#/register) pages all canonicalise to the
// SAME target. The distinct classes are what keep the three rate-limit proposals
// apart under Merge: all three must survive (none deduped away) even though their
// canonical targets are identical.
func TestRateLimitProposals_SPACollision_AllThreeSurviveMerge(t *testing.T) {
	const loginURL = "https://app/#/login"
	const resetURL = "https://app/#/forgot-password"
	const regURL = "https://app/#/register"
	// Precondition: all three SPA routes canonicalise to one target.
	assert.Equal(t, CanonTarget(loginURL), CanonTarget(resetURL), "login and reset must collapse to one target")
	assert.Equal(t, CanonTarget(loginURL), CanonTarget(regURL), "login and registration must collapse to one target")

	proposed := []Item{
		{ID: "login", Class: "missing-rate-limit", Target: loginURL, Status: StatusProposed},
		{ID: "reset", Class: "missing-rate-limit-reset", Target: resetURL, Status: StatusProposed},
		{ID: "reg", Class: "missing-rate-limit-registration", Target: regURL, Status: StatusProposed},
	}
	got := Merge(nil, proposed)
	assert.Len(t, got, 3, "all three distinct-class proposals must survive Merge despite the colliding canonical target")

	classes := map[string]bool{}
	for _, it := range got {
		classes[CanonClass(it.Class)] = true
	}
	assert.True(t, classes["missing-rate-limit"], "login proposal must survive")
	assert.True(t, classes["missing-rate-limit-reset"], "reset proposal must survive")
	assert.True(t, classes["missing-rate-limit-registration"], "registration proposal must survive")
}

// The registration class is distinct from login and reset even after CanonTarget
// collapses their SPA routes to one target: Matches must be false across the
// classes in BOTH directions, so an approved login item never arms the registration
// gate (and vice versa).
func TestMatches_RegistrationDoesNotCollideWithLoginOrReset(t *testing.T) {
	const loginURL = "https://app/#/login"
	const resetURL = "https://app/#/forgot-password"
	const regURL = "https://app/#/register"
	assert.Equal(t, CanonTarget(loginURL), CanonTarget(regURL), "precondition: login and registration collapse to one target")
	assert.Equal(t, CanonTarget(resetURL), CanonTarget(regURL), "precondition: reset and registration collapse to one target")

	loginItem := Item{Class: "missing-rate-limit", Target: loginURL, Status: StatusApproved}
	resetItem := Item{Class: "missing-rate-limit-reset", Target: resetURL, Status: StatusApproved}
	regItem := Item{Class: "missing-rate-limit-registration", Target: regURL, Status: StatusApproved}

	// An approved login item does NOT satisfy the registration gate's request, nor vice versa.
	assert.False(t, Matches(loginItem, "missing-rate-limit-registration", regURL, "", ""),
		"an approved login item must not arm the registration gate")
	assert.False(t, Matches(regItem, "missing-rate-limit", loginURL, "", ""),
		"an approved registration item must not arm the login gate")
	// Nor does it collide with the reset gate, in either direction.
	assert.False(t, Matches(resetItem, "missing-rate-limit-registration", regURL, "", ""),
		"an approved reset item must not arm the registration gate")
	assert.False(t, Matches(regItem, "missing-rate-limit-reset", resetURL, "", ""),
		"an approved registration item must not arm the reset gate")
	// The registration item still matches its own gate request.
	assert.True(t, Matches(regItem, "missing-rate-limit-registration", regURL, "", ""))
}

// The two session-lifecycle classes are non-mutating (GET-replay checks) and
// NOT switch-gated, so they classify non-mutating and ride the `approve
// --all-safe` sweep (AutoApprovable true) exactly like any other read class.
func TestPlan_SessionClassesAutoApprovable(t *testing.T) {
	for _, spelling := range []string{"session-fixation", "session_fixation"} {
		assert.Equal(t, "session-fixation", CanonClass(spelling), spelling)
	}
	for _, spelling := range []string{"session-invalidation", "session_invalidation"} {
		assert.Equal(t, "session-invalidation", CanonClass(spelling), spelling)
	}

	for _, class := range []string{"session-fixation", "session-invalidation"} {
		assert.False(t, Classify(class, "GET"), class+" is non-mutating at GET")
		assert.False(t, Classify(class, ""), class+" is non-mutating at empty method")
		assert.False(t, IsSwitchGated(class), class+" must NOT be switch-gated")

		it := Item{Class: class, Target: "https://x/me", Status: StatusProposed, Mutating: Classify(class, "GET")}
		assert.False(t, it.Mutating, class+" item is stored non-mutating")
		assert.True(t, AutoApprovable(it), class+" must be swept up by approve --all-safe")
	}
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
