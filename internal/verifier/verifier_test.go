package verifier

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/llm"
	"github.com/lamcao/aipentest/internal/plan"
	"github.com/lamcao/aipentest/internal/workspace"
)

// planWS creates a workspace at PhaseDiscovered with the given plan items saved.
func planWS(t *testing.T, items []plan.Item) *workspace.Workspace {
	t.Helper()
	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseDiscovered
	require.NoError(t, w.Save())
	require.NoError(t, w.SavePlan(items))
	return w
}

// resultsWS creates a workspace at PhaseExecuted with the given findings saved.
func resultsWS(t *testing.T, fs ...finding.Finding) *workspace.Workspace {
	t.Helper()
	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseExecuted
	require.NoError(t, w.Save())
	store := finding.NewStore()
	for _, f := range fs {
		store.Add(context.Background(), f)
	}
	require.NoError(t, w.SaveResults(store))
	return w
}

func loadPlanByID(t *testing.T, w *workspace.Workspace) map[string]plan.Item {
	t.Helper()
	items, err := w.LoadPlan()
	require.NoError(t, err)
	byID := map[string]plan.Item{}
	for _, it := range items {
		byID[it.ID] = it
	}
	return byID
}

func TestModelVerifier_ParsesAdvanceAndLoop(t *testing.T) {
	// The results gate parses the model's JSON verdict into advance / loop.
	fake := llm.NewFake(
		llm.Response{Text: `sure: {"action":"advance"}`},
		llm.Response{Text: `{"action":"loop","to":"execute","notes":"retest after fix"}`},
	)
	v := ModelVerifier{P: fake}
	w := resultsWS(t, finding.Finding{Title: "t", Class: "broken-access-control", Endpoint: "http://h/a"})

	dec, err := v.ReviewResults(context.Background(), w)
	require.NoError(t, err)
	assert.Equal(t, "advance", dec.Action)

	dec, err = v.ReviewResults(context.Background(), w)
	require.NoError(t, err)
	assert.Equal(t, Decision{Action: "loop", To: "execute", Notes: "retest after fix"}, dec)
}

// Fix 3: the results gate must fail closed on an unparseable or unknown reply —
// it must never advance (into verified) on garbage, matching the plan gate.
func TestModelVerifier_ResultsGateFailsClosedOnGarbage(t *testing.T) {
	w := resultsWS(t, finding.Finding{Title: "t", Class: "broken-access-control", Endpoint: "http://h/a", Active: true})
	for _, reply := range []string{
		"total nonsense, there is no json here",
		`{"action":"frobnicate"}`,
		`{"action":"loop","to":"nowhere"}`,
		`{"action":"pause"}`,
	} {
		fake := llm.NewFake(llm.Response{Text: reply})
		v := ModelVerifier{P: fake}
		dec, err := v.ReviewResults(context.Background(), w)
		require.Error(t, err, "reply %q must fail closed, not advance", reply)
		assert.ErrorIs(t, err, ErrUnparseableResults)
		assert.NotEqual(t, "advance", dec.Action, "a garbage reply must never advance into verified")
	}
}

func TestModelVerifier_DefaultSafeRefusesMutating(t *testing.T) {
	// AllowMutations is false: the model "approves" the mutating item, but the
	// gate forces it to rejected. Only the non-mutating item may be approved.
	fake := llm.NewFake(llm.Response{Text: `{"items":[{"id":"safe1","approve":true},{"id":"mut1","approve":true}]}`})
	v := ModelVerifier{P: fake, AllowMutations: false}
	w := planWS(t, []plan.Item{
		{ID: "safe1", Class: "sql-injection", Target: "http://h/a", Mutating: false, Status: plan.StatusProposed},
		{ID: "mut1", Class: "account-takeover", Target: "http://h/b", Mutating: true, Status: plan.StatusProposed},
	})

	dec, err := v.ReviewPlan(context.Background(), w)
	require.NoError(t, err)
	assert.Equal(t, "advance", dec.Action)

	byID := loadPlanByID(t, w)
	assert.Equal(t, plan.StatusApproved, byID["safe1"].Status, "non-mutating item the model approved must be approved")
	assert.Equal(t, plan.StatusRejected, byID["mut1"].Status, "mutating item must be rejected regardless of the model's answer when the flag is off")
}

func TestModelVerifier_FlagOnCanApproveMutating(t *testing.T) {
	// With AllowMutations set, a model-approved mutating item may reach approved.
	fake := llm.NewFake(llm.Response{Text: `{"items":[{"id":"mut1","approve":true}]}`})
	v := ModelVerifier{P: fake, AllowMutations: true}
	w := planWS(t, []plan.Item{
		{ID: "mut1", Class: "account-takeover", Target: "http://h/b", Mutating: true, Status: plan.StatusProposed},
	})

	_, err := v.ReviewPlan(context.Background(), w)
	require.NoError(t, err)

	byID := loadPlanByID(t, w)
	assert.Equal(t, plan.StatusApproved, byID["mut1"].Status, "mutating item may be approved when the flag is on")
}

// Task 3 (A07) fix-loop: a switch-gated class (jwt-forgery) must NOT be
// model-auto-approved — neither by a blanket approve_all nor by an explicit
// per-item approve. It is GET-safe (Mutating==false) but governed by the
// allow_destructive master switch, so it must stay proposed (needs explicit
// operator approval via `approve --item`), exactly as AutoApprovable excludes it
// from the CLI `--all-safe` sweep. A plain non-mutating class still auto-approves.
func TestModelVerifier_SwitchGatedNotModelAutoApproved(t *testing.T) {
	// Blanket approve_all: the plain read class is approved; the jwt-forgery item
	// is left proposed despite being non-mutating.
	fake := llm.NewFake(llm.Response{Text: `{"approve_all":true}`})
	v := ModelVerifier{P: fake, AllowMutations: true}
	w := planWS(t, []plan.Item{
		{ID: "safe1", Class: "sql-injection", Target: "http://h/a", Mutating: false, Status: plan.StatusProposed},
		{ID: "jwt1", Class: "jwt-forgery", Target: "http://h/me", Mutating: false, Status: plan.StatusProposed},
	})

	_, err := v.ReviewPlan(context.Background(), w)
	require.NoError(t, err)
	byID := loadPlanByID(t, w)
	assert.Equal(t, plan.StatusApproved, byID["safe1"].Status, "a plain non-mutating class still auto-approves under approve_all")
	assert.Equal(t, plan.StatusProposed, byID["jwt1"].Status, "a switch-gated jwt-forgery item must NOT be model-auto-approved (needs explicit operator approval)")

	// Even an EXPLICIT per-item model approve must not arm a switch-gated item.
	fake2 := llm.NewFake(llm.Response{Text: `{"items":[{"id":"jwt2","approve":true}]}`})
	v2 := ModelVerifier{P: fake2, AllowMutations: true}
	w2 := planWS(t, []plan.Item{
		{ID: "jwt2", Class: "jwt", Target: "http://h/me", Mutating: false, Status: plan.StatusProposed},
	})
	_, err = v2.ReviewPlan(context.Background(), w2)
	require.NoError(t, err)
	assert.Equal(t, plan.StatusProposed, loadPlanByID(t, w2)["jwt2"].Status, "an explicit model approve must not arm a switch-gated item (synonym spelling too)")
}

func TestModelVerifier_RejectsUnapprovedAndUnknown(t *testing.T) {
	// A model-rejected item and an item the model does not mention are never
	// approved; an unknown id in the reply approves nothing.
	fake := llm.NewFake(llm.Response{Text: `{"items":[{"id":"a","approve":false},{"id":"ghost","approve":true}]}`})
	v := ModelVerifier{P: fake}
	w := planWS(t, []plan.Item{
		{ID: "a", Class: "sql-injection", Target: "http://h/a", Status: plan.StatusProposed},
		{ID: "b", Class: "sql-injection", Target: "http://h/b", Status: plan.StatusProposed},
	})

	_, err := v.ReviewPlan(context.Background(), w)
	require.NoError(t, err)

	byID := loadPlanByID(t, w)
	assert.Equal(t, plan.StatusRejected, byID["a"].Status, "an explicitly rejected item is rejected")
	assert.Equal(t, plan.StatusProposed, byID["b"].Status, "an item the model did not mention is never approved")
}

func TestModelVerifier_RedactsInputs(t *testing.T) {
	const keyed = "sk-SUPERSECRET12345deadbeef"
	// unkeyed is a bare token with no key context, so llm.Redact alone cannot mask
	// it: only stripping the URL query removes it. This is the discriminating case.
	const unkeyed = "AKIAZZTESTBEAD0000TOKEN"
	// ReviewPlan: keyed secret in the rationale; unkeyed secret riding an unkeyed
	// query param of the target URL.
	planFake := llm.NewFake(llm.Response{Text: `{"items":[{"id":"i1","approve":true}]}`})
	pv := ModelVerifier{P: planFake}
	pw := planWS(t, []plan.Item{{
		ID: "i1", Class: "sql-injection", Target: "http://h/x?sig=" + unkeyed,
		Rationale: "saw Bearer " + keyed + " in the response", Status: plan.StatusProposed,
	}})
	_, err := pv.ReviewPlan(context.Background(), pw)
	require.NoError(t, err)
	assertNoRawSecret(t, planFake, keyed)
	assertNoRawSecret(t, planFake, unkeyed)

	// ReviewResults: keyed secret in a finding's consequence; unkeyed secret in the
	// endpoint URL query (as a native frontend-secret finding's source URL would
	// carry it).
	resFake := llm.NewFake(llm.Response{Text: `{"action":"advance"}`})
	rv := ModelVerifier{P: resFake}
	rw := resultsWS(t, finding.Finding{
		Title: "leak", Class: "exposed-secret", Endpoint: "http://h/y?session=" + unkeyed,
		Consequence: "api_key=" + keyed + " is exposed",
	})
	_, err = rv.ReviewResults(context.Background(), rw)
	require.NoError(t, err)
	assertNoRawSecret(t, resFake, keyed)
	assertNoRawSecret(t, resFake, unkeyed)
}

func TestModelVerifier_ResultsGateSkipsConcerns(t *testing.T) {
	// A passive injection-risk concern is terminal: it must never be fed through
	// the results gate (which could otherwise loop the engagement on an unproven
	// lead). A normal finding alongside it is still summarised for the gate.
	fake := llm.NewFake(llm.Response{Text: `{"action":"advance"}`})
	v := ModelVerifier{P: fake}
	w := resultsWS(t,
		finding.Finding{Title: "Possible reflected XSS", Class: "concern-xss-marker",
			Endpoint: "http://h/search", Unverified: true, Verification: "concern"},
		finding.Finding{Title: "Verified SQLi", Class: "sql-injection", Endpoint: "http://h/b",
			Active: true, Verification: "verified"},
	)
	_, err := v.ReviewResults(context.Background(), w)
	require.NoError(t, err)

	require.NotEmpty(t, fake.Calls)
	var sentReal bool
	for _, call := range fake.Calls {
		for _, m := range call.Msgs {
			assert.NotContains(t, m.Text, "concern-xss-marker", "a concern was fed through the results gate")
			if strings.Contains(m.Text, "sql-injection") {
				sentReal = true
			}
		}
	}
	assert.True(t, sentReal, "a non-concern finding must still reach the gate")
}

// assertNoRawSecret fails if any message sent to the fake provider contains the
// raw secret, and requires that the redaction marker is present somewhere (so
// the secret was actually seen and masked, not merely absent).
func assertNoRawSecret(t *testing.T, fake *llm.FakeProvider, secret string) {
	t.Helper()
	require.NotEmpty(t, fake.Calls, "the provider must have been called")
	sawMarker := false
	for _, call := range fake.Calls {
		for _, m := range call.Msgs {
			assert.NotContains(t, m.Text, secret, "a raw secret reached the verifier model")
			if strings.Contains(m.Text, "[REDACTED]") {
				sawMarker = true
			}
		}
	}
	assert.True(t, sawMarker, "the masked form must appear, proving the secret-bearing field was sent redacted")
}

func TestHumanVerifier_PauseUntilApproved(t *testing.T) {
	w, err := workspace.Create(t.TempDir(), "d")
	require.NoError(t, err)
	var v HumanVerifier

	// Not yet approved: the gate pauses.
	w.State.Phase = workspace.PhaseDiscovered
	dec, err := v.ReviewPlan(context.Background(), w)
	require.NoError(t, err)
	assert.Equal(t, "pause", dec.Action)

	// Once the operator has approved the plan, the gate advances.
	w.State.Phase = workspace.PhasePlanApproved
	dec, err = v.ReviewPlan(context.Background(), w)
	require.NoError(t, err)
	assert.Equal(t, "advance", dec.Action)
}

func TestHumanVerifier_ResultsReadsVerdict(t *testing.T) {
	dir := t.TempDir()
	w, err := workspace.Create(dir, "d")
	require.NoError(t, err)
	var v HumanVerifier

	// Absent verdict file: pause.
	dec, err := v.ReviewResults(context.Background(), w)
	require.NoError(t, err)
	assert.Equal(t, "pause", dec.Action)

	// A written verdict is read back faithfully.
	require.NoError(t, os.WriteFile(filepath.Join(dir, VerdictFile),
		[]byte(`{"action":"loop","to":"execute","notes":"retest after fix"}`), 0o600))
	dec, err = v.ReviewResults(context.Background(), w)
	require.NoError(t, err)
	assert.Equal(t, Decision{Action: "loop", To: "execute", Notes: "retest after fix"}, dec)
}

func TestFakeVerifier_PopsScriptedDecisions(t *testing.T) {
	v := &FakeVerifier{
		Plan:    []Decision{{Action: "advance"}},
		Results: []Decision{{Action: "loop", To: "discover"}, {Action: "advance"}},
	}
	d, err := v.ReviewPlan(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, "advance", d.Action)

	d, err = v.ReviewResults(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, "loop", d.Action)
	d, err = v.ReviewResults(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, "advance", d.Action)
}
