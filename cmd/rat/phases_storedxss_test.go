package main

import (
	"testing"

	"github.com/cntunglam/rat/internal/browserrecon"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the discover-phase stored-XSS proposals (PR-2 test row B4):
// one destructive-gated, mutating item per captured browser form that can carry a
// payload, keyed exactly the way test_stored_xss gates ((page URL, document.forms
// index)), and never auto-approvable.

func TestStoredXSSProposals_Gated(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	page := "https://app.example.com/comments"
	form := browserrecon.Form{PageURL: page, Action: "https://app.example.com/api/comments", Method: "POST", Fields: []string{"comment", "csrf_token"}, Index: 1}
	getForm := form
	getForm.Method = "GET"
	tokenOnly := form
	tokenOnly.Fields = []string{"csrf_token", "authenticity_token"}
	credentialOnly := form
	credentialOnly.Fields = []string{"password"}
	noFields := form
	noFields.Fields = nil
	offAction := form
	offAction.Action = "https://evil.example.org/api/comments"
	offPage := form
	offPage.PageURL = "https://evil.example.org/comments"

	armed := &config.Engagement{AllowDestructive: true}
	assert.Empty(t, storedXSSProposals([]browserrecon.Form{form}, &config.Engagement{}, pol, true),
		"no proposal without allow_destructive")
	assert.Empty(t, storedXSSProposals([]browserrecon.Form{form}, armed, pol, false),
		"no proposal when the browser pass did not run (there is no captured form)")
	assert.Empty(t, storedXSSProposals([]browserrecon.Form{getForm}, armed, pol, true),
		"a GET form persists nothing")
	assert.Empty(t, storedXSSProposals([]browserrecon.Form{tokenOnly, credentialOnly, noFields}, armed, pol, true),
		"a form with no plausible payload field is skipped")
	assert.Empty(t, storedXSSProposals([]browserrecon.Form{offAction, offPage}, armed, pol, true),
		"an out-of-scope page or form action is skipped")
	assert.Nil(t, storedXSSProposals(nil, armed, pol, true))

	got := storedXSSProposals([]browserrecon.Form{form}, armed, pol, true)
	require.Len(t, got, 1)
	assert.Len(t, plan.Merge(nil, append(got, storedXSSProposals([]browserrecon.Form{form}, armed, pol, true)...)), 1,
		"plan.Merge dedups a form seen on two pages of the crawl")
	it := got[0]
	assert.Equal(t, "stored-xss", it.Class)
	assert.Equal(t, page, it.Target, "the item targets the PAGE the form was rendered from")
	assert.Equal(t, "1", it.Param, "the form's document.forms index rides in Param")
	assert.Equal(t, plan.StatusProposed, it.Status)
	assert.NotEmpty(t, it.ID)
	assert.NotEmpty(t, it.Rationale)
	// Destructive-gated: mutating, switch-gated, and therefore never swept up by
	// `approve --all-safe` nor auto-approved by the model gate.
	assert.True(t, it.Mutating)
	assert.True(t, plan.IsSwitchGated(it.Class))
	assert.False(t, plan.AutoApprovable(it))
	assert.Len(t, plan.Merge(nil, []plan.Item{it, it}), 1, "a re-run never double-adds the item")
}

// The proposal key is the key the execute-phase tool gates on, so an approved item
// actually arms the check (and a read-class reflected-xss approval does not).
func TestStoredXSSProposals_MatchTheToolGate(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"app.example.com"}}, config.PolicyConfig{})
	page := "https://app.example.com/comments"
	form := browserrecon.Form{PageURL: page, Action: "https://app.example.com/api/comments", Method: "POST", Fields: []string{"comment"}, Index: 3}
	got := storedXSSProposals([]browserrecon.Form{form}, &config.Engagement{AllowDestructive: true}, pol, true)
	require.Len(t, got, 1)
	it := got[0]
	it.Status = plan.StatusApproved

	assert.True(t, plan.Matches(it, "stored-xss", page, "3", ""), "the approved item covers (page, form index)")
	assert.False(t, plan.Matches(it, "stored-xss", page, "0", ""), "another form index is not covered")
	assert.False(t, plan.Matches(it, "reflected-xss", page, "3", ""), "the read-class sibling is a different key")
	assert.False(t, plan.Matches(it, "stored-xss", "https://app.example.com/api/comments", "3", ""),
		"the submit endpoint alone is not the gated target")
}
