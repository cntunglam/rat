package report

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cntunglam/rat/internal/finding"
)

// An unverified finding must never assert proof: the deliverable cannot say
// "Verified readable" while carrying an unverified tier.
func TestSoftenUnverified_RewritesAssertions(t *testing.T) {
	in := []finding.Finding{{
		Title:       "Public directory listing exposes documents",
		Consequence: "Verified readable: the confidential document and a KeePass vault were confirmed downloadable.",
		Unverified:  true,
	}}
	out := SoftenUnverified(in)
	got := out[0].Consequence
	assert.False(t, strings.Contains(strings.ToLower(got), "verified"), "no unproven 'verified' claim may survive: %q", got)
	assert.False(t, strings.Contains(strings.ToLower(got), "confirmed"), "no unproven 'confirmed' claim may survive: %q", got)
	assert.True(t, strings.HasPrefix(got, unverifiedPrefix), "the consequence states the tier: %q", got)
	assert.Contains(t, got, "reported")
}

// Proven findings are untouched, and the transformation is idempotent.
func TestSoftenUnverified_LeavesProvenAndIsIdempotent(t *testing.T) {
	proven := finding.Finding{Consequence: "Verified readable: the data was returned.", Unverified: false}
	out := SoftenUnverified([]finding.Finding{proven})
	assert.Equal(t, proven.Consequence, out[0].Consequence, "a proven finding keeps its wording")

	once := SoftenUnverified([]finding.Finding{{Consequence: "Verified readable data.", Unverified: true}})
	twice := SoftenUnverified(once)
	assert.Equal(t, once[0].Consequence, twice[0].Consequence, "softening is idempotent")
	assert.Equal(t, 1, strings.Count(twice[0].Consequence, unverifiedPrefix))
}

// The rendered artifact carries the softened text.
func TestRender_UnverifiedFindingDoesNotClaimProof(t *testing.T) {
	store := finding.NewStore()
	store.Add(t.Context(), finding.Finding{
		Title: "Directory listing", Class: "exposed-directory", Severity: "high",
		Endpoint: "http://h/ftp/", Active: false, Unverified: true,
		Consequence: "Verified readable: confidential documents are downloadable.",
	})
	dir := t.TempDir()
	require := func(err error) {
		if err != nil {
			t.Fatalf("render: %v", err)
		}
	}
	require(Render(store, RunStats{}, dir))
	md, err := os.ReadFile(dir + "/report.md")
	require(err)
	body := strings.ToLower(string(md))
	assert.NotContains(t, body, "verified readable", "the artifact must not assert the unproven claim")
	assert.Contains(t, body, "reported (not proven by a check)")
}
