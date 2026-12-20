package report

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSweepCoverage_Line pins the exact coverage wording the report prints, so
// a reader can always tell how much of the candidate surface was reached.
func TestSweepCoverage_Line(t *testing.T) {
	assert.Equal(t,
		"injection sweep: 5 of 9 candidate params exercised (budget-capped: 4 skipped)",
		SweepCoverage{Candidates: 9, Exercised: 5}.Line())
	assert.Equal(t,
		"injection sweep: 9 of 9 candidate params exercised (budget-capped: 0 skipped)",
		SweepCoverage{Candidates: 9, Exercised: 9}.Line())
	assert.Empty(t, SweepCoverage{}.Line(), "no sweep: no line")
	assert.Equal(t,
		"injection sweep: 0 of 3 candidate params exercised (budget-capped: 3 skipped)",
		SweepCoverage{Candidates: 3}.Line())
}

// TestRender_InjectionSweepCoverageLine pins that the line reaches both report
// artifacts when a sweep ran, and is absent when it did not.
func TestRender_InjectionSweepCoverageLine(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, Render(sampleStore(), RunStats{InjectionSweep: SweepCoverage{Candidates: 4, Exercised: 3}}, dir))
	line := "injection sweep: 3 of 4 candidate params exercised (budget-capped: 1 skipped)"
	assert.Contains(t, read(t, dir, "report.md"), line)
	assert.Contains(t, read(t, dir, "report.html"), line)

	plain := filepath.Join(t.TempDir(), "out")
	require.NoError(t, Render(sampleStore(), RunStats{}, plain))
	assert.NotContains(t, read(t, plain, "report.md"), "injection sweep:")
}
