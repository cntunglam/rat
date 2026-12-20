package plan

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestSweepBudgetRequests pins the deterministic injection sweep's budget share:
// at most 40% of the requests remaining, with exact integer arithmetic (floored,
// so the reservation can never exceed its share) and no error when nothing is
// left.
func TestSweepBudgetRequests(t *testing.T) {
	for _, tc := range []struct {
		remaining, want int
	}{
		{0, 0},   // no budget: the sweep proposes nothing, and that is not an error
		{-10, 0}, // a negative remainder reserves nothing
		{1, 0},
		{2, 0},
		{4, 1},
		{5, 2},
		{7, 2},     // 2.8 floored
		{10, 4},    // an exact 40%
		{600, 240}, // 900 total minus 300 used
		{1000, 400},
	} {
		assert.Equal(t, tc.want, SweepBudgetRequests(tc.remaining), "remaining=%d", tc.remaining)
	}
}
