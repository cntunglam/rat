// Package verifier gates the transitions between engagement phases. A Verifier
// decides, at the plan gate (before execute) and the results gate (after
// execute), whether the engagement advances, loops back to an earlier phase, or
// pauses for human action. The human implementation keeps a person in the loop;
// the fake replays scripted decisions for tests.
package verifier

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/lamcao/aipentest/internal/workspace"
)

// VerdictFile is the name of the file the verify command writes and a
// HumanVerifier reads to learn the operator's results-gate decision.
const VerdictFile = "verdict.json"

// Decision is a gate outcome. Action is "advance", "loop" or "pause". To is the
// phase command name to loop back to ("discover" or "execute") when looping.
type Decision struct {
	Action string `json:"action"`
	To     string `json:"to,omitempty"`
	Notes  string `json:"notes,omitempty"`
}

// Verifier decides whether an engagement may cross a phase gate.
type Verifier interface {
	// ReviewPlan gates entry to the execute phase.
	ReviewPlan(ctx context.Context, w *workspace.Workspace) (Decision, error)
	// ReviewResults gates the engagement after execute (advance, loop or pause).
	ReviewResults(ctx context.Context, w *workspace.Workspace) (Decision, error)
}

// HumanVerifier keeps a human in the loop. It never auto-advances a plan: it
// advances only once the operator has run `approve --done` (Phase ==
// PhasePlanApproved), and it reads the results-gate decision from the verdict
// file the operator writes with the verify command.
type HumanVerifier struct{}

// ReviewPlan advances only when the operator has approved the plan; otherwise it
// pauses so a human must act before any intrusive test runs.
func (HumanVerifier) ReviewPlan(_ context.Context, w *workspace.Workspace) (Decision, error) {
	if w.State.Phase == workspace.PhasePlanApproved {
		return Decision{Action: "advance"}, nil
	}
	return Decision{Action: "pause"}, nil
}

// ReviewResults returns the decision the operator recorded in the verdict file.
// When no verdict has been written it pauses, so the engagement never advances
// or loops without an explicit human decision.
func (HumanVerifier) ReviewResults(_ context.Context, w *workspace.Workspace) (Decision, error) {
	path := filepath.Join(w.Dir, VerdictFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Decision{Action: "pause"}, nil
	}
	if err != nil {
		return Decision{}, err
	}
	var d Decision
	if err := json.Unmarshal(data, &d); err != nil {
		return Decision{}, err
	}
	return d, nil
}

// FakeVerifier pops scripted decisions in order, for tests. When a list is
// exhausted it pauses, so a test that under-scripts fails closed rather than
// looping.
type FakeVerifier struct {
	Plan    []Decision
	Results []Decision
}

// ReviewPlan returns the next scripted plan decision, or pause when exhausted.
func (f *FakeVerifier) ReviewPlan(context.Context, *workspace.Workspace) (Decision, error) {
	return pop(&f.Plan), nil
}

// ReviewResults returns the next scripted results decision, or pause when exhausted.
func (f *FakeVerifier) ReviewResults(context.Context, *workspace.Workspace) (Decision, error) {
	return pop(&f.Results), nil
}

func pop(list *[]Decision) Decision {
	if len(*list) == 0 {
		return Decision{Action: "pause"}
	}
	d := (*list)[0]
	*list = (*list)[1:]
	return d
}
