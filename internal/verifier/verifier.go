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
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/workspace"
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
// exhausted it pauses, so a test that under-scripts fails closed.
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

// ModelVerifier is the big-model gate for full autonomy. The plan gate asks the
// model which proposed tests to approve; the results gate asks whether to
// advance or loop. It never pauses.
//
// Two safety properties live here:
//   - Redaction: every field sent to the model is passed through llm.Redact, and
//     no raw request/response evidence (headers or bodies) is ever sent, so a
//     secret value never reaches the model unredacted.
//   - Default-safe mutation: when AllowMutations is false, any mutating plan item
//     is forced to StatusRejected regardless of the model's answer. The model may
//     approve only non-mutating items.
type ModelVerifier struct {
	P              llm.Provider
	AllowMutations bool
}

const (
	planGateSystem = "You are a security-review gate deciding which proposed penetration tests to approve. " +
		"Each item is a vulnerability class against a target. Approve only tests that are safe and in scope. " +
		"Reply with ONLY a JSON object: {\"approve_all\":bool,\"items\":[{\"id\":\"<id>\",\"approve\":bool}],\"notes\":\"...\"}. " +
		"An item you do not list is treated as not approved."
	resultsGateSystem = "You are a security-review gate deciding whether an engagement may conclude. " +
		"Review the findings. Reply with ONLY a JSON object: {\"action\":\"advance\"} to accept the results, " +
		"or {\"action\":\"loop\",\"to\":\"discover\"|\"execute\",\"notes\":\"...\"} to run another round."
)

// planVerdict is the model's plan-gate reply.
type planVerdict struct {
	ApproveAll bool `json:"approve_all"`
	Items      []struct {
		ID      string `json:"id"`
		Approve bool   `json:"approve"`
	} `json:"items"`
	Notes string `json:"notes"`
}

// ReviewPlan builds a redacted summary of the proposed plan, asks the model which
// items to approve, and writes the resulting statuses back to the plan. Mutating
// items are force-rejected unless AllowMutations is set. It returns advance so the
// engagement proceeds to execute with whatever was approved (possibly nothing).
func (m ModelVerifier) ReviewPlan(ctx context.Context, w *workspace.Workspace) (Decision, error) {
	items, err := loadPlan(w)
	if err != nil {
		return Decision{}, err
	}

	var b strings.Builder
	b.WriteString("Proposed tests:\n")
	proposed := 0
	for _, it := range items {
		if it.Status != plan.StatusProposed {
			continue
		}
		proposed++
		// Every field is redacted; a leaked secret could ride a target's query
		// string (even under an unkeyed param that llm.Redact alone would miss, so
		// redactURL strips the query/fragment/userinfo) or a rationale. No raw
		// request/response evidence is included at all.
		fmt.Fprintf(&b, "- id=%s class=%s target=%s param=%s mutating=%t rationale=%s\n",
			it.ID, llm.Redact(it.Class), redactURL(it.Target), llm.Redact(it.Param),
			it.Mutating, llm.Redact(it.Rationale))
	}
	if proposed == 0 {
		// Nothing to review (e.g. a loop back to execute re-runs an already-decided
		// plan): advance without spending a model call on an empty list.
		return Decision{Action: "advance"}, nil
	}

	resp, err := m.P.Chat(ctx, []llm.Message{
		{Role: "system", Text: planGateSystem},
		{Role: "user", Text: b.String()},
	}, nil)
	if err != nil {
		return Decision{}, err
	}
	var v planVerdict
	if err := parseGateReply(ctx, m.P, resp, planGateSystem, b.String(), &v); err != nil {
		// Fail closed: an unparseable gate reply approves nothing.
		return Decision{}, fmt.Errorf("model verifier: cannot parse plan verdict: %w", err)
	}
	approve := make(map[string]bool, len(v.Items))
	mentioned := make(map[string]bool, len(v.Items))
	for _, item := range v.Items {
		mentioned[item.ID] = true
		approve[item.ID] = item.Approve
	}

	changed := false
	for i := range items {
		it := &items[i]
		if it.Status != plan.StatusProposed {
			continue
		}
		modelApproves := v.ApproveAll
		if mentioned[it.ID] {
			modelApproves = approve[it.ID]
		}
		switch {
		case !modelApproves:
			// An item the model explicitly rejected is rejected; one it simply did
			// not mention stays proposed (never silently approved).
			if mentioned[it.ID] {
				it.Status = plan.StatusRejected
				changed = true
			}
		case it.Mutating && !m.AllowMutations:
			// Default-safe: a mutating item is refused regardless of the model.
			it.Status = plan.StatusRejected
			changed = true
		case plan.IsSwitchGated(it.Class):
			// Switch-gated class (e.g. jwt-forgery): GET-safe yet governed by the
			// allow_destructive master switch, so the model may never auto-approve it
			// — not even under ApproveAll. It stays proposed (needs-explicit-approval),
			// so only an operator's explicit `approve --item` can arm it.
			// plan.IsSwitchGated is the single source of truth here and in the CLI
			// `--all-safe` sweep (AutoApprovable), so both paths treat it the same.
		default:
			it.Status = plan.StatusApproved
			changed = true
		}
	}
	if changed {
		if err := w.SavePlan(items); err != nil {
			return Decision{}, err
		}
	}
	return Decision{Action: "advance", Notes: v.Notes}, nil
}

// ErrUnparseableResults is returned by ModelVerifier.ReviewResults when the
// model's results-gate reply cannot be parsed or is not a recognised decision.
// The results gate fails closed — it does NOT advance into verified — mirroring
// the plan gate, so a garbage reply never rubber-stamps the findings as verified.
var ErrUnparseableResults = errors.New("results gate reply could not be parsed")

// ReviewResults sends a redacted summary of the findings to the model and returns
// its advance/loop decision. It fails closed: a reply that is neither a clean
// advance nor a loop to discover/execute returns ErrUnparseableResults rather
// than advancing, so the engagement is never marked verified on an unparseable or
// unknown gate reply.
func (m ModelVerifier) ReviewResults(ctx context.Context, w *workspace.Workspace) (Decision, error) {
	store, err := w.LoadResults()
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return Decision{}, err
		}
		store = nil
	}

	// A re-verification round has already run and still left findings unverified.
	// Those have no native oracle that could ever prove them, so asking the target
	// again cannot change the outcome — demote them to the manual-review tier and
	// let the engagement conclude instead of looping until the cap.
	if demoted, derr := demoteAfterRepeatVerification(w, store); derr != nil {
		return Decision{}, derr
	} else if demoted > 0 {
		// Re-read so the gate sees the demoted tiers.
		if st, lerr := w.LoadResults(); lerr == nil {
			store = st
		}
	}

	var b strings.Builder
	b.WriteString("Findings:\n")
	if store != nil {
		for _, f := range store.List() {
			// A passive injection-risk concern is terminal: it is a manual-review
			// candidate, not a result to re-verify, so it is never fed through the
			// gate (the gate must not loop the engagement on an unproven concern).
			if f.Verification == "concern" {
				continue
			}
			// Only summary fields, each redacted; the endpoint is a URL (a native
			// finding's endpoint can embed a leaked secret in its query, e.g. a
			// frontend secret's source URL), so it goes through redactURL. Raw
			// request/response evidence (headers, bodies, notes) is never sent.
			fmt.Fprintf(&b, "- class=%s severity=%s endpoint=%s unverified=%t active=%t\n  title=%s\n  consequence=%s\n  remediation=%s\n",
				llm.Redact(f.Class), llm.Redact(f.Severity), redactURL(f.Endpoint),
				f.Unverified, f.Active, llm.Redact(f.Title), llm.Redact(f.Consequence), llm.Redact(f.Remediation))
		}
	}

	resp, err := m.P.Chat(ctx, []llm.Message{
		{Role: "system", Text: resultsGateSystem},
		{Role: "user", Text: b.String()},
	}, nil)
	if err != nil {
		return Decision{}, err
	}
	var d Decision
	if err := parseGateReply(ctx, m.P, resp, resultsGateSystem, b.String(), &d); err != nil {
		// Fail closed: an unparseable gate reply must not advance into verified.
		return Decision{}, fmt.Errorf("%w: %v", ErrUnparseableResults, err)
	}
	switch {
	case d.Action == "advance":
		return Decision{Action: "advance", Notes: d.Notes}, nil
	case d.Action == "loop" && (d.To == "discover" || d.To == "execute"):
		return Decision{Action: "loop", To: d.To, Notes: d.Notes}, nil
	default:
		// An unknown action, a pause, or a loop to an invalid target is not a
		// recognised decision: fail closed and do not advance.
		return Decision{}, fmt.Errorf("%w: unrecognised action %q (to=%q)", ErrUnparseableResults, d.Action, d.To)
	}
}

// demoteAfterRepeatVerification demotes still-unverified findings to the
// manual-review tier when the engagement has ALREADY looped back for
// re-verification once. It returns how many findings were demoted (0 = nothing
// to do, the normal first-pass behaviour).
//
// Rationale: an unverified finding is one no native oracle could prove. Ordering
// another execute round can only re-observe it, not prove it, so the previous
// behaviour looped until the engagement's loop cap and (in a measured live run)
// consumed the whole token budget on an impossible order. One attempt is honoured;
// after that the finding stays visible as a concern and the run proceeds.
func demoteAfterRepeatVerification(w *workspace.Workspace, store *finding.Store) (int, error) {
	if store == nil || w == nil {
		return 0, nil
	}
	if w.State.Loopbacks <= 0 {
		return 0, nil
	}
	// Only a loop-back recorded by the VERIFY gate counts: a plan-gate loop is a
	// different situation entirely.
	last := w.State.LoopHistory
	if len(last) == 0 || last[len(last)-1].Gate != "verify" {
		return 0, nil
	}
	n := store.DemoteUnverifiedToConcerns()
	if n == 0 {
		return 0, nil
	}
	if err := w.SaveResults(store); err != nil {
		return 0, err
	}
	return n, nil
}

// loadPlan returns the plan items, treating a missing plan file as empty.
func loadPlan(w *workspace.Workspace) ([]plan.Item, error) {
	items, err := w.LoadPlan()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return items, nil
}

// redactURL returns a URL field safe to send to the model: scheme, host and path
// only, with the query, fragment and userinfo dropped (where a leaked token may
// ride under an unkeyed name that llm.Redact cannot recognise), then run through
// llm.Redact as a secondary net over the surviving path. A value that does not
// parse as a URL is still stripped of any ?/# tail before redaction.
func redactURL(raw string) string {
	s := strings.TrimSpace(raw)
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		clean := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
		return llm.Redact(clean.String())
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	return llm.Redact(s)
}

// jsonOnlyNudge is appended as a final user turn when a gate reply fails to
// parse: reasoning models occasionally spend their whole output budget on
// chain-of-thought and return empty or prose-only content, and one strict
// reminder is enough in practice to get the JSON decision.
const jsonOnlyNudge = "Your previous reply could not be parsed as a JSON object " +
	"(it was empty, truncated, or wrapped in prose). Reply again with ONLY one " +
	"JSON object matching the required schema — no prose, no code fences, no commentary."

// parseGateReply decodes a gate decision from resp, retrying the exchange once
// with jsonOnlyNudge when the first reply does not parse. It fails closed: the
// decision is only ever returned from a successfully parsed reply.
func parseGateReply(ctx context.Context, p llm.Provider, resp llm.Response, system, user string, v any) error {
	if err := parseJSONObject(resp.Text, v); err == nil {
		return nil
	}
	msgs := []llm.Message{
		{Role: "system", Text: system},
		{Role: "user", Text: user},
	}
	// Echo the failed reply so the model can correct itself; skip the turn when
	// it was empty (an empty assistant message is rejected by some providers).
	if strings.TrimSpace(resp.Text) != "" {
		msgs = append(msgs, llm.Message{Role: "assistant", Text: resp.Text})
	}
	msgs = append(msgs, llm.Message{Role: "user", Text: jsonOnlyNudge})
	retry, err := p.Chat(ctx, msgs, nil)
	if err != nil {
		return err
	}
	return parseJSONObject(retry.Text, v)
}

// fenceJSONRe matches a fenced code block whose content starts with '{' (the
// model's intended JSON payload when it wraps the decision in markdown).
var fenceJSONRe = regexp.MustCompile("(?s)```[a-zA-Z]*\\s*(\\{.*?\\})\\s*```")

// parseJSONObject extracts a JSON object from s and unmarshals it into v,
// tolerating the shapes gate replies arrive in: a markdown-fenced block, an
// object embedded in surrounding prose (including prose with stray braces
// after it), and the plain first-'{'-to-last-'}' span.
func parseJSONObject(s string, v any) error {
	if m := fenceJSONRe.FindStringSubmatch(s); len(m) == 2 {
		if err := json.Unmarshal([]byte(m[1]), v); err == nil {
			return nil
		}
	}
	// Decode from each '{' candidate: json.Decoder stops at the end of the first
	// complete value, so trailing prose (even containing '}') cannot corrupt it.
	for i := 0; i < len(s); i++ {
		if s[i] != '{' {
			continue
		}
		var raw json.RawMessage
		if err := json.NewDecoder(strings.NewReader(s[i:])).Decode(&raw); err != nil {
			continue
		}
		if err := json.Unmarshal(raw, v); err == nil {
			return nil
		}
	}
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end < start {
		return fmt.Errorf("no JSON object found")
	}
	return json.Unmarshal([]byte(s[start:end+1]), v)
}
