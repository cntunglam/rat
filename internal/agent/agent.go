// Package agent runs the LLM tool-calling loop that drives the pentest.
package agent

import (
	"context"
	"errors"
	"fmt"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/llm"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/lamcao/aipentest/internal/recon"
	"github.com/lamcao/aipentest/internal/toolexec"
)

const systemPrompt = "You are an authorized security tester. Use the tools to find and verify broken access control and exposed secrets, then record verified findings with record_finding. Stop when done."

// maxIterations is a hard cap on model turns, independent of all budgets.
// recon and record_finding consume no engine request budget, so without this
// a model looping on them (with MaxTokens/MaxDuration unset) would never stop.
const maxIterations = 100

// Outcome values describe why Run stopped, for operator-visible reporting.
const (
	OutcomeCompleted     = "completed (model finished)"
	OutcomeRequestBudget = "stopped: request budget exhausted"
	OutcomeTokenBudget   = "stopped: token budget exhausted"
	OutcomeDuration      = "stopped: duration/context limit reached"
	OutcomeIterationCap  = "stopped: iteration cap reached"
	OutcomeTruncated     = "stopped: model output truncated (max tokens)"
	OutcomeRefused       = "stopped: model refused"
	OutcomeProviderLimit = "stopped: provider limit reached"
	OutcomeProviderError = "stopped: provider error"
)

// Agent drives the model against the target within budgets.
type Agent struct {
	p        llm.Provider
	eng      *httpengine.Engine
	store    *finding.Store
	surface  recon.Surface
	accounts []config.Account
	budgets  config.Budgets

	pol            *policy.Engine
	targets        []string
	sourceRepoPath string
	runner         toolexec.Runner

	candidates   []finding.Finding // raw findings returned by native checks
	lastEvidence []finding.Evidence
	outcome      string
}

// Outcome reports why the last Run stopped. It is only meaningful after Run
// returns; before any run it reports completion.
func (a *Agent) Outcome() string {
	if a.outcome == "" {
		return OutcomeCompleted
	}
	return a.outcome
}

// New builds an Agent.
func New(p llm.Provider, eng *httpengine.Engine, store *finding.Store, surface recon.Surface, accounts []config.Account, budgets config.Budgets, pol *policy.Engine, targets []string, sourceRepoPath string, runner toolexec.Runner) *Agent {
	if runner == nil {
		runner = toolexec.NewExecRunner()
	}
	return &Agent{p: p, eng: eng, store: store, surface: surface, accounts: accounts, budgets: budgets,
		pol: pol, targets: targets, sourceRepoPath: sourceRepoPath, runner: runner}
}

// estimateTokens is a rough chars/4 estimate; providers expose no usage.
func estimateTokens(s string) int { return (len(s) + 3) / 4 }

// Run executes the loop until the model stops calling tools or a budget is hit.
// Budget exhaustion (requests, duration, tokens) ends the run cleanly with nil.
func (a *Agent) Run(ctx context.Context) error {
	if a.budgets.MaxDuration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.budgets.MaxDuration)
		defer cancel()
	}
	tools := toolDefs()
	accts := "Accounts:"
	for _, ac := range a.accounts {
		accts += fmt.Sprintf(" %s(role=%s)", ac.ID, ac.Role)
	}
	msgs := []llm.Message{
		{Role: "system", Text: systemPrompt},
		{Role: "user", Text: accts},
	}
	tokens := 0
	for _, m := range msgs {
		tokens += estimateTokens(m.Text)
	}
	for iter := 0; iter < maxIterations; iter++ {
		if a.budgets.MaxTokens > 0 && tokens > a.budgets.MaxTokens {
			a.outcome = OutcomeTokenBudget
			return nil
		}
		resp, err := a.p.Chat(ctx, msgs, tools)
		if err != nil {
			if ctx.Err() != nil {
				a.outcome = OutcomeDuration
				return nil
			}
			if errors.Is(err, llm.ErrProviderLimit) {
				a.outcome = OutcomeProviderLimit
				return nil
			}
			// A genuine, non-recoverable provider error: record a distinct
			// outcome so a failed run is never reported as "completed".
			a.outcome = OutcomeProviderError
			return fmt.Errorf("llm chat: %w", err)
		}
		// Prefer provider-reported usage; fall back to chars/4 when absent.
		realUsage := resp.Usage.InputTokens+resp.Usage.OutputTokens > 0
		if realUsage {
			tokens += resp.Usage.InputTokens + resp.Usage.OutputTokens
		} else {
			tokens += estimateTokens(resp.Text)
		}
		if len(resp.ToolCalls) == 0 {
			switch resp.StopReason {
			case "", llm.StopEndTurn:
				a.outcome = OutcomeCompleted
			case llm.StopMaxTokens:
				a.outcome = OutcomeTruncated
			case llm.StopRefusal:
				a.outcome = OutcomeRefused
			default:
				a.outcome = OutcomeProviderLimit
			}
			return nil
		}
		msgs = append(msgs, llm.Message{Role: "assistant", Text: resp.Text, ToolCalls: resp.ToolCalls, Native: resp.Native})
		for _, tc := range resp.ToolCalls {
			if !realUsage {
				tokens += estimateTokens(string(tc.Args))
			}
			out, err := a.dispatch(ctx, tc)
			if err != nil {
				if isBudget(err) {
					a.outcome = OutcomeRequestBudget
					return nil
				}
				if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
					a.outcome = OutcomeDuration
					return nil
				}
				out = "error: " + err.Error()
			}
			// Secondary net over error strings, Notes and URLs; evidence and
			// recon secrets are already redacted structurally in dispatch.
			out = llm.Redact(out)
			if !realUsage {
				tokens += estimateTokens(out)
			}
			msgs = append(msgs, llm.Message{Role: "tool", Text: out, ToolCallID: tc.ID})
		}
		if ctx.Err() != nil {
			a.outcome = OutcomeDuration
			return nil
		}
	}
	a.outcome = OutcomeIterationCap
	return nil // iteration cap reached
}
