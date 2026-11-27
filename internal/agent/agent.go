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
	"github.com/lamcao/aipentest/internal/recon"
)

const systemPrompt = "You are an authorized security tester. Use the tools to find and verify broken access control and exposed secrets, then record verified findings with record_finding. Stop when done."

// maxIterations is a hard cap on model turns, independent of all budgets.
// recon and record_finding consume no engine request budget, so without this
// a model looping on them (with MaxTokens/MaxDuration unset) would never stop.
const maxIterations = 100

// Agent drives the model against the target within budgets.
type Agent struct {
	p        llm.Provider
	eng      *httpengine.Engine
	store    *finding.Store
	surface  recon.Surface
	accounts []config.Account
	budgets  config.Budgets

	candidates   []finding.Finding // raw findings returned by native checks
	lastEvidence []finding.Evidence
}

// New builds an Agent.
func New(p llm.Provider, eng *httpengine.Engine, store *finding.Store, surface recon.Surface, accounts []config.Account, budgets config.Budgets) *Agent {
	return &Agent{p: p, eng: eng, store: store, surface: surface, accounts: accounts, budgets: budgets}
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
			return nil
		}
		resp, err := a.p.Chat(ctx, msgs, tools)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("llm chat: %w", err)
		}
		tokens += estimateTokens(resp.Text)
		if len(resp.ToolCalls) == 0 {
			return nil
		}
		msgs = append(msgs, llm.Message{Role: "assistant", Text: resp.Text})
		for _, tc := range resp.ToolCalls {
			tokens += estimateTokens(string(tc.Args))
			out, err := a.dispatch(tc)
			if err != nil {
				if isBudget(err) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
					return nil
				}
				out = "error: " + err.Error()
			}
			out = llm.Redact(out)
			tokens += estimateTokens(out)
			msgs = append(msgs, llm.Message{Role: "tool", Text: out, ToolCallID: tc.ID})
		}
		if ctx.Err() != nil {
			return nil
		}
	}
	return nil // iteration cap reached
}
