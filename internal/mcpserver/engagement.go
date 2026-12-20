// Package mcpserver exposes one aipentest engagement over MCP.
package mcpserver

import (
	"context"
	"errors"
	"log"

	"github.com/cntunglam/rat/internal/agent"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
)

// Engagement is the shared state behind every MCP tool call: one policy, HTTP
// engine, discovered surface, finding store and execute-phase agent.
type Engagement struct {
	Agent   *agent.Agent
	Store   *finding.Store
	Surface recon.Surface
	Pol     *policy.Engine
	Eng     *httpengine.Engine
	Cfg     *config.Engagement
	// Promptable registers the runtime config tools (set_scope, set_target,
	// add_account, set_destructive, engagement_status). Off by default; the
	// promptable bootstrap path turns it on before New.
	Promptable bool
}

// noopProvider satisfies llm.Provider. The MCP client is the loop, so the
// agent's model is never called; DispatchTool bypasses it.
type noopProvider struct{}

func (noopProvider) Chat(context.Context, []llm.Message, []llm.ToolDef) (llm.Response, error) {
	return llm.Response{}, errors.New("mcpserver: no LLM provider; the MCP client drives tool calls")
}

// NewEngagement builds the engagement the way the CLI discover path does, then
// wraps it in an execute-phase agent (gates enforce). A discovery error is
// logged (redacted) and degrades to an empty surface.
func NewEngagement(ctx context.Context, cfg *config.Engagement) (*Engagement, error) {
	if cfg == nil {
		return nil, errors.New("mcpserver: nil engagement config")
	}
	// Mirrors config.Load: never run destructive checks against production, even
	// if a caller built the config without Load.
	if cfg.AllowDestructive && cfg.IsProduction {
		return nil, errors.New("mcpserver: allow_destructive and is_production are mutually exclusive")
	}
	// Mirrors the CLI's checkProduction: refuse, or warn loudly, before any request.
	if cfg.IsProduction {
		if cfg.RefuseOnProduction {
			return nil, errors.New("mcpserver: refusing to run: target is production and refuse_on_production is set")
		}
		log.Printf("WARNING: target is flagged as PRODUCTION (%q); proceed with extreme care", llm.Redact(cfg.Name))
	}
	pol := policy.New(cfg.Scope, cfg.Policy)
	eng := httpengine.New(cfg.Accounts, pol, cfg.Budgets.MaxRequests)
	// A promptable bootstrap engagement has no targets yet; discovery runs on
	// set_target instead.
	var surface recon.Surface
	if !cfg.Promptable {
		var err error
		surface, err = recon.Discover(ctx, eng, cfg.Targets, cfg.APISpecPath)
		if err != nil {
			log.Printf("mcpserver: discovery failed, continuing with empty surface: %s", llm.Redact(err.Error()))
			surface = recon.Surface{}
		}
	}
	store := finding.NewStore()
	ag := agent.New(noopProvider{}, eng, store, surface, cfg.Accounts, cfg.Budgets, pol, cfg.Targets, cfg.SourceRepoPath, nil, agent.NetworkOptions{}, agent.PhaseOptions{Phase: "execute", AllowDestructive: cfg.AllowDestructive, AllTools: true, Promptable: cfg.Promptable, JWTPublicKey: cfg.JWTPublicKey})
	return &Engagement{Agent: ag, Store: store, Surface: surface, Pol: pol, Eng: eng, Cfg: cfg, Promptable: cfg.Promptable}, nil
}
