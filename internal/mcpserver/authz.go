package mcpserver

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/lamcao/aipentest/internal/agent"
)

// nonDestructiveApproval is the phase-1 approval source: non-destructive checks
// self-authorize; destructive ones are always refused until phase 2 adds
// elicitation.
func nonDestructiveApproval(req agent.GateRequest) bool {
	return !req.Destructive
}

// dispatcher runs tool calls against one engagement. The mutex means one check
// is in flight at a time per engagement: the agent, request budget and finding
// store are shared state, and checks must not interleave.
type dispatcher struct {
	eng *Engagement
	mu  sync.Mutex
}

func (d *dispatcher) call(ctx context.Context, name string, rawArgs json.RawMessage) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.eng.Agent.SetApprovalSource(nonDestructiveApproval)
	return d.eng.Agent.DispatchTool(ctx, name, rawArgs)
}
