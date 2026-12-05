package mcpserver

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/cntunglam/rat/internal/agent"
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
	// pending maps an approvalKey tuple to the single server-issued nonce that
	// is currently awaiting a human answer. Guarded by mu (elicit runs inside
	// call). A nonce is consumed on use so an approval is single-use.
	pending map[string]string

	// Config-tool state, guarded by mu. approvedIn is the cumulative set of
	// in-scope entries a human approved this session (never shrinks);
	// approvedOut is the out_of_scope set currently in force. Both are the
	// priors handed to isWidening, so every prior exclusion and approval counts.
	cfgInit     bool
	approvedIn  []string
	approvedOut []string
	curIn       []string
	curOut      []string
	targets     []string
	accountIDs  []string
	destructive bool
}

// initCfgState seeds the config-tool state from the server-launch config the
// first time it is needed. Caller holds mu.
func (d *dispatcher) initCfgState() {
	if d.cfgInit {
		return
	}
	d.cfgInit = true
	if d.eng == nil || d.eng.Cfg == nil {
		return
	}
	c := d.eng.Cfg
	d.approvedIn = append([]string(nil), c.Scope.InScope...)
	d.approvedOut = append([]string(nil), c.Scope.OutOfScope...)
	d.curIn, d.curOut = d.approvedIn, d.approvedOut
	d.targets = append([]string(nil), c.Targets...)
	for _, a := range c.Accounts {
		d.accountIDs = append(d.accountIDs, a.ID)
	}
	d.destructive = c.AllowDestructive
}

// call installs the hybrid approval source (backed by elicit for destructive
// gates) and dispatches under one mutex hold. The agent's allow_destructive
// interlock runs before any gate, so elicit is only reached when the operator
// enabled the switch.
func (d *dispatcher) call(ctx context.Context, name string, rawArgs json.RawMessage, elicit func(agent.GateRequest) (bool, error)) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.eng.Agent.SetApprovalSource(d.hybridApproval(elicit))
	return d.eng.Agent.DispatchTool(ctx, name, rawArgs)
}

// allowlisted reports whether (class,target) is pre-approved in the
// server-launch config. The MCP client can never influence this list.
func (d *dispatcher) allowlisted(class, target string) bool {
	if d.eng == nil || d.eng.Cfg == nil {
		return false
	}
	for _, a := range d.eng.Cfg.MCPAllowlist {
		if a.Class == class && a.Target == target {
			return true
		}
	}
	return false
}

// hybridApproval is the phase-2 approval source. Non-destructive checks
// self-authorize. A destructive check is approved if its (class,target) is on
// the config allowlist (no round-trip), otherwise only if elicit returns
// (true, nil). An elicit error refuses. It replaces the human-yes source only;
// the agent's allow_destructive interlock still applies.
func (d *dispatcher) hybridApproval(elicit func(agent.GateRequest) (bool, error)) func(agent.GateRequest) bool {
	return func(req agent.GateRequest) bool {
		if !req.Destructive {
			return true
		}
		if d.allowlisted(req.Class, req.Target) {
			return true
		}
		ok, err := elicit(req)
		return err == nil && ok
	}
}
