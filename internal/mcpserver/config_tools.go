package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/cntunglam/rat/internal/agent"
	"github.com/cntunglam/rat/internal/config"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Config tools mutate the engagement at runtime. They are handled here, in the
// mcpserver layer, and call the agent setters DIRECTLY. They must never go
// through Agent.DispatchTool: dispatch holds the non-reentrant agent mutex that
// the setters also take, so routing through it would self-deadlock.
//
// Elicitation text is rendered only from parsed, validated values. Free text
// from the agent is never placed in a message.

type setScopeArgs struct {
	InScope    []string `json:"in_scope,omitempty" jsonschema:"complete in-scope host list (replaces the current list); widening needs human approval"`
	OutOfScope []string `json:"out_of_scope,omitempty" jsonschema:"complete out-of-scope host list (replaces the current list); removing an entry needs human approval"`
}

type setTargetArgs struct {
	Targets []string `json:"targets" jsonschema:"absolute http(s) URLs to test; each must already be in scope. Triggers discovery."`
}

type addAccountArgs struct {
	ID          string `json:"id" jsonschema:"account identifier (letters, digits, . _ -)"`
	Role        string `json:"role,omitempty" jsonschema:"account role, e.g. user or admin"`
	BearerToken string `json:"bearer_token,omitempty" jsonschema:"bearer token for this account; never shown to the approver"`
}

type setDestructiveArgs struct {
	Enabled bool `json:"enabled" jsonschema:"true to enable destructive checks (human must assert non-production); false to disable"`
}

var (
	scopeEntryRe = regexp.MustCompile(`^[A-Za-z0-9*._:/\[\]-]{1,253}$`)
	identRe      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

const maxListLen = 50

func validateScopeList(kind string, list []string) error {
	if kind == "in_scope" && len(list) == 0 {
		return fmt.Errorf("in_scope is required: provide the complete in-scope host list")
	}
	if len(list) > maxListLen {
		return fmt.Errorf("%s: too many entries (max %d)", kind, maxListLen)
	}
	for _, e := range list {
		if !scopeEntryRe.MatchString(e) {
			return fmt.Errorf("%s: invalid entry %q (hostnames, wildcards and CIDRs only)", kind, e)
		}
	}
	return nil
}

func toolErr(msg string) (*mcp.CallToolResult, any, error) {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "refused: " + msg}}}, nil, nil
}

func toolOK(msg string) (*mcp.CallToolResult, any, error) {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: msg}}}, nil, nil
}

// confirm asks the human via the shared single-use approval path. It returns
// (done, result): when done is true the caller must return result (the client
// has not answered yet, or declined).
func (d *dispatcher) confirm(req *mcp.CallToolRequest, name, keyMaterial, message string) (bool, *mcp.CallToolResult) {
	ap := newApprover(d, req, name)
	if ap.ask(approvalKey(name, agent.GateRequest{Class: name, Target: keyMaterial}), message) {
		return false, nil
	}
	if len(ap.pending) > 0 {
		return true, &mcp.CallToolResult{InputRequests: ap.pending}
	}
	return true, &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "refused: not approved by the human"}}}
}

func quoteList(l []string) string {
	if len(l) == 0 {
		return "(none)"
	}
	return strings.Join(l, ", ")
}

func diff(newList, prior []string) []string {
	have := toSet(prior)
	var out []string
	for _, e := range newList {
		if !have[e] {
			out = append(out, e)
		}
	}
	return out
}

func (d *dispatcher) setScope(_ context.Context, req *mcp.CallToolRequest, in setScopeArgs) (*mcp.CallToolResult, any, error) {
	if err := validateScopeList("in_scope", in.InScope); err != nil {
		return toolErr(err.Error())
	}
	if err := validateScopeList("out_of_scope", in.OutOfScope); err != nil {
		return toolErr(err.Error())
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.initCfgState()
	approved := false
	if isWidening(d.approvedIn, d.approvedOut, in.InScope, in.OutOfScope) {
		added := diff(in.InScope, d.approvedIn)
		removed := diff(d.approvedOut, in.OutOfScope)
		msg := fmt.Sprintf("Approve WIDENING engagement scope? New in-scope hosts: %s. Out-of-scope exclusions removed: %s. Resulting in-scope: %s; out-of-scope: %s.",
			quoteList(added), quoteList(removed), quoteList(in.InScope), quoteList(in.OutOfScope))
		km := "in=" + strings.Join(in.InScope, ",") + ";out=" + strings.Join(in.OutOfScope, ",")
		if done, res := d.confirm(req, "set_scope", km, msg); done {
			return res, nil, nil
		}
		approved = true
	}
	d.eng.Agent.SetScope(in.InScope, in.OutOfScope)
	d.curIn, d.curOut = append([]string(nil), in.InScope...), append([]string(nil), in.OutOfScope...)
	d.approvedIn = append(d.approvedIn, diff(in.InScope, d.approvedIn)...)
	d.approvedOut = append([]string(nil), in.OutOfScope...)
	if approved && d.eng.Cfg != nil {
		d.eng.Cfg.AuthorizationAck = true
	}
	return toolOK(fmt.Sprintf("scope set: in-scope %s; out-of-scope %s", quoteList(in.InScope), quoteList(in.OutOfScope)))
}

func (d *dispatcher) setTarget(_ context.Context, _ *mcp.CallToolRequest, in setTargetArgs) (*mcp.CallToolResult, any, error) {
	if len(in.Targets) == 0 || len(in.Targets) > maxListLen {
		return toolErr("targets: provide 1-50 URLs")
	}
	for _, t := range in.Targets {
		u, err := url.Parse(t)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return toolErr("targets: each must be an absolute http(s) URL")
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.initCfgState()
	if err := d.eng.Agent.SetTargets(in.Targets); err != nil {
		return toolErr(sanitizeErr(err))
	}
	d.targets = append([]string(nil), in.Targets...)
	d.destructive = d.eng.Agent.AllowDestructive() // a host change turns it off
	return toolOK(fmt.Sprintf("targets set (%d); recon configured: %v", len(in.Targets), d.eng.Agent.Configured()))
}

func (d *dispatcher) addAccount(_ context.Context, req *mcp.CallToolRequest, in addAccountArgs) (*mcp.CallToolResult, any, error) {
	if !identRe.MatchString(in.ID) {
		return toolErr("id: letters, digits, '.', '_' and '-' only (max 64)")
	}
	if in.Role != "" && !identRe.MatchString(in.Role) {
		return toolErr("role: letters, digits, '.', '_' and '-' only (max 64)")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.initCfgState()
	role := in.Role
	if role == "" {
		role = "(none)"
	}
	// The token is deliberately absent from both the message and the key.
	msg := fmt.Sprintf("Approve adding test account %q with role %q? Its credential will be sent to in-scope targets.", in.ID, role)
	if done, res := d.confirm(req, "add_account", "id="+in.ID+";role="+in.Role, msg); done {
		return res, nil, nil
	}
	d.eng.Agent.AddAccount(config.Account{ID: in.ID, Role: in.Role, BearerToken: in.BearerToken})
	if !contains(d.accountIDs, in.ID) {
		d.accountIDs = append(d.accountIDs, in.ID)
	}
	return toolOK(fmt.Sprintf("account %q added", in.ID))
}

func (d *dispatcher) setDestructive(_ context.Context, req *mcp.CallToolRequest, in setDestructiveArgs) (*mcp.CallToolResult, any, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.initCfgState()
	if !in.Enabled {
		d.eng.Agent.SetAllowDestructive(false)
		d.destructive = false
		return toolOK("destructive checks disabled")
	}
	// Hard block before any elicitation: production can never be approved.
	if d.eng.Cfg != nil && d.eng.Cfg.IsProduction {
		return toolErr("engagement is flagged is_production; destructive checks cannot be enabled")
	}
	if len(d.targets) == 0 {
		return toolErr("no target set; call set_target before enabling destructive checks")
	}
	var hosts []string
	for _, t := range d.targets {
		if u, err := url.Parse(t); err == nil && u.Host != "" {
			hosts = append(hosts, u.Scheme+"://"+u.Host)
		}
	}
	msg := fmt.Sprintf("Enable DESTRUCTIVE checks (may mutate state) against %s? Only approve if you assert these targets are non-production.", quoteList(hosts))
	if done, res := d.confirm(req, "set_destructive", "targets="+strings.Join(hosts, ","), msg); done {
		return res, nil, nil
	}
	d.eng.Agent.SetAllowDestructive(true)
	d.destructive = true
	return toolOK("destructive checks enabled (each destructive check still needs its own approval)")
}

func (d *dispatcher) status(context.Context, *mcp.CallToolRequest, noArgs) (*mcp.CallToolResult, any, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.initCfgState()
	state := map[string]any{
		"in_scope":      nonNil(d.curIn),
		"out_of_scope":  nonNil(d.curOut),
		"targets":       nonNil(d.targets),
		"account_ids":   nonNil(d.accountIDs),
		"account_count": len(d.accountIDs),
		"destructive":   d.destructive,
		"is_production": d.eng.Cfg != nil && d.eng.Cfg.IsProduction,
		"recon_ready":   d.eng.Agent.Configured(),
		"promptable":    d.eng.Promptable,
	}
	// The request budget bounds every check; a caller that cannot see it cannot
	// tell "nothing to find" from "out of budget".
	if d.eng.Eng != nil {
		used := d.eng.Eng.RequestsUsed()
		max := 0
		if d.eng.Cfg != nil {
			max = d.eng.Cfg.Budgets.MaxRequests
		}
		state["requests_used"] = used
		state["requests_max"] = max
		state["requests_remaining"] = d.eng.Eng.RequestsRemaining()
	}
	b, err := json.Marshal(state)
	if err != nil {
		return nil, nil, err
	}
	return toolOK(string(b))
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func contains(l []string, s string) bool {
	for _, e := range l {
		if e == s {
			return true
		}
	}
	return false
}

func sanitizeErr(err error) string {
	return errors.New(redactURLs(err.Error())).Error()
}

func registerConfigTools(s *mcp.Server, d *dispatcher) {
	mcp.AddTool(s, &mcp.Tool{Name: "set_scope", Description: "Set the engagement's in-scope and out-of-scope hosts. Widening scope requires human approval."}, d.setScope)
	mcp.AddTool(s, &mcp.Tool{Name: "set_target", Description: "Set the target URLs (must be in scope) and run discovery."}, d.setTarget)
	mcp.AddTool(s, &mcp.Tool{Name: "add_account", Description: "Register a test account. Requires human approval; the token is never shown."}, d.addAccount)
	mcp.AddTool(s, &mcp.Tool{Name: "set_destructive", Description: "Enable or disable destructive checks. Enabling is blocked on production and needs human approval."}, d.setDestructive)
}

// registerStatusTool registers engagement_status: READ-ONLY, so it is available
// in every mode. In launch-config mode it is the only way an operator or driving
// agent can see what the engagement is bound to and how much of the request
// budget is left — without it a run that exhausts the budget looks like a run
// that found nothing.
func registerStatusTool(s *mcp.Server, d *dispatcher) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "engagement_status",
		Description: "Read-only engagement state: scope, targets, account ids, destructive switch, recon readiness, and the request budget (used/max/remaining).",
	}, d.status)
}
