package mcpserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/cntunglam/rat/internal/agent"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Tool input shapes. Each corresponds to the args the matching case in
// agent.dispatchTool reads. Only the non-destructive fields are exposed.

type noArgs struct{}

type httpRequestArgs struct {
	URL       string            `json:"url" jsonschema:"absolute URL to GET; must be in scope"`
	Method    string            `json:"method,omitempty" jsonschema:"HTTP method; only GET/HEAD/OPTIONS are allowed (default GET)"`
	Headers   map[string]string `json:"headers,omitempty" jsonschema:"extra request headers"`
	AccountID string            `json:"account_id,omitempty" jsonschema:"configured account to send as; empty means anonymous"`
}

type paramArgs struct {
	URL   string `json:"url" jsonschema:"absolute endpoint URL; must be in scope"`
	Param string `json:"param" jsonschema:"query parameter to test"`
	// Account is the optional authenticated-injection identity, at parity with
	// the agent injection tool schemas: it must name a configured account (the
	// agent dispatch refuses an unknown id naming the configured ids, never a
	// guess); empty means the anonymous default.
	Account string `json:"account,omitempty" jsonschema:"configured account id to send the probes as (authenticated injection); omit for anonymous; an unknown id is refused with the configured account ids"`
}

type urlArgs struct {
	URL string `json:"url" jsonschema:"absolute URL; must be in scope"`
}

type compareAccessArgs struct {
	OwnerID string `json:"owner_id" jsonschema:"account id that owns the resource"`
	OtherID string `json:"other_id" jsonschema:"account id that should not have access"`
	URL     string `json:"url" jsonschema:"absolute resource URL; must be in scope"`
}

type stackCheckArgs struct {
	CheckID string `json:"check_id" jsonschema:"registered stack check id, e.g. git-exposed"`
	Target  string `json:"target" jsonschema:"absolute base URL; must be in scope"`
}

type targetArgs struct {
	Target string `json:"target" jsonschema:"absolute URL of an authenticated endpoint; must be in scope"`
}

// recordFindingArgs is the whole record_finding input surface: evidence,
// unverified, verification, active and id are not accepted (the tool schema
// rejects them) and the handler re-marshals only these fields. Proof comes
// exclusively from the agent's credibility gate: raw evidence is re-attached
// from the native capture and Unverified is forced unless a native
// endpoint+class candidate matches.
type recordFindingArgs struct {
	Title       string `json:"title" jsonschema:"short human-readable finding title"`
	Class       string `json:"class" jsonschema:"vulnerability class exactly as the check reported it, e.g. broken-access-control, sql-injection, reflected-xss"`
	Severity    string `json:"severity" jsonschema:"severity: one of low, medium, high, critical (enforced)"`
	Endpoint    string `json:"endpoint" jsonschema:"absolute endpoint URL exactly as the check reported it"`
	Consequence string `json:"consequence" jsonschema:"what an attacker gains from this issue"`
	Remediation string `json:"remediation" jsonschema:"how to fix the issue"`
}

// validSeverities is the severity enum record_finding accepts.
var validSeverities = map[string]bool{"low": true, "medium": true, "high": true, "critical": true}

// addRecordFinding registers record_finding with severity-enum validation: an
// unverified record's severity renders verbatim into the report, so the value
// is constrained to the enum (case-insensitive, stored lowercase) instead of
// free client text.
func addRecordFinding(s *mcp.Server, d *dispatcher) {
	mcp.AddTool(s, &mcp.Tool{Name: "record_finding", Description: "Persist a finding returned by a check tool so it appears in aipentest://findings and aipentest://report. Pass the endpoint and class exactly as the check reported them: the server attaches the raw evidence it captured, and when a successful native check on the same endpoint and class backs the record, the stored finding carries the native check's own text and severity; anything else is stored unverified (review tier)."},
		func(ctx context.Context, req *mcp.CallToolRequest, in recordFindingArgs) (*mcp.CallToolResult, any, error) {
			sev := strings.ToLower(strings.TrimSpace(in.Severity))
			if !validSeverities[sev] {
				return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{
					Text: "invalid severity: must be one of low, medium, high, critical",
				}}}, nil, nil
			}
			in.Severity = sev
			return handler[recordFindingArgs](d, "record_finding")(ctx, req, in)
		})
}

// refuseElicit is the elicit for non-destructive tools: their gates never reach
// it, and if one ever did it would refuse.
func refuseElicit(agent.GateRequest) (bool, error) { return false, nil }

// approvalKey binds an elicitation answer to one exact gate request, so an
// accept given for one (tool,class,target,param) cannot be replayed for another.
func approvalKey(name string, g agent.GateRequest) string {
	sum := sha256.Sum256([]byte(name + "\x00" + g.Class + "\x00" + g.Target + "\x00" + g.Param))
	return "approve-" + hex.EncodeToString(sum[:8])
}

// approver is the per-call elicit for a destructive tool. The MCP protocol
// forbids a server-initiated elicitation while serving a call, so approval
// uses multi round-trip: an unanswered gate refuses (no side effects:
// gates sit before any probe), records an ElicitParams, and the handler returns
// it as InputRequests; the client answers and retries with InputResponses, which
// elicit then reads. For clients on older protocol versions the SDK's server
// middleware fulfils the request via a real session.Elicit and re-invokes the
// handler, so both paths end up here.
type approver struct {
	d       *dispatcher
	name    string
	answers mcp.InputResponseMap
	pending mcp.InputRequestMap
}

func newApprover(d *dispatcher, req *mcp.CallToolRequest, name string) *approver {
	a := &approver{d: d, name: name}
	if req != nil && req.Params != nil {
		a.answers = req.Params.InputResponses
	}
	return a
}

func newNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("mcpserver: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// elicit runs under dispatcher.mu (it is called from inside call). Approval is
// single-use: an answer counts only if its ID carries the nonce the server
// issued for exactly this tuple, and that nonce is consumed on first use. An
// unsolicited, stale or replayed answer falls through to a fresh ask (refuse).
func (a *approver) elicit(g agent.GateRequest) (bool, error) {
	target := g.Target
	if target == "" {
		target = "(engagement targets)"
	}
	return a.ask(approvalKey(a.name, g), fmt.Sprintf("Approve DESTRUCTIVE check %q (class %s) against %s? It may mutate target state.", a.name, g.Class, llm.RedactURL(target))), nil
}

// ask is the shared single-use approval core. key binds the answer to one exact
// request; message is shown to the human and must be built by the server from
// validated values only. It returns true only for an accept of the nonce this
// server issued for key; otherwise it records an ElicitParams and returns false.
func (a *approver) ask(key, message string) bool {
	if a.d.pending == nil {
		a.d.pending = map[string]string{}
	}
	if nonce, ok := a.d.pending[key]; ok {
		if r, ok := a.answers[key+"-"+nonce]; ok {
			delete(a.d.pending, key) // consume: never honoured twice
			er, ok := r.(*mcp.ElicitResult)
			return ok && er != nil && er.Action == "accept"
		}
	}
	nonce := newNonce()
	a.d.pending[key] = nonce
	if a.pending == nil {
		a.pending = mcp.InputRequestMap{}
	}
	a.pending[key+"-"+nonce] = &mcp.ElicitParams{
		Message:         message,
		RequestedSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}
	return false
}

// destructiveTools are registered behind elicitation/allowlist approval and the
// agent's allow_destructive interlock.
var destructiveTools = map[string]bool{
	"test_jwt": true,
}

// handler adapts a typed tool to dispatcher.call. The dispatch output is
// already redacted by the agent; it is passed through llm.Redact again as a
// belt-and-braces guard so a secret never reaches the MCP client.
func handler[In any](d *dispatcher, name string) mcp.ToolHandlerFor[In, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		raw, err := json.Marshal(in)
		if err != nil {
			return nil, nil, err
		}
		elicit := refuseElicit
		var ap *approver
		if destructiveTools[name] {
			ap = newApprover(d, req, name)
			elicit = ap.elicit
		}
		out, err := d.call(ctx, name, raw, elicit)
		if err != nil {
			return nil, nil, errors.New(llm.Redact(redactURLs(err.Error()))) // becomes CallToolResult.IsError
		}
		// A destructive gate that has no answer yet refused with no side
		// effects; ask the client for approval and let it retry.
		if ap != nil && len(ap.pending) > 0 && strings.HasPrefix(out, "refused:") {
			return &mcp.CallToolResult{InputRequests: ap.pending}, nil, nil
		}
		res := &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: llm.Redact(out)}}}
		if strings.HasPrefix(out, "refused:") {
			res.IsError = true
		}
		return res, nil, nil
	}
}

func add[In any](s *mcp.Server, d *dispatcher, name, desc string) {
	mcp.AddTool(s, &mcp.Tool{Name: name, Description: desc}, handler[In](d, name))
}

func registerTools(s *mcp.Server, d *dispatcher) {
	add[noArgs](s, d, "recon", "Return the discovered attack surface (endpoints, signals, forms) for this engagement. Secrets are redacted.")
	add[httpRequestArgs](s, d, "http_request", "Send one in-scope, read-only HTTP request (GET/HEAD/OPTIONS) and return the redacted response evidence.")
	add[noArgs](s, d, "scan_ports", "Port-scan the engagement's in-scope hosts.")
	add[noArgs](s, d, "enumerate_dns", "Enumerate DNS records for the engagement's in-scope hosts.")
	add[noArgs](s, d, "run_nuclei", "Run nuclei templates against the engagement targets and record findings.")
	add[stackCheckArgs](s, d, "run_stack_check", "Run one registered technology-stack exposure check against a target.")
	add[noArgs](s, d, "scan_frontend_secrets", "Classify secrets found in discovered frontend assets and record the sensitive ones.")
	add[noArgs](s, d, "scan_source_secrets", "Scan the configured source repository for committed secrets.")
	add[compareAccessArgs](s, d, "compare_access", "Check whether another account can read a resource owned by one account (broken access control).")
	add[urlArgs](s, d, "test_unauthenticated_access", "Check whether a URL is reachable without authentication.")
	add[paramArgs](s, d, "test_sqli", "Test a query parameter for SQL injection (GET). Optionally as a configured account (account); omit for anonymous.")
	add[paramArgs](s, d, "test_reflected_xss", "Test a query parameter for reflected XSS (GET). Optionally as a configured account (account); omit for anonymous.")
	add[paramArgs](s, d, "test_ssti", "Test a query parameter for server-side template injection (GET). Optionally as a configured account (account); omit for anonymous.")
	add[paramArgs](s, d, "test_open_redirect", "Test a query parameter for open redirect (GET). Optionally as a configured account (account); omit for anonymous.")
	add[paramArgs](s, d, "test_crlf", "Test a query parameter for CRLF/header injection (GET). Optionally as a configured account (account); omit for anonymous.")
	add[paramArgs](s, d, "test_nosqli", "Test a query parameter for NoSQL injection (GET). Optionally as a configured account (account); omit for anonymous.")
	addRecordFinding(s, d)

	// Read-only status is always available; the mutating config tools only in
	// promptable mode (they need human elicitation).
	if d.eng != nil {
		registerStatusTool(s, d)
		if d.eng.Promptable {
			registerConfigTools(s, d)
		}
	}

	// Destructive: need allow_destructive on the server AND a per-use human yes
	// (elicitation) or a config allowlist entry.
	add[targetArgs](s, d, "test_jwt", "DESTRUCTIVE-CAPABLE. Test whether a target accepts a forged JWT (auth bypass). Needs allow_destructive enabled server-side and per-use human approval.")
}

var urlRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

// redactURLs masks credentials/tokens inside any URL embedded in s (an error
// may echo a request URL carrying a token in its query or userinfo).
func redactURLs(s string) string {
	return urlRe.ReplaceAllStringFunc(s, llm.RedactURL)
}
