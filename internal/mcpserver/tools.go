package mcpserver

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/lamcao/aipentest/internal/llm"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Tool input shapes. Each mirrors the args the matching case in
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
}

type domXSSArgs struct {
	Target string `json:"target" jsonschema:"absolute page URL; must be in scope"`
	Param  string `json:"param" jsonschema:"query parameter to test"`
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

type sessionArgs struct {
	Target string `json:"target" jsonschema:"absolute app URL; must be in scope"`
}

// handler adapts a typed tool to dispatcher.call. The dispatch output is
// already redacted by the agent; it is passed through llm.Redact again as a
// belt-and-braces guard so a secret never reaches the MCP client.
func handler[In any](d *dispatcher, name string) mcp.ToolHandlerFor[In, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		raw, err := json.Marshal(in)
		if err != nil {
			return nil, nil, err
		}
		out, err := d.call(ctx, name, raw)
		if err != nil {
			return nil, nil, err // becomes CallToolResult.IsError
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
	add[paramArgs](s, d, "test_sqli", "Test a query parameter for SQL injection (GET).")
	add[paramArgs](s, d, "test_reflected_xss", "Test a query parameter for reflected XSS (GET).")
	add[paramArgs](s, d, "test_ssti", "Test a query parameter for server-side template injection (GET).")
	add[paramArgs](s, d, "test_open_redirect", "Test a query parameter for open redirect (GET).")
	add[paramArgs](s, d, "test_crlf", "Test a query parameter for CRLF/header injection (GET).")
	add[paramArgs](s, d, "test_nosqli", "Test a query parameter for NoSQL injection (GET).")
	add[domXSSArgs](s, d, "run_dom_xss", "Test a query parameter for DOM XSS in a real browser. Needs a browser; errors otherwise.")
	add[sessionArgs](s, d, "test_session", "Run session-lifecycle checks using the configured login. Skipped without a browser and login.")
}
