package mcpserver

import (
	"context"
	_ "embed"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const skillURI = "aipentest://skill/methodology"

// skillMarkdown is fixed, first-party text. It is never templated with
// engagement or target data.
//
//go:embed skill/methodology.md
var skillMarkdown []byte

// registerSkill exposes the methodology as a plain MCP resource. The pinned
// SDK (v1.9.0) has no first-class Skills-over-MCP API, so this is the
// degraded path.
func registerSkill(s *mcp.Server) {
	s.AddResource(&mcp.Resource{
		URI: skillURI, Name: "methodology",
		Description: "First-party pentest methodology: workflow, proven vs concern findings, tool map, scope/kill-switch rules, prompt-injection rule",
		MIMEType:    "text/markdown",
	}, func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: skillURI, MIMEType: "text/markdown", Text: string(skillMarkdown)}}}, nil
	})
}
