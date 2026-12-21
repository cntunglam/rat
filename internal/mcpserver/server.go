package mcpserver

import (
	"context"
	"github.com/cntunglam/rat/internal/version"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// New builds an MCP server exposing the non-destructive checks of one
// engagement. One dispatcher serializes every tool call.
func New(eng *Engagement) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "rat", Version: version.Version}, nil)
	registerTools(s, &dispatcher{eng: eng})
	registerResources(s, eng)
	registerSkill(s)
	return s
}

// Serve runs the server over stdio until ctx is done or the client disconnects.
func Serve(ctx context.Context, eng *Engagement) error {
	return New(eng).Run(ctx, &mcp.StdioTransport{})
}
