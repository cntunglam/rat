package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/mcpserver"
)

// mcpHandler runs `rat mcp [--config <path>]`: it serves one engagement's
// non-destructive checks as an MCP server over stdio.
func mcpHandler(args []string) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "engagement config (yaml)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	eng, err := buildMCPEngagement(ctx, *cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcp:", err)
		return 1
	}
	if err := mcpserver.Serve(ctx, eng); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "mcp:", err)
		return 1
	}
	return 0
}

// buildMCPEngagement loads the launch config when path is set (config tools
// off, launch recon runs). With no path it builds the promptable bootstrap
// engagement: no targets yet, so no recon, and the config tools are served.
func buildMCPEngagement(ctx context.Context, path string) (*mcpserver.Engagement, error) {
	if path == "" {
		return mcpserver.NewEngagement(ctx, config.Bootstrap())
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	return mcpserver.NewEngagement(ctx, cfg)
}
