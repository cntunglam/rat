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

// mcpHandler runs `rat mcp --config <path>`: it serves one engagement's
// non-destructive checks as an MCP server over stdio.
func mcpHandler(args []string) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "engagement config (yaml)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "usage: rat mcp --config <engagement.yaml>")
		return 2
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcp: load config:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	eng, err := mcpserver.NewEngagement(ctx, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcp: engagement:", err)
		return 1
	}
	if err := mcpserver.Serve(ctx, eng); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "mcp:", err)
		return 1
	}
	return 0
}
