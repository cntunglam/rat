package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/cntunglam/rat/internal/version"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/verifier"
	"github.com/cntunglam/rat/internal/workspace"
)

const usage = "usage: rat <discover|approve|execute|verify|report|run> -workspace <dir> [-config <engagement.yaml>]\n" +
	"       rat log -workspace <dir> [--phase P] [--kind K] [--since T] [--grep S] [--tree] [--json]\n" +
	"       rat init --target <url> --scope <host> [--provider P] [-o engagement.yaml]   (scaffold a config)\n" +
	"       rat version   (print the build's version)\n" +
	"       rat mcp --config <engagement.yaml>   (MCP server over stdio)\n" +
	"       rat -config <engagement.yaml>   (legacy single-shot run)"

// subcommands maps each phase subcommand to its handler. Handlers receive the
// args following the subcommand name and return a process exit code.
var subcommands = map[string]func(args []string) int{
	"discover": discoverHandler,
	"approve":  approveHandler,
	"execute":  executeHandler,
	"verify":   verifyHandler,
	"report":   reportHandler,
	"run":      runHandler,
	"log":      logHandler,
	"mcp":      mcpHandler,
	"init":     initHandler,
	"version":  versionHandler,
}

// dispatch routes the CLI args to a subcommand and returns the exit code.
func dispatch(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	if strings.HasPrefix(args[0], "-") {
		return legacyRun(args)
	}
	h, ok := subcommands[args[0]]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n%s\n", args[0], usage)
		return 2
	}
	return h(args[1:])
}

// runPipeline chains the phases for a single `run` invocation: discover (when
// the workspace is fresh) -> plan gate + execute (via runExecute, which gates on
// v.ReviewPlan) -> results gate (v.ReviewResults) -> report. With a HumanVerifier
// the plan gate pauses: runExecute prints the approve guidance, the pipeline
// stops with no report, and a human drives the remaining phases by hand. With a
// ModelVerifier the gates never pause, results-gate loop-backs are honored up to
// maxLoopbacks, and the run finishes by rendering report.md.
func runPipeline(ctx context.Context, w *workspace.Workspace, cfg *config.Engagement, provider llm.Provider, v verifier.Verifier, maxLoopbacks int, out io.Writer) error {
	if maxLoopbacks <= 0 {
		maxLoopbacks = defaultMaxLoopbacks
	}
	for {
		switch w.State.Phase {
		case workspace.PhaseReported:
			return nil // terminal: nothing left to do
		case workspace.PhaseStopped, workspace.PhaseVerified:
			return finalReport(ctx, w, cfg) // resume straight to the (possibly partial) report
		case workspace.PhaseNew:
			if err := runDiscover(ctx, w, cfg, provider); err != nil {
				return err
			}
		}
		if w.State.Phase == workspace.PhaseDiscovered || w.State.Phase == workspace.PhasePlanApproved {
			ran, err := runExecute(ctx, w, cfg, provider, v, out)
			if err != nil {
				return err
			}
			if !ran {
				// The plan gate did not advance (human in the loop). runExecute has
				// printed how to approve; stop here without rendering a report.
				return nil
			}
		}
		dec, err := v.ReviewResults(ctx, w)
		if err != nil {
			return err
		}
		emitResultsGate(ctx, dec) // record the verdict in run mode (verify runs it standalone)
		switch dec.Action {
		case "advance":
			if err := writeVerdict(w, dec); err != nil {
				return err
			}
			if err := markVerified(w); err != nil {
				return err
			}
			w.State.Phase = workspace.PhaseVerified
			if err := w.Save(); err != nil {
				return err
			}
			return finalReport(ctx, w, cfg)
		case "loop":
			target, ok := loopTargets[dec.To]
			if !ok {
				return fmt.Errorf("run: results gate returned an invalid loop target %q", dec.To)
			}
			if err := writeVerdict(w, dec); err != nil {
				return err
			}
			if lerr := w.RecordLoop("verify", w.State.Phase, dec.To, dec.Notes, maxLoopbacks); lerr != nil {
				if errors.Is(lerr, workspace.ErrLoopCap) {
					w.State.Phase = workspace.PhaseStopped // terminal: halted short of completion
					if err := w.Save(); err != nil {
						return err
					}
					fmt.Fprintln(out, OutcomeLoopCapReached)
					return finalReport(ctx, w, cfg) // partial report of what was found
				}
				return lerr
			}
			w.State.Phase = target
			if err := w.Save(); err != nil {
				return err
			}
			// Loop: re-arm and run the earlier phase(s) again.
		default:
			// A human results gate that pauses: stop without a report.
			fmt.Fprintf(out, "run: the results gate did not advance (decision: %q). Run `verify` to record a decision.\n", dec.Action)
			return nil
		}
	}
}

// finalReport renders the engagement report (normal or loop-capped partial)
// from the persisted findings into cfg.OutputDir and advances the workspace to
// PhaseReported.
func finalReport(ctx context.Context, w *workspace.Workspace, cfg *config.Engagement) error {
	return runReportFor(ctx, w, cfg.OutputDir, cfg)
}

// warnUnscopedTargets logs a non-fatal warning for every configured target the
// policy engine would refuse, so a scope mismatch surfaces before a priced run
// instead of as silently denied requests during it. The check goes through the
// same policy.Engine the HTTP gateway uses, so the warning always matches
// runtime behavior (out_of_scope wins, path-scoped in_scope, blocked_paths).
func warnUnscopedTargets(cfg *config.Engagement) {
	pol := policy.New(cfg.Scope, cfg.Policy)
	for _, t := range cfg.Targets {
		if d := pol.CheckScope(t); !d.Allowed {
			log.Printf("WARNING: target %s would be refused by the scope policy (%s); every request to it will be denied", t, d.Reason)
		}
	}
}

// buildVerifier selects the gate for a run. --auto (or verifier: "model") builds
// the ModelVerifier from VerifierModel; everything else keeps a human in the
// loop. It refuses an autonomous run whose verifier_model is unset, so no run
// silently uses a cloud default.
func buildVerifier(cfg *config.Engagement, auto bool) (verifier.Verifier, error) {
	if !auto && cfg.Verifier != config.VerifierModelName {
		return verifier.HumanVerifier{}, nil
	}
	if strings.TrimSpace(cfg.VerifierModel.Name) == "" {
		return nil, errors.New("autonomous run requires verifier_model to be configured (refusing to fall back to a cloud default)")
	}
	vp, err := newProvider(cfg.VerifierModel)
	if err != nil {
		return nil, fmt.Errorf("verifier model provider: %w", err)
	}
	return verifier.ModelVerifier{P: vp, AllowMutations: cfg.AllowModelApprovedMutations}, nil
}

// runHandler drives the `run` subcommand: `run` chains the phases via the
// configured verifier; `run --auto` forces the model verifier for a fully
// autonomous engagement.
func runHandler(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	wsDir := fs.String("workspace", "", "engagement workspace directory")
	cfgPath := fs.String("config", "", "path to engagement config (YAML)")
	auto := fs.Bool("auto", false, "run fully autonomously using the model verifier gate")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		return 2
	}
	if *wsDir == "" {
		fmt.Fprintln(os.Stderr, "run: -workspace is required")
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "run: -config is required")
		return 1
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		printErr(err)
		return 1
	}
	warnUnscopedTargets(cfg)
	w, err := openOrCreate(*wsDir, cfg)
	if err != nil {
		printErr(err)
		return 1
	}
	provider, err := newProvider(cfg.Provider)
	if err != nil {
		printErr(err)
		return 1
	}
	v, err := buildVerifier(cfg, *auto)
	if err != nil {
		printErr(err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// Open the engagement's audit log once for the whole run and thread it on ctx
	// so every phase records under a single correlated database (opt out via
	// audit_log: false). An open failure degrades to no audit, never fatal.
	ctx, _, closeAudit := acquireAudit(ctx, cfg, w.Dir)
	defer closeAudit()
	if err := runPipeline(ctx, w, cfg, provider, v, cfg.MaxLoopbacks, os.Stdout); err != nil {
		printErr(err)
		return 1
	}
	fmt.Printf("run complete: phase=%s, requests used=%d\n", w.State.Phase, w.State.Consumed.Requests)
	return 0
}

// legacyRun maps the original flag-only invocation (-config <file>) onto the
// phased `run` pipeline. The workspace defaults to ./aipentest-workspace when
// not given, and the default verifier is human, so a bare invocation runs
// discover and stops at the plan-approval gate.
func legacyRun(args []string) int {
	hasWS := false
	for _, a := range args {
		if a == "-workspace" || a == "--workspace" || strings.HasPrefix(a, "-workspace=") || strings.HasPrefix(a, "--workspace=") {
			hasWS = true
		}
	}
	if !hasWS {
		args = append(append([]string{}, args...), "-workspace", "aipentest-workspace")
	}
	return runHandler(args)
}

// versionHandler prints the version the binary was built from. A local build
// reports "dev": the release value is injected with
// -ldflags "-X github.com/cntunglam/rat/internal/version.Version=<tag>".
func versionHandler(args []string) int {
	if len(args) > 0 {
		fmt.Fprintf(os.Stderr, "usage: rat version\n")
		return 2
	}
	fmt.Println("rat " + version.Version)
	return 0
}
