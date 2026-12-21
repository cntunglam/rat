package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"

	"github.com/cntunglam/rat/internal/config"
)

const (
	initDefaultProvider = "anthropic"
	initDefaultModel    = "claude-opus-5-5"
)

// initHandler implements `rat init`: it writes a safe engagement.yaml scaffold
// (read-only policy, two placeholder accounts) and prints the run command.
func initHandler(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	target := fs.String("target", "", "target base URL (required)")
	scope := fs.String("scope", "", "in-scope host or pattern (required)")
	provider := fs.String("provider", initDefaultProvider, "LLM provider name")
	model := fs.String("model", initDefaultModel, "LLM model")
	out := fs.String("o", "engagement.yaml", "output path")
	force := fs.Bool("force", false, "overwrite an existing output file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *target == "" || *scope == "" {
		fmt.Fprintln(os.Stderr, "init: --target and --scope are required")
		return 2
	}
	// The scaffolded config must load: reject a target here that config.Load
	// would refuse (a scheme-less host, a relative path).
	if err := config.ValidTarget(*target); err != nil {
		fmt.Fprintln(os.Stderr, "init:", err)
		return 2
	}
	if _, err := os.Stat(*out); err == nil && !*force {
		fmt.Fprintf(os.Stderr, "init: %s exists (use --force to overwrite)\n", *out)
		return 1
	}
	body := renderInitConfig(*target, *scope, *provider, *model)
	if err := os.WriteFile(*out, []byte(body), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "init:", err)
		return 1
	}
	fmt.Printf("wrote %s\n", *out)
	fmt.Println("next: confirm you are authorized (and add two accounts if you want cross-account checks), then run:")
	fmt.Printf("  rat run --auto -workspace ./ws -config %s\n", *out)
	return 0
}

// renderInitConfig builds the scaffold. Values are quoted with strconv.Quote
// (valid YAML double-quoted scalars) so user input cannot break the document.
// The scaffold carries the verifier_model block `run --auto` requires and an
// output_dir for the report step; the verifier itself stays at its human
// default, so a plain `run` keeps the operator in the loop.
func renderInitConfig(target, scope, provider, model string) string {
	q := strconv.Quote
	return "name: " + q("engagement-"+scope) + "\n" +
		"targets:\n  - " + q(target) + "\n" +
		"scope:\n  in_scope:\n    - " + q(scope) + "\n" +
		"authorization_ack: true  # you confirm you are authorized to test these targets\n" +
		// Accounts are optional. An unauthenticated scan is a valid engagement, so
		// the scaffold does not invent placeholder accounts: two literal
		// "<REPLACE-TOKEN>" bearer values would be sent to the target as credentials
		// if left unedited. Cross-account (IDOR/BOLA) checks need a pair — add them
		// here as:  - {id: user-a, role: user, bearer_token: <TOKEN-A>}
		"accounts: []  # optional: add two accounts to enable cross-account (IDOR/BOLA) checks\n" +
		"policy:\n  read_only: true\n  allow_mutations: false\n" +
		"budgets:\n  max_requests: 400\n  max_duration: 20m\n  max_tokens: 600000\n" +
		"provider:\n  name: " + q(provider) + "\n  model: " + q(model) + "\n" +
		"verifier_model:  # the model that gates approve/verify under `run --auto`; a plain `run` stays human-gated\n" +
		"  name: " + q(provider) + "\n  model: " + q(model) + "\n" +
		"output_dir: \"./out\"  # where report.md / report.html / findings.json are written\n"
}
