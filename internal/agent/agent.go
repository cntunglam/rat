// Package agent runs the LLM tool-calling loop that drives the pentest.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cntunglam/rat/internal/audit"
	"github.com/cntunglam/rat/internal/browserrecon"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/kb"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/netscan"
	"github.com/cntunglam/rat/internal/oast"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/cntunglam/rat/internal/techfp"
	"github.com/cntunglam/rat/internal/toolexec"
)

const systemPrompt = "You are an authorized security tester assessing only the in-scope target. " +
	"Tools: recon, http_request, compare_access, test_unauthenticated_access, test_sqli, test_reflected_xss, scan_frontend_secrets, run_nuclei, scan_source_secrets, enumerate_dns, scan_ports, record_finding. " +
	"Method: call recon first to learn the attack surface; then test endpoints with the specific check tools; call record_finding only for issues you have verified. " +
	"Use the exact in-scope URLs and hosts that recon returns and never invent or guess out-of-scope hosts. " +
	"The absence of a signal is not proof that something is secure. Stop when there is nothing left to test."

// discoverSystemPrompt scopes the model to the discover phase: passive detection
// plus proposing intrusive tests for human approval. It names only the tools
// discover advertises and must not instruct the model to RUN intrusive checks
// (they are not offered here), or a weak driver would waste turns on
// guard-refused calls and might never find propose_action.
const discoverSystemPrompt = "You are an authorized security tester assessing only the in-scope target, in the DISCOVER phase. " +
	"Tools: recon, http_request, scan_frontend_secrets, scan_source_secrets, run_nuclei, enumerate_dns, scan_ports, record_finding, propose_action. " +
	"Method: call recon first to learn the attack surface; use the passive scanners and http_request to map it; call record_finding only for issues the passive tools have already verified (exposed secrets, CVEs, exposed services, subdomain takeover). " +
	"Intrusive tests — SQL injection, reflected XSS, DOM-based XSS (dom-xss, proven in execute by a browser DOM-XSS check on a browser-harvested endpoint/param), server-side template injection (ssti), open redirect (open-redirect), CRLF injection / HTTP response splitting (crlf), NoSQL operator injection (nosql-injection), access-control/IDOR, and unauthenticated-access checks — are NOT run in this phase. Instead PROPOSE each one with propose_action (class, target, param, rationale) for human approval; do not attempt to run them. " +
	"Use the exact in-scope URLs and hosts that recon returns and never invent or guess out-of-scope hosts. " +
	"The absence of a signal is not proof that something is secure. Stop when there is nothing left to discover or propose."

// executeSystemPrompt scopes the model to the execute phase: running the
// already-approved plan. Each intrusive check is permitted only against an
// approved plan item and is refused otherwise.
const executeSystemPrompt = "You are an authorized security tester assessing only the in-scope target, in the EXECUTE phase. " +
	"Tools: http_request, compare_access, test_unauthenticated_access, test_sqli, test_reflected_xss, test_ssti, test_open_redirect, test_crlf, test_nosqli, run_stack_check, run_dom_xss, test_session, test_rate_limit, test_reset_rate_limit, test_registration_rate_limit, record_finding. " +
	"You run the already-approved test plan: each intrusive check is permitted only against an approved plan item and is refused otherwise. " +
	"Method: for each approved item, run the matching check tool against its target (and param) — use run_stack_check for an approved native stack check (by its check_id), and run_dom_xss for an approved dom-xss item (by its target and param) — then call record_finding only for issues you have verified. " +
	"Use the exact in-scope URLs and hosts from the approved plan and never invent or guess out-of-scope hosts. " +
	"The absence of a signal is not proof that something is secure. Stop when the approved plan is exhausted."

// systemPromptFor returns the phase-appropriate system prompt. The legacy
// (unknown or "") phase keeps the original full-tool prompt unchanged.
func systemPromptFor(phase string) string {
	switch phase {
	case "discover":
		return discoverSystemPrompt
	case "execute":
		return executeSystemPrompt
	default:
		return systemPrompt
	}
}

// Stall detection thresholds: consecutive identical or failing tool calls.
const (
	stallNudgeThreshold = 10
	stallStopThreshold  = 25
	stallNudgeMessage   = "Recent tool calls are repeating or failing without result. Re-check that your URLs match the in-scope hosts from recon and change your approach; stop if there is nothing left to test."
)

// maxIterations is a hard cap on model turns, independent of all budgets.
// recon and record_finding consume no engine request budget, so without this
// a model looping on them (with MaxTokens/MaxDuration unset) would never stop.
const maxIterations = 100

// Outcome values describe why Run stopped, for operator-visible reporting.
const (
	OutcomeCompleted     = "completed (model finished)"
	OutcomeRequestBudget = "stopped: request budget exhausted"
	OutcomeTokenBudget   = "stopped: token budget exhausted"
	OutcomeDuration      = "stopped: duration/context limit reached"
	OutcomeIterationCap  = "stopped: iteration cap reached"
	OutcomeTruncated     = "stopped: model output truncated (max tokens)"
	OutcomeRefused       = "stopped: model refused"
	OutcomeProviderLimit = "stopped: provider limit reached"
	OutcomeProviderError = "stopped: provider error"
	OutcomeStalled       = "stopped: model stalled (unproductive repetition)"
)

// Agent drives the model against the target within budgets.
type Agent struct {
	// mu guards the mutable engagement state (scope/targets/accounts/
	// allowDestructive/surface) and serialises tool dispatch against it.
	mu sync.Mutex
	// promptable marks an agent whose engagement is supplied at runtime; its
	// check tools refuse until Configured().
	promptable bool
	// discover runs recon for SetTargets; nil disables discovery.
	discover Discoverer

	p        llm.Provider
	eng      *httpengine.Engine
	store    *finding.Store
	surface  recon.Surface
	accounts []config.Account
	budgets  config.Budgets

	pol              *policy.Engine
	allowDestructive bool // allow_destructive master switch (point-of-use check)
	rateLimitN       int  // test_rate_limit replay attempts; 0 uses the default (12)
	targets          []string
	sourceRepoPath   string
	runner           toolexec.Runner
	// jwtPublicKey is the engagement's optional jwt_public_key (inline PEM or a
	// file:// path) that test_jwt's key-confusion forgery signs with. Empty means
	// no configured key source, so that family runs only on mined JWKS material.
	jwtPublicKey string

	// Network reconnaissance.
	resolver     netscan.Resolver
	ctDoer       netscan.HTTPDoer
	enableCT     bool
	fullPortScan bool
	udpScan      bool

	candidates   []finding.Finding // raw findings returned by native checks
	lastEvidence []finding.Evidence
	outcome      string

	// discoveredHosts accumulates in-scope subdomain names found by enumerate_dns
	// so a later scan_ports also scans them, not just the configured targets.
	discoveredHosts []string

	// Phased-engagement state.
	//   phase: "" (legacy: full tool set), "discover" (propose-only + passive
	//   detection), or "execute" (intrusive checks hard-gated against approvedPlan).
	//   An unrecognised phase exposes NO tools and refuses every dispatch
	//   (fail-closed).
	phase string
	// allTools makes every registered tool dispatchable regardless of phase
	// (tool availability only; execute gates still key off phase).
	allTools     bool
	approvedPlan []plan.Item // the already-approved plan the execute gate checks against
	// approvalSource, when non-nil, replaces the approvedPlan lookup in the gates
	// (the MCP layer's approval seam). nil keeps the CLI behavior.
	approvalSource func(GateRequest) bool
	proposed       []plan.Item // items the model proposed this run (discover mode)

	// browser is the scope-gated recon browser the execute-phase run_dom_xss tool
	// drives. It is nil unless the pipeline built one (BrowserRecon on + a Chrome
	// binary); run_dom_xss is advertised ONLY when it is non-nil, so a missing
	// browser simply means the tool is not offered. The agent does not own its
	// lifecycle: the caller builds it, injects the session and Closes it.
	browser browserrecon.Browser

	// loginSpec is the engagement's browser-login form (config.BrowserLogin),
	// threaded in so the execute-phase test_session tool can log in with the
	// engagement's own account to run the session-lifecycle checks. The zero value
	// (empty URL) means no login is configured, so test_session is a no-op.
	loginSpec config.LoginSpec

	// resetFlow is the engagement's password-reset form (config.PasswordResetFlow),
	// threaded in so the execute-phase test_reset_rate_limit tool can capture the
	// reset request to replay. The zero value (empty URL) means no reset flow is
	// configured, so test_reset_rate_limit is a no-op.
	resetFlow config.PasswordResetFlow

	// registrationFlow is the engagement's sign-up form (config.RegistrationFlow),
	// threaded in so the execute-phase test_registration_rate_limit tool can
	// capture the sign-up request to replay. The duplicate identity it submits is
	// forced to loginSpec.Username at runtime (never configured here). The zero
	// value (empty URL) means no registration flow is configured, so
	// test_registration_rate_limit is a no-op.
	registrationFlow config.RegistrationFlow

	// reauthBrowser re-establishes the shared execute browser's authenticated
	// identity. test_session's login (RenderLive resets the jar) and its
	// invalidation logout both clobber the identity run_dom_xss depends on, so
	// test_session calls this afterwards to restore it. Nil-safe: nil means no
	// restore hook (the shared browser is left as the checks left it).
	reauthBrowser func(context.Context)

	// Tech fingerprinting. techProfiles are the per-host fingerprints
	// detected in discover (threaded in so run_nuclei can target additively and
	// the discover model sees a per-host tech summary); kb is the fingerprint
	// knowledge base run_nuclei consults for tech->tag mappings. Both are
	// nil-safe: a nil kb makes RunNuclei fall open to the untargeted run.
	techProfiles map[string]techfp.TechProfile
	kb           *kb.KB

	// Seeded carry-over so a later phase continues the same conversation/budget.
	seedTokens     int
	seedTranscript []llm.Message

	// Captured at the end of Run for persistence by the pipeline.
	transcript []llm.Message
	tokensUsed int

	// audit receives tool_call/tool_result events from dispatch. nil disables
	// auditing (dispatch then runs unchanged); a nil *audit.Log is itself a
	// valid no-op Sink.
	audit audit.Sink

	// oast is the registered out-of-band collaborator (config oast.server_url)
	// the proven SSRF / command-injection / XXE oracles use as their proof
	// channel, and whose server URL run_nuclei wires via -interactsh-url. nil
	// means no collaborator is configured: those tools fail closed (skipped,
	// zero probes) and nuclei keeps -no-interactsh.
	oast oast.Collaborator
}

// SetAudit sets the audit sink dispatch emits tool_call/tool_result events to.
// It is nil-safe: with no sink set (the default) dispatch runs exactly as
// before, and a nil *audit.Log is a valid no-op Sink.
func (a *Agent) SetAudit(s audit.Sink) { a.audit = s }

// SetScope replaces the in/out-of-scope lists on the shared policy engine, so
// the HTTP engine and every other holder of it enforce the new scope.
func (a *Agent) SetScope(in, out []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pol != nil {
		a.pol.SetScope(config.Scope{InScope: in, OutOfScope: out})
	}
}

// Discoverer maps a target's attack surface (recon.Discover's signature).
type Discoverer func(ctx context.Context, eng *httpengine.Engine, startURLs []string, apiSpecPath string) (recon.Surface, error)

// SetDiscoverer replaces the discovery function SetTargets runs (tests inject a
// stub). nil disables discovery.
func (a *Agent) SetDiscoverer(d Discoverer) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.discover = d
}

// RequestsUsed reports the HTTP requests the engine has spent this session.
func (a *Agent) RequestsUsed() int {
	if a.eng == nil {
		return 0
	}
	return a.eng.RequestsUsed()
}

// Store returns the current finding store.
func (a *Agent) Store() *finding.Store {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.store
}

// hostPortOf derives the lowercased host:port (url.Host) of a target, so two
// ports on one machine count as different targets. Unparseable input falls
// back to the trimmed, lowercased raw string.
func hostPortOf(target string) string {
	t := strings.ToLower(strings.TrimSpace(target))
	if u, err := url.Parse(t); err == nil && u.Host != "" {
		return u.Host
	}
	return t
}

// hostSet returns the sorted, joined host:port keys of targets, for retarget detection.
func hostSet(targets []string) string {
	seen := map[string]bool{}
	var hs []string
	for _, t := range targets {
		if h := hostPortOf(t); h != "" && !seen[h] {
			seen[h] = true
			hs = append(hs, h)
		}
	}
	sort.Strings(hs)
	return strings.Join(hs, ",")
}

// SetTargets stores the engagement targets after checking each is in the
// current scope, runs discovery on them and stores the resulting surface.
// Changing to a different host resets the findings, surface and discovered
// hosts; the engine's request-budget counter is session-wide and is kept.
//
// Locking: a.mu is non-reentrant and held for a whole dispatch, so discovery
// runs with it released and it is re-taken only to write the results.
func (a *Agent) SetTargets(targets []string) error {
	a.mu.Lock()
	if a.pol == nil {
		a.mu.Unlock()
		return errors.New("no policy engine: cannot validate targets against scope")
	}
	for _, t := range targets {
		if d := a.pol.CheckScope(t); !d.Allowed {
			a.mu.Unlock()
			return fmt.Errorf("target %q is out of scope: %s", t, d.Reason)
		}
	}
	prev := a.targets
	a.targets = append([]string(nil), targets...)
	// The non-production assertion was made for the previous host set. A new
	// host set must re-assert it, so fail closed immediately.
	if hostSet(prev) != hostSet(targets) {
		a.allowDestructive = false
	}
	discover, eng := a.discover, a.eng
	a.mu.Unlock()

	if discover == nil || eng == nil {
		return nil
	}
	surface, err := discover(context.Background(), eng, targets, "")
	if err != nil {
		a.mu.Lock()
		a.targets = prev
		a.mu.Unlock()
		return fmt.Errorf("discovery: %w", err)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if len(prev) > 0 && hostSet(prev) != hostSet(targets) {
		if a.store != nil {
			a.store.Reset()
		}
		a.discoveredHosts = nil
	}
	a.surface = surface
	return nil
}

// AddAccount registers an account with the agent and its HTTP engine.
func (a *Agent) AddAccount(acct config.Account) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.accounts {
		if a.accounts[i].ID == acct.ID {
			a.accounts[i] = acct
			if a.eng != nil {
				a.eng.AddAccount(acct)
			}
			return
		}
	}
	a.accounts = append(a.accounts, acct)
	if a.eng != nil {
		a.eng.AddAccount(acct)
	}
}

// SetAllowDestructive flips the allow_destructive master switch.
func (a *Agent) SetAllowDestructive(v bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.allowDestructive = v
}

// AllowDestructive reports the allow_destructive master switch.
func (a *Agent) AllowDestructive() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.allowDestructive
}

// Surface returns the current discovered surface (raw; callers redact).
func (a *Agent) Surface() recon.Surface {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.surface
}

// Configured reports whether a recon surface exists.
func (a *Agent) Configured() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.configured()
}

// configured is Configured without locking (caller holds a.mu).
func (a *Agent) configured() bool {
	s := a.surface
	return len(s.Endpoints) > 0 || len(s.FrontendSecrets) > 0 || len(s.Signals) > 0
}

// PhaseOptions scopes the agent to a single engagement phase. The zero value
// (Phase == "") preserves the legacy single-phase behaviour: the full tool set
// and no plan gate.
type PhaseOptions struct {
	// Promptable gates every check tool until a recon surface exists (the
	// engagement is configured at runtime over MCP).
	Promptable bool
	// Phase is "", "discover" or "execute". Any other value is treated as
	// unknown and fails closed: no tools are offered and every dispatch is
	// refused.
	Phase string
	// AllTools widens tool AVAILABILITY to the full registered set without
	// changing Phase, so phase-keyed gates (execute/destructive) still enforce.
	AllTools bool
	// Plan is the already-approved plan the execute gate matches intrusive
	// checks against. Only items with Status == plan.StatusApproved can gate a
	// check open.
	Plan []plan.Item
	// SeedTokens and SeedTranscript carry token count and conversation history
	// from a prior phase so a continued run accounts for both.
	SeedTokens     int
	SeedTranscript []llm.Message
	// TechProfiles are the per-host tech fingerprints from discover. run_nuclei
	// uses them to target templates additively (and exclude confidently-ruled-out
	// peers), and the discover model is shown a per-host tech summary. Nil means
	// no fingerprinting ran.
	TechProfiles map[string]techfp.TechProfile
	// KB is the opened fingerprint knowledge base run_nuclei consults for
	// tech->nuclei-tag mappings. Nil-safe: a nil kb makes RunNuclei fall open to
	// the untargeted run. The caller owns the handle and closes it.
	KB *kb.KB
	// Browser is the scope-gated recon browser the execute-phase run_dom_xss tool
	// drives. Nil means no browser is available, so run_dom_xss is not offered and
	// execute proceeds without it. The caller owns its lifecycle (builds it,
	// injects the session, and Closes it after the run).
	Browser browserrecon.Browser
	// LoginSpec is the engagement's browser-login form (config.BrowserLogin). The
	// execute-phase test_session tool logs in with it (and out, via LoginSpec.Logout)
	// to run the session-lifecycle checks. The zero value (empty URL) means no login
	// is configured, so test_session is a no-op.
	LoginSpec config.LoginSpec
	// ResetFlow is the engagement's password-reset form (config.PasswordResetFlow).
	// The execute-phase test_reset_rate_limit tool drives it to capture the reset
	// request, then replays a bounded burst to test for a missing rate-limit brake.
	// The zero value (empty URL) means no reset flow is configured, so
	// test_reset_rate_limit is a no-op.
	ResetFlow config.PasswordResetFlow
	// RegistrationFlow is the engagement's sign-up form (config.RegistrationFlow).
	// The execute-phase test_registration_rate_limit tool drives it to capture the
	// sign-up request (filled with the operator's OWN login identity, a deliberate
	// duplicate), then replays a bounded burst to test for a missing rate-limit
	// brake. The zero value (empty URL) means no registration flow is configured, so
	// test_registration_rate_limit is a no-op.
	RegistrationFlow config.RegistrationFlow
	// ReauthBrowser re-authenticates the shared execute Browser after test_session's
	// session-lifecycle checks (which reset the browser jar on login and log it out
	// for the invalidation probe), so a later run_dom_xss runs authenticated again.
	// Nil means no restore (e.g. no browser). The caller wires it to the same
	// execute-browser authentication path it used to first authenticate the browser.
	ReauthBrowser func(context.Context)
	// AllowDestructive is the engagement's allow_destructive kill-switch. A
	// mutating http_request is refused unless it is true (in addition to an
	// approved mutating plan item). Default false.
	AllowDestructive bool
	// RateLimitN overrides the number of failed-login attempts the execute-phase
	// test_rate_limit check replays. Zero (the default) uses
	// checks.DefaultRateLimitOptions (12 attempts).
	RateLimitN int
	// JWTPublicKey is the engagement's optional public key (config
	// jwt_public_key: inline PEM or a file:// path) that the execute-phase
	// test_jwt check forges with for its RS256->HS256 key confusion. Empty (the
	// default) means no configured key source, so that forgery family runs only on
	// JWKS material the check can mine in scope.
	JWTPublicKey string
	// OAST is the registered out-of-band collaborator client (nil = none
	// configured) for the test_ssrf / test_command_injection / test_xxe oracles
	// and nuclei's -interactsh-url wiring. The caller builds and registers it
	// (fail-closed: a registration error yields nil) and owns its lifecycle.
	OAST oast.Collaborator
}

// addDiscoveredHost records an in-scope discovered subdomain for later scanning,
// deduplicating against names already recorded.
func (a *Agent) addDiscoveredHost(name string) {
	for _, h := range a.discoveredHosts {
		if h == name {
			return
		}
	}
	a.discoveredHosts = append(a.discoveredHosts, name)
}

// NetworkOptions configures the network-reconnaissance tools (enumerate_dns and
// scan_ports). Resolver and CTDoer are injectable so tests can supply fakes;
// nil values fall back to production defaults in New.
type NetworkOptions struct {
	EnableCT     bool
	FullPortScan bool
	UDPScan      bool
	Resolver     netscan.Resolver
	CTDoer       netscan.HTTPDoer
}

// Outcome reports why the last Run stopped. It is only meaningful after Run
// returns; before any run it reports completion.
func (a *Agent) Outcome() string {
	if a.outcome == "" {
		return OutcomeCompleted
	}
	return a.outcome
}

// New builds an Agent.
func New(p llm.Provider, eng *httpengine.Engine, store *finding.Store, surface recon.Surface, accounts []config.Account, budgets config.Budgets, pol *policy.Engine, targets []string, sourceRepoPath string, runner toolexec.Runner, netOpts NetworkOptions, phaseOpts PhaseOptions) *Agent {
	if runner == nil {
		runner = toolexec.NewExecRunner()
	}
	if netOpts.Resolver == nil {
		netOpts.Resolver = netscan.NewNetResolver()
	}
	if netOpts.CTDoer == nil {
		// crt.sh is a third party, not the target, so it is fetched with a plain
		// client (bounded by a timeout), never through the target-scoped engine.
		netOpts.CTDoer = &http.Client{Timeout: 15 * time.Second}
	}
	// Copy the caller's plan and seed transcript so the agent never aliases (or
	// later mutates) the caller's backing arrays.
	var approvedPlan []plan.Item
	if len(phaseOpts.Plan) > 0 {
		approvedPlan = append(approvedPlan, phaseOpts.Plan...)
	}
	var seedTranscript []llm.Message
	if len(phaseOpts.SeedTranscript) > 0 {
		seedTranscript = append(seedTranscript, phaseOpts.SeedTranscript...)
	}
	// Copy the profiles map so the agent never aliases (or mutates) the caller's.
	var techProfiles map[string]techfp.TechProfile
	if len(phaseOpts.TechProfiles) > 0 {
		techProfiles = make(map[string]techfp.TechProfile, len(phaseOpts.TechProfiles))
		for h, p := range phaseOpts.TechProfiles {
			techProfiles[h] = p
		}
	}
	var disc Discoverer
	if phaseOpts.Promptable {
		disc = recon.Discover
	}
	return &Agent{discover: disc, p: p, eng: eng, store: store, surface: surface, accounts: accounts, budgets: budgets,
		pol: pol, targets: targets, sourceRepoPath: sourceRepoPath, runner: runner,
		resolver: netOpts.Resolver, ctDoer: netOpts.CTDoer,
		enableCT: netOpts.EnableCT, fullPortScan: netOpts.FullPortScan, udpScan: netOpts.UDPScan,
		promptable: phaseOpts.Promptable, phase: phaseOpts.Phase, allTools: phaseOpts.AllTools, approvedPlan: approvedPlan, browser: phaseOpts.Browser, loginSpec: phaseOpts.LoginSpec, resetFlow: phaseOpts.ResetFlow, registrationFlow: phaseOpts.RegistrationFlow, reauthBrowser: phaseOpts.ReauthBrowser, allowDestructive: phaseOpts.AllowDestructive, rateLimitN: phaseOpts.RateLimitN, jwtPublicKey: phaseOpts.JWTPublicKey,
		seedTokens: phaseOpts.SeedTokens, seedTranscript: seedTranscript,
		techProfiles: techProfiles, kb: phaseOpts.KB, oast: phaseOpts.OAST}
}

// Proposed returns a copy of the plan items the model proposed this run (via
// propose_action in discover mode).
func (a *Agent) Proposed() []plan.Item {
	if len(a.proposed) == 0 {
		return nil
	}
	return append([]plan.Item(nil), a.proposed...)
}

// Transcript returns a copy of the message list as it stood when Run last
// returned, trimmed so it is always safe to replay as a seed: a trailing
// assistant turn whose tool calls were not all answered (a run that stopped
// mid tool-batch, e.g. on a budget hit) is dropped, so no dangling tool_calls
// remain for a later phase to choke on.
func (a *Agent) Transcript() []llm.Message {
	msgs := trimDanglingToolCalls(a.transcript)
	if len(msgs) == 0 {
		return nil
	}
	return append([]llm.Message(nil), msgs...)
}

// trimDanglingToolCalls removes a trailing assistant turn (and anything after
// it) whose issued tool calls are not all answered by following tool-result
// messages. Only the last tool-issuing assistant turn can be incomplete,
// because the loop fully answers each batch before requesting the next; a
// complete transcript is returned unchanged.
func trimDanglingToolCalls(msgs []llm.Message) []llm.Message {
	last := -1
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == "assistant" && len(msgs[i].ToolCalls) > 0 {
			last = i
			break
		}
	}
	if last == -1 {
		return msgs
	}
	answered := map[string]bool{}
	for _, m := range msgs[last+1:] {
		if m.Role == "tool" {
			answered[m.ToolCallID] = true
		}
	}
	for _, tc := range msgs[last].ToolCalls {
		if !answered[tc.ID] {
			return msgs[:last]
		}
	}
	return msgs
}

// TokensUsed returns the token count after Run, seeded by PhaseOptions.SeedTokens.
func (a *Agent) TokensUsed() int { return a.tokensUsed }

// approvedFor reports whether the already-approved plan covers an intrusive
// check of (class, target, param). It is the execute-mode hard gate: only an
// item with Status == StatusApproved that Matches can authorise a check.
func (a *Agent) approvedFor(class, target, param string) bool {
	for _, it := range a.approvedPlan {
		if it.Status == plan.StatusApproved && plan.Matches(it, class, target, param, "") {
			return true
		}
	}
	return false
}

// targetHostnames returns the deduplicated, lowercased, in-scope hostnames
// derived from a.targets. A target may be a URL (https://app.example.com/) or a
// bare host; url.Parse gives the hostname, falling back to the trimmed raw
// string when the target is not a parseable URL (e.g. a bare "host:port"). When
// a hostname that is out of scope is dropped so the network tools never touch a
// host outside the engagement. These tools are scope-gated, so they fail closed
// (return nothing) when no policy engine is configured.
func (a *Agent) targetHostnames() []string {
	if a.pol == nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, t := range a.targets {
		h := hostnameOf(t)
		if h == "" {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		// Scope is checked against the raw target first (so a host/path* entry
		// matches a target URL carrying that path, as RunNuclei does) and then
		// against the bare host (so a schemeless "host:port" test target still
		// passes). A hostname matching neither is out of scope and dropped.
		if !a.pol.Check("GET", t).Allowed && !a.pol.Check("GET", "http://"+h).Allowed {
			continue
		}
		out = append(out, h)
	}
	return out
}

// baseTargetURL returns the engagement's primary target as an absolute base URL
// (scheme + host only), or nil when no target parses. A schemeless "host:port"
// target is treated as http.
func (a *Agent) baseTargetURL() *url.URL {
	for _, t := range a.targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		u, err := url.Parse(t)
		if err != nil || u.Host == "" {
			u, err = url.Parse("http://" + t)
		}
		if err != nil || u.Host == "" {
			continue
		}
		return &url.URL{Scheme: u.Scheme, Host: u.Host}
	}
	return nil
}

// resolveURL turns a model-supplied URL into an absolute one. The model often
// emits a bare path ("/rest/admin"); the scope policy then rejects it as a
// hostless URL even though the path is on the in-scope target. A pure relative
// reference (no scheme, host or opaque part) is resolved against the engagement's
// primary target; an already-absolute URL is returned unchanged, as is an
// unparseable value (the policy still decides). This can never reach a new host:
// the base is the engagement's own target, and the resolved URL still passes the
// scope check.
func (a *Agent) resolveURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return raw
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" {
		return raw
	}
	base := a.baseTargetURL()
	if base == nil {
		return raw
	}
	return base.ResolveReference(u).String()
}

// resolveToolURLs resolves a model tool call's "url" and "target" string args
// against the base target (see resolveURL). It returns the args byte-identical
// when nothing hostless was present, so non-URL tools and absolute URLs are
// untouched.
func (a *Agent) resolveToolURLs(raw json.RawMessage) json.RawMessage {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return raw
	}
	changed := false
	for _, k := range []string{"url", "target"} {
		if s, ok := m[k].(string); ok {
			if r := a.resolveURL(s); r != s {
				m[k] = r
				changed = true
			}
		}
	}
	if !changed {
		return raw
	}
	if b, err := json.Marshal(m); err == nil {
		return b
	}
	return raw
}

// hostnameOf derives the lowercased hostname from a target string. A URL yields
// its Hostname(); anything that does not parse as a URL (a bare host, or a
// "host:port" that url.Parse rejects) falls back to the trimmed, lowercased raw
// string so the port is preserved for a local test host.
func hostnameOf(target string) string {
	t := strings.ToLower(strings.TrimSpace(target))
	if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return t
}

// estimateTokens is a rough chars/4 estimate; providers expose no usage.
func estimateTokens(s string) int { return (len(s) + 3) / 4 }

// techSummaryMessage renders a per-host tech line from the fingerprint profiles,
// shown to the discover model. Hosts are sorted for determinism; a host with no
// detected techs is omitted, and an empty result (no profiles, or none with
// techs) yields "" so no message is added.
func techSummaryMessage(profiles map[string]techfp.TechProfile) string {
	if len(profiles) == 0 {
		return ""
	}
	hosts := make([]string, 0, len(profiles))
	for h := range profiles {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	var b strings.Builder
	b.WriteString("Fingerprinted tech stack per host:")
	any := false
	for _, h := range hosts {
		techs := profiles[h].Techs()
		if len(techs) == 0 {
			continue
		}
		any = true
		b.WriteString("\n- " + h + ": " + strings.Join(techs, ", "))
	}
	if !any {
		return ""
	}
	return b.String()
}

// approvedPlanMessage renders the execute-phase user message that lists the
// APPROVED plan items the model must run, in plan order. For each item it names
// the class, target, param (when set) and check_id (when set), and instructs
// the model to run exactly those via the matching tool (run_stack_check with the
// check_id for a stack-check item). Only StatusApproved items are listed — a
// proposed/rejected item would only invite a gate refusal and a stall. The
// target is emitted verbatim so the string round-trips through the execute gate
// unchanged. Returns "" when no item is approved, so a nil/empty plan adds no
// message.
func approvedPlanMessage(items []plan.Item) string {
	var b strings.Builder
	n := 0
	for _, it := range items {
		if it.Status != plan.StatusApproved {
			continue
		}
		if n == 0 {
			b.WriteString("Approved plan to execute. Run EXACTLY these items, each via its matching tool " +
				"(use run_stack_check with the check_id for a stack-check item); do not run anything else:")
		}
		n++
		b.WriteString("\n- class=" + it.Class + " target=" + it.Target)
		if it.Param != "" {
			b.WriteString(" param=" + it.Param)
		}
		if it.CheckID != "" {
			b.WriteString(" check_id=" + it.CheckID)
		}
	}
	if n == 0 {
		return ""
	}
	return b.String()
}

// Run executes the loop until the model stops calling tools or a budget is hit.
// Budget exhaustion (requests, duration, tokens) ends the run cleanly with nil.
func (a *Agent) Run(ctx context.Context) error {
	if a.budgets.MaxDuration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.budgets.MaxDuration)
		defer cancel()
	}
	tools := a.toolDefsForPhase()
	// Seed the token count from a prior phase. When a transcript is carried over,
	// its tokens were already counted there, so do NOT re-estimate them; only the
	// default system+accounts seed is counted fresh.
	tokens := a.seedTokens
	var msgs []llm.Message
	if len(a.seedTranscript) > 0 {
		msgs = append([]llm.Message(nil), a.seedTranscript...)
	} else {
		accts := "Accounts:"
		for _, ac := range a.accounts {
			accts += fmt.Sprintf(" %s(role=%s)", ac.ID, ac.Role)
		}
		msgs = []llm.Message{
			{Role: "system", Text: systemPromptFor(a.phase)},
			{Role: "user", Text: accts},
		}
		// Discover: show the model a per-host tech summary from fingerprinting so
		// it can reason about the stack (which native checks apply, which CVEs are
		// plausible) alongside the recon surface.
		if a.phase == "discover" {
			if sum := techSummaryMessage(a.techProfiles); sum != "" {
				msgs = append(msgs, llm.Message{Role: "user", Text: sum})
			}
		}
		// Execute: tell the model exactly what was APPROVED. The gate already
		// holds the approved plan (Consumer 2), but without being told the model
		// cannot supply the opaque check_id run_stack_check requires, nor know
		// which targets/params are approved — so approved items would never be
		// invoked. This is informational only; the fail-closed gate is unchanged.
		// On a resumed/looped execute run (seed transcript present) this message is
		// already carried forward in the seed, so it is added only on a fresh start.
		if a.phase == "execute" {
			if msg := approvedPlanMessage(a.approvedPlan); msg != "" {
				msgs = append(msgs, llm.Message{Role: "user", Text: msg})
			}
		}
		for _, m := range msgs {
			tokens += estimateTokens(m.Text)
		}
	}
	// Capture the final conversation and token count on every return path for
	// persistence (Transcript/TokensUsed). msgs and tokens are captured by
	// reference, so the defer reads their values as of the return.
	defer func() {
		a.transcript = msgs
		a.tokensUsed = tokens
	}()
	var (
		dupStreak          int
		unproductiveStreak int
		prevCall           string
		nudged             bool
	)
	for iter := 0; iter < maxIterations; iter++ {
		if a.budgets.MaxTokens > 0 && tokens > a.budgets.MaxTokens {
			a.outcome = OutcomeTokenBudget
			return nil
		}
		resp, err := a.p.Chat(ctx, msgs, tools)
		if err != nil {
			if ctx.Err() != nil {
				a.outcome = OutcomeDuration
				return nil
			}
			if errors.Is(err, llm.ErrProviderLimit) {
				a.outcome = OutcomeProviderLimit
				return nil
			}
			// A genuine, non-recoverable provider error: record a distinct
			// outcome so a failed run is never reported as "completed".
			a.outcome = OutcomeProviderError
			return fmt.Errorf("llm chat: %w", err)
		}
		// Prefer provider-reported usage; fall back to chars/4 when absent.
		realUsage := resp.Usage.InputTokens+resp.Usage.OutputTokens > 0
		if realUsage {
			tokens += resp.Usage.InputTokens + resp.Usage.OutputTokens
		} else {
			tokens += estimateTokens(resp.Text)
		}
		if len(resp.ToolCalls) == 0 {
			switch resp.StopReason {
			case "", llm.StopEndTurn:
				a.outcome = OutcomeCompleted
			case llm.StopMaxTokens:
				a.outcome = OutcomeTruncated
			case llm.StopRefusal:
				a.outcome = OutcomeRefused
			default:
				a.outcome = OutcomeProviderLimit
			}
			return nil
		}
		msgs = append(msgs, llm.Message{Role: "assistant", Text: resp.Text, ToolCalls: resp.ToolCalls, Native: resp.Native})
		for _, tc := range resp.ToolCalls {
			if !realUsage {
				tokens += estimateTokens(string(tc.Args))
			}
			key := tc.Name + "\x00" + string(tc.Args)
			if key == prevCall {
				dupStreak++
			} else {
				dupStreak = 1
			}
			prevCall = key
			out, err := a.dispatch(ctx, tc)
			if err == nil {
				// An execute-gate or http_request-gate refusal returns a nil error
				// but did no work, so it must count as unproductive: otherwise a
				// model that varies the refused target each turn resets the streak
				// and loops to the iteration cap. (A phase-guard refusal returns an
				// error and is already counted below.)
				if strings.HasPrefix(out, gateRefusalPrefix) || strings.HasPrefix(out, httpGateRefusalPrefix) || strings.HasPrefix(out, jwtGateRefusalPrefix) || strings.HasPrefix(out, rateLimitGateRefusalPrefix) || strings.HasPrefix(out, resetRateLimitGateRefusalPrefix) || strings.HasPrefix(out, registrationRateLimitGateRefusalPrefix) {
					unproductiveStreak++
				} else {
					unproductiveStreak = 0
				}
			} else {
				if isBudget(err) {
					a.outcome = OutcomeRequestBudget
					return nil
				}
				if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
					a.outcome = OutcomeDuration
					return nil
				}
				out = "error: " + err.Error()
				unproductiveStreak++
			}
			// Secondary net over error strings, Notes and URLs; evidence and
			// recon secrets are already redacted structurally in dispatch.
			out = llm.Redact(out)
			if !realUsage {
				tokens += estimateTokens(out)
			}
			// Cap what enters the transcript: every tool result is re-sent on all
			// later turns, so one oversized body is paid for repeatedly.
			msgs = append(msgs, llm.Message{Role: "tool", Text: capToolOutput(out), ToolCallID: tc.ID})
			if dupStreak >= stallStopThreshold || unproductiveStreak >= stallStopThreshold {
				a.outcome = OutcomeStalled
				return nil
			}
		}
		if !nudged && (dupStreak >= stallNudgeThreshold || unproductiveStreak >= stallNudgeThreshold) {
			nudged = true
			msgs = append(msgs, llm.Message{Role: "user", Text: stallNudgeMessage})
		}
		if ctx.Err() != nil {
			a.outcome = OutcomeDuration
			return nil
		}
	}
	a.outcome = OutcomeIterationCap
	return nil // iteration cap reached
}
