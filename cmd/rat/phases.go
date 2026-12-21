package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/cntunglam/rat/internal/agent"
	"github.com/cntunglam/rat/internal/audit"
	"github.com/cntunglam/rat/internal/browserrecon"
	"github.com/cntunglam/rat/internal/checks"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/history"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/kb"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/oast"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/cntunglam/rat/internal/report"
	"github.com/cntunglam/rat/internal/techfp"
	"github.com/cntunglam/rat/internal/toolexec"
	"github.com/cntunglam/rat/internal/verifier"
	"github.com/cntunglam/rat/internal/workspace"
)

// defaultMaxLoopbacks bounds how many times a verify-gate may loop the
// engagement back to an earlier phase. Safety property: loop-backs are bounded,
// so a model (or operator) cannot cycle discover/execute indefinitely and blow
// past the engagement budget.
const defaultMaxLoopbacks = 3

// OutcomeLoopCapReached is printed, and a terminal phase set, when the verify
// gate tries to loop back once too often.
const OutcomeLoopCapReached = "stopped: loop-back cap reached"

// loopTargets maps a --loop-to phase name to the State.Phase value that re-arms
// that phase for another run: looping to discover restarts from scratch;
// looping to execute re-runs against the already-approved plan.
var loopTargets = map[string]string{
	"discover": workspace.PhaseNew,
	"execute":  workspace.PhasePlanApproved,
}

// phaseEngine builds the policy + engine for one phase and seeds them from the
// engagement's already-consumed budget so the request cap and token/duration
// budgets hold across phases and loop-backs (per-engagement, not per-process).
// Returns the effective token seed and phase-scoped budgets.
func phaseEngine(cfg *config.Engagement, c workspace.Consumed) (*policy.Engine, *httpengine.Engine, config.Budgets, int) {
	pol := policy.New(cfg.Scope, cfg.Policy)
	eng := httpengine.New(cfg.Accounts, pol, cfg.Budgets.MaxRequests)
	eng.SeedRequests(c.Requests)
	budgets := cfg.Budgets
	if cfg.Budgets.MaxDuration > 0 {
		// Unlimited stays 0; otherwise charge the already-spent duration against
		// the cap, never dropping below 1ns (0 would read as "unlimited").
		remaining := cfg.Budgets.MaxDuration - c.Duration
		if remaining < time.Nanosecond {
			remaining = time.Nanosecond
		}
		budgets.MaxDuration = remaining
	}
	return pol, eng, budgets, c.Tokens
}

// writeBackBudget records a phase's engine spend (requests, duration, out-of-scope
// blocks) into the engagement state. It carries NO model-token count, so it is
// safe to call before an agent exists — e.g. when recon fails before the agent is
// built — without re-spending those requests on a retry.
func writeBackBudget(w *workspace.Workspace, eng *httpengine.Engine, elapsed time.Duration) {
	w.State.Consumed.Requests = eng.RequestsUsed()
	w.State.Consumed.Duration += elapsed
	// Each phase builds a fresh engine, so its blocked count is this phase only.
	w.State.OutOfScopeBlocked += eng.BlockedOutOfScope()
}

// writeBackConsumed records a completed phase's full resource usage (budget plus
// model tokens) and the agent's stop outcome for the phase, so the next phase
// starts where this one ended and the report can tell a clean run from a stopped
// one.
func writeBackConsumed(w *workspace.Workspace, eng *httpengine.Engine, ag *agent.Agent, elapsed time.Duration, phase string) {
	writeBackBudget(w, eng, elapsed)
	w.State.Consumed.Tokens = ag.TokensUsed()
	if w.State.PhaseOutcomes == nil {
		w.State.PhaseOutcomes = map[string]string{}
	}
	w.State.PhaseOutcomes[phase] = ag.Outcome()
}

// effectiveMaxLoopbacks resolves the loop-back cap from config, falling back to
// the built-in default when unset/non-positive (consistent with runPipeline).
func effectiveMaxLoopbacks(cfg *config.Engagement) int {
	if cfg.MaxLoopbacks <= 0 {
		return defaultMaxLoopbacks
	}
	return cfg.MaxLoopbacks
}

// normalSourcePhases lists, per phase command, the phases from which it may run
// as normal (first-time) work. A command invoked from any other phase is either a
// bounded manual re-arm (see rearmSpecs) or refused.
var normalSourcePhases = map[string]map[string]bool{
	"discover": phaseSet(workspace.PhaseNew),
	"approve":  phaseSet(workspace.PhaseDiscovered, workspace.PhasePlanApproved),
	"execute":  phaseSet(workspace.PhaseDiscovered, workspace.PhasePlanApproved),
	"verify":   phaseSet(workspace.PhaseExecuted),
}

// rearmSpec describes how a manual re-invocation of an already-completed phase is
// treated: the completed phases it may re-arm from, and the phase it re-arms to.
type rearmSpec struct {
	from map[string]bool
	to   string
}

// rearmSpecs defines the manual re-arm behaviour for the phases that may be
// re-run. A manual re-run is a loop-back and is bounded by RecordLoop exactly
// like a verify-gate loop, so repeated manual re-invocation cannot cycle work
// past max_loopbacks. approve and verify have no re-arm: from a non-normal phase
// they simply refuse.
var rearmSpecs = map[string]rearmSpec{
	"discover": {from: phaseSet(workspace.PhaseDiscovered, workspace.PhasePlanApproved, workspace.PhaseExecuted), to: workspace.PhaseNew},
	"execute":  {from: phaseSet(workspace.PhaseExecuted), to: workspace.PhasePlanApproved},
}

func phaseSet(ps ...string) map[string]bool {
	m := make(map[string]bool, len(ps))
	for _, p := range ps {
		m[p] = true
	}
	return m
}

// guardSource enforces a command's source-phase precondition and routes a manual
// re-arm of an already-completed phase through RecordLoop. It returns:
//   - (false, nil): proceed — a normal source, or a within-cap re-arm that has
//     been recorded and whose phase has been re-armed (and persisted).
//   - (true, nil): the loop-back cap was reached; the phase is set to PhaseStopped
//     and persisted, and the caller must stop without running (make no model call).
//   - (false, err): the current phase is not a valid source; the caller refuses.
func guardSource(w *workspace.Workspace, cmd string, maxLoopbacks int) (stopped bool, err error) {
	phase := w.State.Phase
	if normalSourcePhases[cmd][phase] {
		return false, nil
	}
	if spec, ok := rearmSpecs[cmd]; ok && spec.from[phase] {
		rerr := w.RecordLoop("manual", phase, cmd, "manual re-run", maxLoopbacks)
		if errors.Is(rerr, workspace.ErrLoopCap) {
			w.State.Phase = workspace.PhaseStopped // terminal: halted short of completion
			if serr := w.Save(); serr != nil {
				return false, serr
			}
			return true, nil
		}
		if rerr != nil {
			return false, rerr
		}
		// Re-arm the phase and persist the loop accounting before any work runs.
		w.State.Phase = spec.to
		if serr := w.Save(); serr != nil {
			return false, serr
		}
		return false, nil
	}
	return false, fmt.Errorf("%s: cannot run from phase %q (expected %s)", cmd, phase, expectedPhases(cmd))
}

// expectedPhases is the sorted, human-readable list of normal source phases for a
// command, for a refusal message.
func expectedPhases(cmd string) string {
	var ps []string
	for p := range normalSourcePhases[cmd] {
		ps = append(ps, p)
	}
	sort.Strings(ps)
	return strings.Join(ps, " or ")
}

// stderr is where operator-facing errors go (swappable in tests).
var stderr io.Writer = os.Stderr

// printErr prints an error for the operator. The text is redacted first: a
// proxy or compromised endpoint can echo a credential in an error body.
func printErr(err error) {
	fmt.Fprintln(stderr, "error:", llm.Redact(err.Error()))
}

// checkProduction enforces the production-target guard before any request is
// sent: it logs a loud warning and, when refuse_on_production is set, refuses.
func checkProduction(cfg *config.Engagement) error {
	if !cfg.IsProduction {
		return nil
	}
	log.Printf("WARNING: target is flagged as PRODUCTION (%q); proceed with extreme care", cfg.Name)
	if cfg.RefuseOnProduction {
		return errors.New("refusing to run: target is production and refuse_on_production is set")
	}
	return nil
}

// markVerified persists the results gate's acceptance: active findings with no
// explicit verification outcome become "verified".
func markVerified(w *workspace.Workspace) error {
	store, err := loadOrNewResults(w)
	if err != nil {
		return err
	}
	store.MarkVerifiedUnset()
	return w.SaveResults(store)
}

// reportEligible reports whether the engagement may be rendered: a normal
// verified run, or a loop-capped (stopped) run producing a partial report.
func reportEligible(phase string) bool {
	return phase == workspace.PhaseVerified || phase == workspace.PhaseStopped
}

// runReport renders the persisted results into outDir and marks the engagement
// reported. It refuses from phases before verification.
func runReport(w *workspace.Workspace, outDir string) error {
	return runReportFor(context.Background(), w, outDir, nil)
}

// runReportFor is runReport with the engagement config (when known) so the
// history record carries the engagement name and targets.
func runReportFor(ctx context.Context, w *workspace.Workspace, outDir string, cfg *config.Engagement) error {
	// Reuse (or open, when cfg enables it) the engagement's audit.db for a report
	// phase event. ctx may already carry the run's log (from runPipeline).
	_, alog, closeAudit := acquireAudit(ctx, cfg, w.Dir)
	defer closeAudit()
	span := audit.Span{ID: audit.NewSpanID(), Phase: "report"}
	emitPhase(alog, span, "report start", "", 0)
	var reportErr error
	defer func() {
		outcome := "ok"
		if reportErr != nil {
			outcome = "stopped"
		}
		emitPhase(alog, span, "report complete", outcome, 0)
	}()
	reportErr = runReportInner(w, outDir, cfg)
	return reportErr
}

// runReportInner renders the persisted results; runReportFor wraps it with the
// phase-span audit events.
func runReportInner(w *workspace.Workspace, outDir string, cfg *config.Engagement) error {
	if !reportEligible(w.State.Phase) {
		return fmt.Errorf("report: engagement is in phase %q; run `verify --advance` first (report needs %q or %q)",
			w.State.Phase, workspace.PhaseVerified, workspace.PhaseStopped)
	}
	// output_dir is optional; when unset the report renders into a report/
	// subdir of the workspace, keeping the shareable artifacts separate from
	// the raw workspace state (Render creates the dir 0700).
	if strings.TrimSpace(outDir) == "" {
		outDir = filepath.Join(w.Dir, "report")
	}
	store, err := loadOrNewResults(w)
	if err != nil {
		return err
	}
	outcome := "completed: results verified"
	switch {
	case w.State.Phase == workspace.PhaseStopped:
		outcome = OutcomeLoopCapReached + " (partial report)"
	default:
		// A phase whose agent stopped on a budget/stall/truncation/iteration cap must
		// not be reported as a clean, verified run even though the gate advanced.
		if inc := incompletePhases(w.State.PhaseOutcomes); inc != "" {
			outcome = "incomplete: " + inc + " (results are partial; not a verified-complete run)"
		}
	}
	stats := report.RunStats{OutOfScopeBlocked: w.State.OutOfScopeBlocked, Loopbacks: w.State.Loopbacks, Outcome: outcome,
		InjectionSweep: w.State.InjectionSweep}
	if err := report.Render(store, stats, outDir); err != nil {
		return err
	}
	if len(store.List()) == 0 {
		log.Print("run outcome: 0 findings recorded; no issues were surfaced. This is NOT a clean bill of health: confirm scope, accounts and budgets were adequate.")
	}
	recordHistory(w, cfg, store, outcome)
	w.State.Phase = workspace.PhaseReported
	return w.Save()
}

// historyPath returns the operator-local history.db location. It is a package
// var so tests can redirect it. AIPENTEST_HISTORY overrides; otherwise it is
// <user config dir>/aipentest/history.db (e.g. ~/.config/rat on Linux).
var historyPath = func() string {
	if p := os.Getenv("AIPENTEST_HISTORY"); p != "" {
		return p
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "aipentest", "history.db")
}

// recordHistory appends the completed engagement to the cross-run history. It
// is strictly best-effort: any failure is logged as a warning and never fails
// the report. Secret values are masked inside history.Append.
func recordHistory(w *workspace.Workspace, cfg *config.Engagement, store *finding.Store, outcome string) {
	path := historyPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		log.Printf("warning: history not recorded (%v)", err)
		return
	}
	h, err := history.Open(path)
	if err != nil {
		log.Printf("warning: history not recorded (%v)", err)
		return
	}
	defer h.Close()
	name, target := filepath.Base(w.Dir), ""
	if cfg != nil {
		if cfg.Name != "" {
			name = cfg.Name
		}
		target = strings.Join(cfg.Targets, ",")
	}
	profiles, err := w.LoadTechProfiles()
	if err != nil {
		log.Printf("warning: history: tech profiles unavailable (%v)", err)
	}
	eng := history.Engagement{Name: name, Target: target, Started: time.Now(), Outcome: outcome}
	if err := h.Append(eng, profiles, store.List()); err != nil {
		log.Printf("warning: history not recorded (%v)", err)
	}
}

// incompletePhases summarizes any phase whose agent did not finish cleanly, for
// the report outcome. It returns "" when every recorded phase completed (or none
// were recorded), so a clean run keeps the "completed: results verified" outcome.
func incompletePhases(outcomes map[string]string) string {
	var parts []string
	for _, ph := range []string{"discover", "execute"} {
		if oc := outcomes[ph]; oc != "" && oc != agent.OutcomeCompleted {
			parts = append(parts, ph+" "+oc)
		}
	}
	return strings.Join(parts, "; ")
}

// netOptionsFor builds the network-recon options from the engagement config.
func netOptionsFor(cfg *config.Engagement) agent.NetworkOptions {
	return agent.NetworkOptions{EnableCT: cfg.EnableCT, FullPortScan: cfg.FullPortScan, UDPScan: cfg.UDPScan}
}

// openKB opens the tech-fingerprint knowledge base. It is a package var so a
// test can simulate an unavailable kb (graceful degradation). Production uses
// the embedded, in-memory seed, so no external .db file is required and the only
// realistic failure is a corrupt embedded seed — which the test substitutes for.
var openKB = func() (*kb.KB, error) { return kb.OpenMemory() }

// newBrowser builds the scope-gated headless recon browser. It is a package var
// so a test can inject a FakeBrowser in place of a real Chrome (the openKB seam
// pattern).
var newBrowser = func(opts browserrecon.Options) (browserrecon.Browser, error) {
	return browserrecon.NewRodBrowser(opts)
}

// chromeAvailable reports whether a local Chrome/Chromium binary exists. It is a
// package var so a test can force the Chrome-absent degradation path.
var chromeAvailable = browserrecon.ChromeAvailable

// browserMaxDepth bounds the browser pass's same-origin crawl.
const browserMaxDepth = 2

// concernSurfacerTimeout bounds the passive injection-concern surfacer's single
// out-of-budget provider call so a hung provider cannot stall discover.
const concernSurfacerTimeout = 60 * time.Second

// formCollector wraps a Browser so every page Harvest renders also yields its
// <form>s as approval-gated proposed plan items (scope-filtered, with IDs), with
// no second render of the targets. It deliberately does NOT forward the optional
// Browser extensions (SessionInjector / LiveRenderer): login and account
// injection run on the raw browser BEFORE Harvest, so hiding them here is safe.
type formCollector struct {
	browserrecon.Browser
	pol *policy.Engine

	mu  sync.Mutex
	got []plan.Item
	raw []browserrecon.Form // every form seen, Action resolved to absolute
}

// resolveFormAction resolves a form's action against its page URL exactly as
// browserrecon.FormItems does (empty/unparseable action -> the page URL).
func resolveFormAction(action, pageURL string) string {
	target := pageURL
	base, _ := url.Parse(pageURL)
	if a := strings.TrimSpace(action); a != "" && base != nil {
		if ref, err := url.Parse(a); err == nil {
			target = base.ResolveReference(ref).String()
		}
	}
	return target
}

// csrfConcerns maps discovered forms through the deterministic CSRF check,
// keeping only concerns whose resolved action is in scope.
func csrfConcerns(forms []browserrecon.Form, cookies []*http.Cookie, pol *policy.Engine) []finding.Finding {
	var out []finding.Finding
	for _, form := range forms {
		if pol != nil && !pol.Check("GET", form.Action).Allowed {
			continue
		}
		if f, ok := checks.CSRFConcern(form, cookies); ok {
			out = append(out, f)
		}
	}
	return out
}

func (f *formCollector) Render(ctx context.Context, url string) (browserrecon.Page, error) {
	page, err := f.Browser.Render(ctx, url)
	if err != nil {
		return page, err
	}
	var add []plan.Item
	var rawAdd []browserrecon.Form
	for _, rf := range page.Forms() {
		rf.Action = resolveFormAction(rf.Action, url)
		rf.PageURL = url
		rawAdd = append(rawAdd, rf)
	}
	if len(rawAdd) > 0 {
		f.mu.Lock()
		f.raw = append(f.raw, rawAdd...)
		f.mu.Unlock()
	}
	for _, it := range browserrecon.FormItems(page.Forms(), url) {
		// A form action can point off-host; keep only in-scope targets, exactly as
		// stackCheckProposals gates its proposals.
		if f.pol != nil && !f.pol.CheckScope(it.Target).Allowed {
			continue
		}
		it.ID = plan.NewID() // so approve --item can reference a mutating form
		add = append(add, it)
	}
	if len(add) > 0 {
		f.mu.Lock()
		f.got = append(f.got, add...)
		f.mu.Unlock()
	}
	return page, nil
}

func (f *formCollector) forms() []browserrecon.Form {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]browserrecon.Form(nil), f.raw...)
}

func (f *formCollector) items() []plan.Item {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]plan.Item(nil), f.got...)
}

// operatorSecretWait bounds how long the browser pass waits for an operator to
// paste an out-of-band login secret; a magic link or OTP code expires, so the
// wait is finite.
const operatorSecretWait = 5 * time.Minute

// sharedOperatorSecrets memoizes one operator SecretSource per process so the
// discover and execute browser passes share a single reader over os.Stdin (two
// readers would race on it). The phases run sequentially, so a plain memo is
// enough. operatorSecrets is a package var so a test can substitute a scripted
// source, mirroring the newBrowser seam.
var sharedOperatorSecrets browserrecon.SecretSource

var operatorSecrets = func() browserrecon.SecretSource {
	if sharedOperatorSecrets == nil {
		sharedOperatorSecrets = browserrecon.NewOperatorSecretSource(os.Stdin, stderr, operatorSecretWait)
	}
	return sharedOperatorSecrets
}

// buildExecuteBrowser builds the scope-gated recon browser the execute-phase
// run_dom_xss tool drives, or returns nil when browser-recon is off or no Chrome
// is available (execute then proceeds exactly as today, with run_dom_xss simply
// not offered). It emits the known scope-residual warning, threads the session so
// the DOM-XSS check runs authenticated, and returns the browser for the CALLER to
// Close. Every browser/auth failure is non-fatal: it degrades to no browser (or
// an unauthenticated one) without failing the phase.
func buildExecuteBrowser(ctx context.Context, w *workspace.Workspace, cfg *config.Engagement, pol *policy.Engine, eng *httpengine.Engine) browserrecon.Browser {
	if !cfg.BrowserRecon {
		return nil
	}
	if !cfg.AllowDestructive {
		fmt.Fprintln(stderr, "NOTE: browser_recon carries an off-scope-leak privacy residual and requires allow_destructive; the execute browser is not launched, so run_dom_xss, the session-lifecycle checks (test_session: session-fixation / session-invalidation) and the rate-limit checks (test_rate_limit / test_reset_rate_limit / test_registration_rate_limit) are unavailable this run.")
		return nil
	}
	if cfg.ChromePath == "" && !chromeAvailable() {
		fmt.Fprintln(stderr, "NOTE: browser_recon is enabled but no local Chrome/Chromium was found; the DOM-XSS execute check, the session-lifecycle checks (test_session) and the rate-limit checks (test_rate_limit / test_reset_rate_limit / test_registration_rate_limit) are unavailable this run.")
		return nil
	}
	b, err := newBrowser(browserrecon.Options{
		Pol:          pol,
		Budget:       eng,
		ChromePath:   cfg.ChromePath,
		SecretSource: operatorSecrets(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "WARNING: browser-recon unavailable: %s; the DOM-XSS execute check, the session-lifecycle checks (test_session) and the rate-limit checks (test_rate_limit / test_reset_rate_limit / test_registration_rate_limit) are skipped this run.\n", llm.Redact(err.Error()))
		return nil
	}
	// SAFETY: the CDP Fetch interceptor CANNOT gate WebSocket/preconnect traffic.
	// The browser pass ships opt-in and accepts this residual; show it whenever the
	// browser runs.
	fmt.Fprintln(stderr, "WARNING: "+browserrecon.KnownScopeLimitation)
	authenticateExecuteBrowser(ctx, w, cfg, pol, b)
	return b
}

// authenticateExecuteBrowser gives the execute browser the same identity discover
// used, so an approved DOM-XSS check runs authenticated. It prefers the RAW
// session captured and persisted LOCALLY in discover; failing that it re-logs in
// or injects an account exactly as the discover pass does. Every failure is
// non-fatal — the check then runs unauthenticated. The session is never sent to
// the provider: it is injected straight into the local browser.
func authenticateExecuteBrowser(ctx context.Context, w *workspace.Workspace, cfg *config.Engagement, pol *policy.Engine, b browserrecon.Browser) {
	if inj, ok := b.(browserrecon.SessionInjector); ok {
		if sess, err := w.LoadSession(); err == nil && sessionHasCreds(sess) {
			if serr := inj.SetSession(sess); serr == nil {
				return
			} else {
				fmt.Fprintf(stderr, "WARNING: reusing the saved browser session failed: %s; re-authenticating.\n", llm.Redact(serr.Error()))
			}
		}
	}
	switch {
	case cfg.BrowserLogin.URL != "":
		if _, err := browserrecon.Login(ctx, b, cfg.BrowserLogin); err != nil {
			fmt.Fprintf(stderr, "WARNING: browser login failed: %s; continuing unauthenticated.\n", llm.Redact(err.Error()))
		}
	case len(cfg.Accounts) > 0:
		if host := firstInScopeHost(cfg.Targets, pol); host != "" {
			if err := browserrecon.InjectAccount(b, cfg.Accounts[0], host); err != nil {
				fmt.Fprintf(stderr, "WARNING: account injection failed: %s; continuing unauthenticated.\n", llm.Redact(err.Error()))
			}
		}
	}
}

// sessionHasCreds reports whether a persisted session carries an injectable
// credential (a cookie or a bearer token). LocalStorage alone is not injectable
// via SetSession, so it does not count.
func sessionHasCreds(s browserrecon.Session) bool {
	return len(s.Cookies) > 0 || s.BearerToken != ""
}

// firstInScopeHost returns the hostname of the first configured target that
// policy places in scope. InjectAccount scopes the injected cookies to this host
// (derived from an in-scope engagement target, never from the account itself).
func firstInScopeHost(targets []string, pol *policy.Engine) string {
	for _, t := range targets {
		if pol != nil && !pol.CheckScope(t).Allowed {
			continue
		}
		if u, err := url.Parse(strings.TrimSpace(t)); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return ""
}

// runBrowserPass drives the opt-in, scope-gated browser recon pass. The caller
// guarantees cfg.BrowserRecon is set and a Chrome binary is available. It builds
// the gated browser (the policy engine + the shared per-engagement request
// budget are its ONLY safety — Ruling D), optionally authenticates, harvests the
// browser surface and collects form plan items, and returns them for the caller
// to merge. The captured session is returned RAW for the caller to persist
// LOCALLY; it is never sent to the provider. Every browser failure degrades to
// static-only (a redacted warning on stderr) without failing the phase. The
// known WebSocket/preconnect scope residual is printed PROMINENTLY whenever the
// pass actually runs.
func runBrowserPass(ctx context.Context, w *workspace.Workspace, cfg *config.Engagement, pol *policy.Engine, eng *httpengine.Engine) (surface recon.Surface, forms []plan.Item, sess browserrecon.Session, captured bool, rawForms []browserrecon.Form) {
	b, err := newBrowser(browserrecon.Options{Pol: pol, Budget: eng, ChromePath: cfg.ChromePath, SecretSource: operatorSecrets()})
	if err != nil {
		fmt.Fprintf(stderr, "WARNING: browser-recon unavailable: %s; continuing with static discovery only.\n", llm.Redact(err.Error()))
		auditWarn(ctx, "browser-recon unavailable; continuing with static discovery only")
		return recon.Surface{}, nil, browserrecon.Session{}, false, nil
	}
	defer b.Close()

	// SAFETY: the CDP Fetch interceptor CANNOT gate WebSocket/preconnect traffic.
	// The browser pass ships opt-in and accepts this residual; it MUST be shown to
	// the operator whenever the pass runs.
	fmt.Fprintln(stderr, "WARNING: "+browserrecon.KnownScopeLimitation)

	// Authenticated recon. A configured login drives the login form and the
	// captured session is returned RAW for LOCAL persistence (never provider-
	// bound). Otherwise an existing account's cookies/bearer may be injected.
	// Both run on the raw browser, not the form-collecting wrapper.
	switch {
	case cfg.BrowserLogin.URL != "":
		s, lerr := browserrecon.Login(ctx, b, cfg.BrowserLogin)
		if lerr != nil {
			fmt.Fprintf(stderr, "WARNING: browser login failed: %s; continuing unauthenticated.\n", llm.Redact(lerr.Error()))
		} else {
			sess, captured = s, true
		}
	case len(cfg.Accounts) > 0:
		if host := firstInScopeHost(cfg.Targets, pol); host != "" {
			if ierr := browserrecon.InjectAccount(b, cfg.Accounts[0], host); ierr != nil {
				fmt.Fprintf(stderr, "WARNING: account injection failed: %s; continuing unauthenticated.\n", llm.Redact(ierr.Error()))
			}
		}
	}

	// Harvest endpoints/secrets; the wrapper records each rendered page's forms,
	// so no target is rendered twice. Mutating forms are NEVER driven here.
	fc := &formCollector{Browser: b, pol: pol}
	bs, herr := browserrecon.Harvest(ctx, fc, cfg.Targets, pol, browserMaxDepth)
	if herr != nil {
		fmt.Fprintf(stderr, "WARNING: browser harvest incomplete: %s.\n", llm.Redact(herr.Error()))
	}

	// Surface the interceptor's out-of-scope aborts into the engagement tally so
	// the report can warn about them, alongside the HTTP engine's blocks.
	if ab, ok := b.(interface{ AbortedOutOfScope() int }); ok {
		w.State.OutOfScopeBlocked += ab.AbortedOutOfScope()
	}

	return bs, fc.items(), sess, captured, fc.forms()
}

// detectTechProfiles fingerprints the recon surface into per-host TechProfiles.
// It opens the knowledge base, runs Detection A (signal matching) and, when
// nuclei is available, enriches with Detection B (nuclei tech-detection). It
// degrades gracefully: a kb that will not open, or a detection error, disables
// fingerprinting for this run and returns a nil kb and nil profiles without
// failing the phase. When the returned kb is non-nil it is still open and the
// caller MUST Close it (it is also handed to the agent for run_nuclei).
func detectTechProfiles(ctx context.Context, pol *policy.Engine, targets []string, surface recon.Surface) (*kb.KB, map[string]techfp.TechProfile) {
	k, err := openKB()
	if err != nil {
		log.Printf("WARNING: tech fingerprinting disabled: knowledge base unavailable: %v", llm.Redact(err.Error()))
		auditWarn(ctx, "tech fingerprinting disabled: knowledge base unavailable")
		return nil, nil
	}
	profiles, err := techfp.Detect(surface.Signals, k)
	if err != nil {
		log.Printf("WARNING: tech fingerprinting disabled: detection failed: %v", llm.Redact(err.Error()))
		auditWarn(ctx, "tech fingerprinting disabled: detection failed")
		k.Close()
		return nil, nil
	}
	// Detection B: enrich with nuclei's tech-detection templates when nuclei is
	// installed. Absent nuclei (or no in-scope target) this is skipped and the
	// Detection-A profiles stand unchanged.
	if detected, skipped, derr := checks.RunTechDetect(ctx, toolexec.NewExecRunner(), pol, targets); derr != nil {
		log.Printf("WARNING: nuclei tech-detection enrichment failed: %v", llm.Redact(derr.Error()))
		auditWarn(ctx, "nuclei tech-detection enrichment failed")
	} else if !skipped {
		profiles = techfp.MergeDetected(profiles, detected)
	}
	return k, profiles
}

// postureCheckProposals deterministically proposes every registered passive
// posture check once per in-scope target. Unlike stack checks these are
// universal: not gated on tech profiles or the kb. plan.Merge dedups.
func postureCheckProposals(targets []string, pol *policy.Engine) []plan.Item {
	var out []plan.Item
	seenRoot := map[string]bool{}
	for _, t := range targets {
		if pol != nil && !pol.Check("GET", t).Allowed {
			continue
		}
		// Posture checks probe the web root, so two targets on one host-root would
		// probe (and bill) it twice. Collapse to one proposal set per root (J).
		root := checks.RootURL(t)
		if seenRoot[root] {
			continue
		}
		seenRoot[root] = true
		for _, id := range checks.PostureCheckIDs() {
			if item, ok := checks.PostureProposedItem(id, t); ok {
				out = append(out, item)
			}
		}
	}
	return out
}

// exposureProposals deterministically proposes a non-mutating unauthenticated-
// exposure check against every in-scope PRIVILEGED endpoint — those discovered on
// the recon surface whose path denotes an admin/actuator/metrics/debug surface,
// plus a small seed of well-known privileged paths resolved against each target.
// Restricting to privileged paths (not the whole surface) is what keeps this
// deterministic sweep from flagging public-by-design endpoints. GET-only and
// non-mutating, so `approve --all-safe` accepts the items; plan.Merge dedups.
// Soft-404/catch-all hosts are handled at check time: recon sets its Soft404
// signal on any 200 canary without body comparison, so SPA-fallback hosts
// carry it while still gating privileged JSON endpoints — the per-target
// sibling canary in checks.CheckUnauthenticatedAccess is what distinguishes a
// catch-all body from real data.
func exposureProposals(surface recon.Surface, targets []string, pol *policy.Engine) []plan.Item {
	var out []plan.Item
	for _, u := range checks.ExposureTargets(surface.Endpoints, targets) {
		if pol != nil && !pol.Check("GET", u).Allowed {
			continue
		}
		out = append(out, plan.Item{
			ID:       plan.NewID(),
			Class:    "missing-authentication",
			Target:   u,
			CheckID:  checks.UnauthExposureCheckID,
			Mutating: false,
			Status:   plan.StatusProposed,
		})
	}
	return out
}

// idorProposals deterministically proposes a non-mutating broken-object-access
// (IDOR/BOLA) comparison for every in-scope object a JWT-carrying account owns —
// derived from the token's claims (e.g. /rest/basket/{bid}). The owner account id
// rides in Param; runSurfaceChecks pairs it against the other accounts via
// CompareAccess, which only reports a NON-owner reading the owner's object, so the
// sweep is false-positive-safe. GET-only, so `approve --all-safe` accepts the
// items; plan.Merge dedups.
func idorProposals(accounts []config.Account, targets []string, pol *policy.Engine) []plan.Item {
	// At least two accounts are needed for a cross-account comparison.
	if len(accounts) < 2 {
		return nil
	}
	var out []plan.Item
	for _, r := range checks.IDORTargets(accounts, targets) {
		if pol != nil && !pol.Check("GET", r.URL).Allowed {
			continue
		}
		out = append(out, plan.Item{
			ID:       plan.NewID(),
			Class:    "broken-access-control",
			Target:   r.URL,
			Param:    r.OwnerID,
			CheckID:  checks.IDORCheckID,
			Mutating: false,
			Status:   plan.StatusProposed,
		})
	}
	return out
}

// stackCheckProposals deterministically derives proposed native stack-check plan
// items from the detected profiles: for each in-scope configured target, the kb
// maps the host's detected techs (plus the generic "*" checks) to CheckIDs, and
// each CheckID with a registered implementation becomes a non-mutating, proposed
// plan.Item targeting that URL. It returns nil when the kb is unavailable or
// nothing maps; plan.Merge later dedups these against the model's proposals.
func stackCheckProposals(profiles map[string]techfp.TechProfile, targets []string, pol *policy.Engine, k *kb.KB) []plan.Item {
	if k == nil || len(profiles) == 0 {
		return nil
	}
	var out []plan.Item
	for _, t := range targets {
		// Only propose against an in-scope target, mirroring the nuclei/network
		// scope gate: a profile for an out-of-scope host must not seed a check.
		if pol != nil && !pol.Check("GET", t).Allowed {
			continue
		}
		prof, ok := profiles[signalsHostKey(t)]
		if !ok {
			continue
		}
		refs, err := k.Checks(prof.Techs())
		if err != nil {
			log.Printf("WARNING: stack-check lookup failed for %q: %v", t, llm.Redact(err.Error()))
			continue
		}
		for _, ref := range refs {
			// ProposedItem returns false for a kb CheckID with no registered
			// stack check; skip those so the plan never proposes a check that
			// can never run.
			if item, ok := checks.ProposedItem(ref.CheckID, t); ok {
				out = append(out, item)
			}
		}
	}
	return out
}

// accountsHaveJWT reports whether at least one configured account carries a
// JWT-shaped credential — a bearer token, or any cookie value, that
// checks.IsJWT. It applies checks.IsJWT the same way the agent's actingJWT
// detection does, so a jwt-forgery item is proposed exactly when test_jwt would
// have a token to forge from.
func accountsHaveJWT(accounts []config.Account) bool {
	for _, acct := range accounts {
		if checks.IsJWT(acct.BearerToken) {
			return true
		}
		for _, v := range acct.Cookies {
			if checks.IsJWT(v) {
				return true
			}
		}
	}
	return false
}

// firstInScopeTarget returns the first configured target policy places in scope,
// trimmed, or "" when none is in scope.
func firstInScopeTarget(targets []string, pol *policy.Engine) string {
	for _, t := range targets {
		tt := strings.TrimSpace(t)
		if tt == "" {
			continue
		}
		if pol != nil && !pol.Check("GET", tt).Allowed {
			continue
		}
		return tt
	}
	return ""
}

// resolveEndpoint resolves a (possibly relative) surface endpoint against base
// into an absolute URL string, or "" when it cannot be parsed.
func resolveEndpoint(base *url.URL, ep string) string {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return ""
	}
	ref, err := url.Parse(ep)
	if err != nil {
		return ""
	}
	if ref.IsAbs() {
		return ref.String()
	}
	if base == nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}

// jwtForgeryTarget picks the target for the proposed jwt-forgery item: the first
// in-scope discovered endpoint deeper than the site root (a likely
// authenticated/protected resource, the best forgery-replay target), resolved to
// an absolute URL; failing that it falls back to the configured app root (the
// first in-scope target). It returns "" only when no target is in scope.
func jwtForgeryTarget(surface recon.Surface, cfg *config.Engagement, pol *policy.Engine) string {
	root := firstInScopeTarget(cfg.Targets, pol)
	if root != "" {
		if base, err := url.Parse(root); err == nil {
			for _, ep := range surface.Endpoints {
				abs := resolveEndpoint(base, ep)
				if abs == "" {
					continue
				}
				if pol != nil && !pol.Check("GET", abs).Allowed {
					continue
				}
				if u, err := url.Parse(abs); err == nil && strings.Trim(u.Path, "/") != "" {
					return abs
				}
			}
		}
	}
	return root
}

// jwtForgeryProposals deterministically proposes ONE switch-gated jwt-forgery
// plan item when allow_destructive is on AND a configured account carries a JWT
// (so test_jwt would have a token to forge). The item is StatusProposed and,
// being a switch-gated class, is excluded from the --all-safe sweep and the
// ModelVerifier auto-approval (plan.AutoApprovable is false): it reaches
// execution only via an explicit operator `approve --item`. With the switch off
// (but a JWT account present) it proposes nothing and prints a one-line note that
// A07/JWT forgery needs allow_destructive, matching the browser-recon note style.
func jwtForgeryProposals(cfg *config.Engagement, surface recon.Surface, pol *policy.Engine) []plan.Item {
	if !accountsHaveJWT(cfg.Accounts) {
		return nil
	}
	if !cfg.AllowDestructive {
		fmt.Fprintln(stderr, "NOTE: an account carries a JWT, but A07 JWT-forgery testing is switch-gated and requires allow_destructive; no jwt-forgery item is proposed this run.")
		return nil
	}
	target := jwtForgeryTarget(surface, cfg, pol)
	if target == "" {
		return nil
	}
	return []plan.Item{{
		ID:        plan.NewID(),
		Class:     "jwt-forgery",
		Target:    target,
		Rationale: "an account carries a JWT; probe whether the endpoint accepts a forged token (alg:none / tampered claims / weak-secret resign). Switch-gated: approve explicitly to run.",
		Mutating:  plan.Classify("jwt-forgery", ""),
		Status:    plan.StatusProposed,
	}}
}

// sessionLifecycleProposals deterministically proposes a session-fixation AND a
// session-invalidation plan item when the discover browser pass actually ran
// (browserRan) AND an engagement-level browser_login is configured — the two
// conditions test_session needs at execute: a browser to drive and an account to
// log in and out with. Both are ordinary non-mutating classes (NOT switch-gated),
// so each item is StatusProposed and plan.AutoApprovable: the `--all-safe` sweep
// approves them like any other safe item, with no special-casing. The target is
// the discovered authenticated endpoint (jwtForgeryTarget, reused), falling back
// to the app root. It proposes nothing when no login is configured (silently, the
// common case); when a login IS configured but the browser did not run, it prints
// a one-line note (matching the browser-recon note style) so the near-miss is not
// silent. plan.Merge dedups, so a re-run never double-adds either item.
func sessionLifecycleProposals(cfg *config.Engagement, surface recon.Surface, pol *policy.Engine, browserRan bool) []plan.Item {
	if cfg.BrowserLogin.URL == "" {
		return nil
	}
	if !browserRan {
		fmt.Fprintln(stderr, "NOTE: a browser_login is configured, but the browser did not run this discover (browser_recon off, allow_destructive off, or no Chrome); no session-lifecycle items are proposed.")
		return nil
	}
	target := jwtForgeryTarget(surface, cfg, pol)
	if target == "" {
		return nil
	}
	mk := func(class, rationale string) plan.Item {
		return plan.Item{
			ID:        plan.NewID(),
			Class:     class,
			Target:    target,
			Rationale: rationale,
			Mutating:  plan.Classify(class, ""),
			Status:    plan.StatusProposed,
		}
	}
	return []plan.Item{
		mk("session-fixation", "a browser_login is configured; check whether the session identifier is rotated on login (session fixation). Non-destructive: logs the engagement's own account in."),
		mk("session-invalidation", "a browser_login is configured; check whether the captured session survives logout (broken session invalidation). Non-destructive: logs the engagement's own account in and out."),
	}
}

// rateLimitProposals deterministically proposes ONE switch-gated
// missing-rate-limit plan item when the discover browser pass actually ran
// (browserRan) AND the master kill-switch (allow_destructive) is on AND an
// engagement-level browser_login is configured — the three conditions
// test_rate_limit needs at execute: a browser to capture the credential-bearing
// login request, the destructive switch (the check replays a burst of failed
// logins), and a login page to replay against. The target is the configured
// login page (cfg.BrowserLogin.URL) EXACTLY, because the test_rate_limit tool
// gates on a.loginSpec.URL (= cfg.BrowserLogin.URL): a proposal whose Target
// differed would never match the gate, so the check could never run. Being a
// switch-gated class, the item is StatusProposed and NOT plan.AutoApprovable: it
// reaches execution only via an explicit operator `approve --item`, never the
// --all-safe sweep. It proposes nothing when no login is configured (silently,
// the common case); when a login IS configured but the browser did not run or
// allow_destructive is off, it prints a one-line note (matching the browser-recon
// note style) so the near-miss is not silent. plan.Merge dedups, so a re-run
// never double-adds it.
func rateLimitProposals(cfg *config.Engagement, pol *policy.Engine, browserRan bool) []plan.Item {
	if cfg.BrowserLogin.URL == "" {
		return nil
	}
	if !(browserRan && cfg.AllowDestructive) {
		fmt.Fprintln(stderr, "NOTE: a browser_login is configured, but rate-limit testing needs both the browser running this discover and allow_destructive enabled; no missing-rate-limit item is proposed this run.")
		return nil
	}
	// Scope-check the login page the item targets: never propose an out-of-scope URL.
	if pol != nil && !pol.Check("GET", cfg.BrowserLogin.URL).Allowed {
		return nil
	}
	return []plan.Item{{
		ID:        plan.NewID(),
		Class:     "missing-rate-limit",
		Target:    cfg.BrowserLogin.URL,
		Rationale: "a browser_login is configured; replay a burst of failed logins to check whether the login endpoint throttles or locks out (missing rate limit / anti-automation). Switch-gated: approve explicitly to run.",
		Mutating:  plan.Classify("missing-rate-limit", ""),
		Status:    plan.StatusProposed,
	}}
}

// loginSQLiProposals deterministically proposes ONE destructive login
// SQL-injection item when the discover browser pass ran (browserRan) AND
// allow_destructive is on AND a browser_login is configured — the conditions the
// execute-phase capture needs: a browser to capture the credential-bearing login
// POST, the destructive switch (it replays the login with an injection payload),
// and a login page. The target is the configured login page EXACTLY. The item is
// Mutating, so it is NOT plan.AutoApprovable and reaches execution only via an
// explicit approve --item, never the --all-safe sweep; plan.Merge dedups.
func loginSQLiProposals(cfg *config.Engagement, pol *policy.Engine, browserRan bool) []plan.Item {
	if cfg.BrowserLogin.URL == "" {
		return nil
	}
	if !(browserRan && cfg.AllowDestructive) {
		fmt.Fprintln(stderr, "NOTE: a browser_login is configured, but login SQL-injection testing needs both the browser running this discover and allow_destructive enabled; no login-sqli item is proposed this run.")
		return nil
	}
	if pol != nil && !pol.Check("GET", cfg.BrowserLogin.URL).Allowed {
		return nil
	}
	return []plan.Item{{
		ID:        plan.NewID(),
		Class:     "sql-injection",
		Target:    cfg.BrowserLogin.URL,
		CheckID:   checks.LoginSQLiCheckID,
		Rationale: "a browser_login is configured; replay the captured login with a SQL tautology in the username to test for an authentication bypass. Destructive (POSTs to the auth endpoint): approve explicitly to run.",
		Mutating:  true,
		Status:    plan.StatusProposed,
	}}
}

// csrfProposals proposes ONE switch-gated, mutating active CSRF proof per form
// that qualifies for the passive concern, only when the browser ran and
// allow_destructive is on. Both the page URL and the form action must be in
// scope. Never auto-approvable: it replays a state-changing request.
func csrfProposals(forms []browserrecon.Form, cookies []*http.Cookie, cfg *config.Engagement, pol *policy.Engine, browserRan bool) []plan.Item {
	if !(browserRan && cfg.AllowDestructive) {
		return nil
	}
	var out []plan.Item
	for _, form := range forms {
		if _, ok := checks.CSRFConcern(form, cookies); !ok {
			continue
		}
		if pol != nil && (!pol.Check("GET", form.PageURL).Allowed || !pol.Check("GET", form.Action).Allowed) {
			continue
		}
		out = append(out, plan.Item{
			ID:        plan.NewID(),
			Class:     checks.CSRFCheckID,
			Target:    form.PageURL,
			Param:     strconv.Itoa(form.Index),
			Rationale: "a state-changing form has no anti-CSRF token and the session cookie is SameSite=None; replay it cross-origin (spoofed Origin/Referer, token stripped) to prove CSRF. Destructive (submits the form): approve explicitly to run.",
			Mutating:  true,
			Status:    plan.StatusProposed,
		})
	}
	return out
}

// storedXSSProposals proposes ONE destructive-gated, mutating stored-XSS proof
// per captured browser form that can carry a payload, only when the browser ran
// and allow_destructive is on — mirroring csrfProposals: the item's Target is the
// PAGE the form was rendered from and its Param is the form's document.forms
// index, exactly the pair test_stored_xss gates on (it re-reads the form's live
// values through the execute browser, submits the uniquely-marked payload and
// re-fetches the sinks that render stored content). A form qualifies only when it
// posts (a GET form persists nothing) and has at least one field that can carry
// the payload — checks.StoredXSSField never picks an anti-CSRF token, a
// credential or a file field. Both the page and the (already resolved) form
// action must be in scope. Never auto-approvable: the target PERSISTS the
// submitted payload, so the class is switch-gated and mutating (plan.Classify)
// and the item reaches execution only via an explicit operator `approve --item`,
// never the --all-safe sweep. plan.Merge dedups, so a re-run never double-adds it.
func storedXSSProposals(forms []browserrecon.Form, cfg *config.Engagement, pol *policy.Engine, browserRan bool) []plan.Item {
	if !(browserRan && cfg.AllowDestructive) {
		return nil
	}
	var out []plan.Item
	for _, form := range forms {
		if strings.EqualFold(strings.TrimSpace(form.Method), "GET") || checks.StoredXSSField(form.Fields) == "" {
			continue
		}
		if pol != nil && (!pol.Check("GET", form.PageURL).Allowed || !pol.Check("GET", form.Action).Allowed) {
			continue
		}
		out = append(out, plan.Item{
			ID:        plan.NewID(),
			Class:     checks.StoredXSSClass,
			Target:    form.PageURL,
			Param:     strconv.Itoa(form.Index),
			Rationale: "a state-changing form accepts user content; submit a uniquely-marked inert element payload through it and re-fetch the sinks that render stored content (anonymously and per account) to prove stored XSS. Destructive (the target persists the payload): approve explicitly to run.",
			Mutating:  plan.Classify(checks.StoredXSSClass, form.Method),
			Status:    plan.StatusProposed,
		})
	}
	return out
}

// domXSSProposals deterministically proposes a non-mutating DOM-XSS check for each
// hash-routed fragment sink on every in-scope target, but only when the discover
// browser pass ran (browserRan) — the DOM-XSS check needs a real browser to render
// the page and observe sink execution, and the execute browser is launched under
// the same conditions. The sinks probed are the client-side routes the discover
// crawl actually found in the surface (endpoints such as `/#/lookup?term=cat`), so
// the driver aims at the app's own fragment sinks; the well-known `#/search?q=`
// seed is used only when nothing was discovered. The payload is a
// uniquely-marked, non-destructive marker (it sets a window global and nothing
// else), so each item is Mutating:false and its class "dom-xss" is a read-class:
// `approve --all-safe` accepts it (no explicit approval needed) and plan.Merge
// dedups it against any model-proposed dom-xss item.
func domXSSProposals(cfg *config.Engagement, surface recon.Surface, pol *policy.Engine, browserRan bool) []plan.Item {
	if !browserRan {
		return nil
	}
	var out []plan.Item
	for _, t := range browserrecon.DOMXSSTargets(cfg.Targets, surface.Endpoints...) {
		// Scope-check the route base (scope is host-based; the fragment carries the
		// SPA route, not a server path), so a fragment URL can't trip URL parsing.
		scopeURL := t.URL
		if i := strings.IndexByte(scopeURL, '#'); i >= 0 {
			scopeURL = scopeURL[:i]
		}
		if pol != nil && !pol.Check("GET", scopeURL).Allowed {
			continue
		}
		out = append(out, plan.Item{
			ID:       plan.NewID(),
			Class:    "dom-xss",
			Target:   t.URL,
			Param:    t.Param,
			CheckID:  browserrecon.DOMXSSCheckID,
			Mutating: false,
			Status:   plan.StatusProposed,
		})
	}
	return out
}

// resetRateLimitProposals deterministically proposes ONE switch-gated
// missing-rate-limit-reset plan item for the password-reset endpoint when the
// discover browser pass actually ran (browserRan) AND the master kill-switch
// (allow_destructive) is on AND an engagement-level password_reset_flow is
// configured — the three conditions test_reset_rate_limit needs at execute: a
// browser to capture the reset-request form, the destructive switch (the check
// replays a burst of reset submits, all for a nonexistent email so no real user
// is mailed), and a reset page to replay against. The target is the configured
// reset page (cfg.PasswordResetFlow.URL) EXACTLY, because the test_reset_rate_limit
// tool gates on a.resetFlow.URL (= cfg.PasswordResetFlow.URL): a proposal whose
// Target differed would never match the gate, so the check could never run. Being
// a switch-gated class, the item is StatusProposed and NOT plan.AutoApprovable: it
// reaches execution only via an explicit operator `approve --item`, never the
// --all-safe sweep. It proposes nothing when no reset flow is configured
// (silently, the common case); when a reset flow IS configured but the browser did
// not run or allow_destructive is off, it prints a one-line note (matching the
// browser-recon note style) so the near-miss is not silent. plan.Merge dedups, so
// a re-run never double-adds it.
func resetRateLimitProposals(cfg *config.Engagement, pol *policy.Engine, browserRan bool) []plan.Item {
	if cfg.PasswordResetFlow.URL == "" {
		return nil
	}
	if !(browserRan && cfg.AllowDestructive) {
		fmt.Fprintln(stderr, "NOTE: a password_reset_flow is configured, but rate-limit testing needs both the browser running this discover and allow_destructive enabled; no missing-rate-limit-reset item is proposed for the reset endpoint this run.")
		return nil
	}
	// Scope-check the reset page the item targets: never propose an out-of-scope URL.
	if pol != nil && !pol.Check("GET", cfg.PasswordResetFlow.URL).Allowed {
		return nil
	}
	return []plan.Item{{
		ID:        plan.NewID(),
		Class:     "missing-rate-limit-reset",
		Target:    cfg.PasswordResetFlow.URL,
		Rationale: "a password_reset_flow is configured; replay a burst of password-reset requests (all for a nonexistent email) to check whether the reset endpoint throttles or locks out (missing rate limit / anti-automation). Switch-gated: approve explicitly to run.",
		Mutating:  plan.Classify("missing-rate-limit-reset", ""),
		Status:    plan.StatusProposed,
	}}
}

// registrationRateLimitProposals deterministically proposes ONE switch-gated
// missing-rate-limit-registration plan item for the sign-up endpoint when the
// discover browser pass actually ran (browserRan) AND the master kill-switch
// (allow_destructive) is on AND an engagement-level registration_flow is
// configured AND a login identity (BrowserLogin.Username) exists to duplicate —
// the conditions test_registration_rate_limit needs at execute: a browser to
// capture the sign-up form, the destructive switch (the check replays a burst of
// duplicate-identity sign-ups), a registration page to replay against, and an
// identity to duplicate. The identity guard is the one difference from the reset
// version: without a Username there is nothing to duplicate, so the check can
// never run and this proposes nothing (silently). The target is the configured
// sign-up page (cfg.RegistrationFlow.URL) EXACTLY, because the
// test_registration_rate_limit tool gates on a.registrationFlow.URL
// (= cfg.RegistrationFlow.URL): a proposal whose Target differed would never
// match the gate, so the check could never run. Being a switch-gated class, the
// item is StatusProposed and NOT plan.AutoApprovable: it reaches execution only
// via an explicit operator `approve --item`, never the --all-safe sweep. It
// proposes nothing when no registration flow (or no identity) is configured
// (silently, the common case); when a registration flow IS configured but the
// browser did not run or allow_destructive is off, it prints a one-line note so
// the near-miss is not silent. plan.Merge dedups, so a re-run never double-adds it.
func registrationRateLimitProposals(cfg *config.Engagement, pol *policy.Engine, browserRan bool) []plan.Item {
	if cfg.RegistrationFlow.URL == "" {
		return nil
	}
	// No login identity to duplicate: test_registration_rate_limit can never run
	// (it forces the duplicate identity to BrowserLogin.Username), so propose
	// nothing, silently.
	if cfg.BrowserLogin.Username == "" {
		return nil
	}
	if !(browserRan && cfg.AllowDestructive) {
		fmt.Fprintln(stderr, "NOTE: a registration_flow is configured, but rate-limit testing needs both the browser running this discover and allow_destructive enabled; no missing-rate-limit-registration item is proposed for the registration endpoint this run (test_registration_rate_limit stays unavailable).")
		return nil
	}
	// Scope-check the sign-up page the item targets: never propose an out-of-scope URL.
	if pol != nil && !pol.Check("GET", cfg.RegistrationFlow.URL).Allowed {
		return nil
	}
	return []plan.Item{{
		ID:        plan.NewID(),
		Class:     "missing-rate-limit-registration",
		Target:    cfg.RegistrationFlow.URL,
		Rationale: "a registration_flow is configured; replay a burst of duplicate-identity sign-ups (all duplicating the operator's own login identity) to check whether the registration endpoint throttles or locks out (missing rate limit / anti-automation). Switch-gated: approve explicitly to run.",
		Mutating:  plan.Classify("missing-rate-limit-registration", ""),
		Status:    plan.StatusProposed,
	}}
}

// buildOAST registers the opt-in out-of-band collaborator (config oast block).
// Collaborator traffic is TOOLING INFRA (like nuclei): it never goes through
// httpengine and never counts against the target request budget, but every
// register/poll/hit is audit-logged via the sink passed here. FAIL-CLOSED:
// unconfigured, an unset token env var, or any registration error yields nil
// with an operator note — the OOB oracles are then not proposed and their
// tools skip with zero probes; in-band checks are unaffected.
func buildOAST(ctx context.Context, cfg *config.Engagement, alog *audit.Log) oast.Collaborator {
	if !cfg.OAST.Enabled() {
		return nil
	}
	token, err := cfg.OAST.APIToken()
	if err != nil {
		fmt.Fprintf(stderr, "NOTE: %s; the OAST collaborator is disabled this run (ssrf/command-injection/xxe out-of-band checks are not proposed and their tools skip).\n", llm.Redact(err.Error()))
		auditWarn(ctx, "oast disabled: api token env var unavailable")
		return nil
	}
	client, err := oast.Register(ctx, oast.Config{
		ServerURL:    cfg.OAST.ServerURL,
		Token:        token,
		PollInterval: cfg.OAST.PollInterval,
		Wait:         cfg.OAST.Wait,
		Audit:        oastSink(alog),
	})
	if err != nil {
		fmt.Fprintf(stderr, "NOTE: OAST collaborator registration failed (%s); the collaborator is disabled this run (ssrf/command-injection/xxe out-of-band checks are not proposed and their tools skip).\n", llm.Redact(err.Error()))
		auditWarn(ctx, "oast collaborator registration failed")
		return nil
	}
	return client
}

// oastSink converts the possibly-nil phase audit log into a nil-safe
// audit.Sink for the collaborator client.
func oastSink(alog *audit.Log) audit.Sink {
	if alog == nil {
		return nil
	}
	return alog
}

// oastProposals promotes the deterministic injection-risk candidates to
// active-oracle plan items when the OAST collaborator registered
// (oastEnabled): URL-ish params → ssrf, shell-ish params → command-injection
// (both read-class GET probes, --all-safe-approvable) and XML-serving
// endpoints/hosts → xxe (mutating: explicit approval + allow_destructive
// only). Scope-filtered here like every other proposal source; plan.Merge
// dedups. Without the collaborator this returns nil and the candidates keep
// surfacing as passive concerns only (existing behavior, byte-identical).
func oastProposals(surface recon.Surface, targets []string, pol *policy.Engine, oastEnabled bool) []plan.Item {
	if !oastEnabled {
		return nil
	}
	var out []plan.Item
	for _, it := range checks.PromotedOracleItems(surface, targets, oastEnabled) {
		if pol != nil && !pol.CheckScope(it.Target).Allowed {
			continue
		}
		out = append(out, it)
	}
	return out
}

// ---- PR-5 SWEEP: the deterministic risk-ranked injection sweep ----

// sweepReadClasses are the read-class injection families the sweep proposes for
// a ranked candidate parameter, in this fixed order. The order is part of the
// deterministic proposal sequence: it decides which families a budget cut-off
// leaves out. Every one is a GET-only oracle that mutates nothing, so
// plan.AutoApprovable accepts it and the `approve --all-safe` / model-gate
// behavior is unchanged. The mutating members of the wave (sql-injection-time,
// stored-xss, xxe) are deliberately absent: the sweep never proposes a class
// that would become auto-approvable mutating, nor a switch-gated one.
var sweepReadClasses = []string{
	"sql-injection",
	"reflected-xss",
	"open-redirect",
	"crlf",
	"ssti",
	"nosql-injection",
}

// sweepOASTClasses are proposed ONLY when the OAST collaborator registered:
// their proof is an out-of-band callback, so without a collaborator there is no
// oracle to run and the class would only burn budget. Both are read-class GET
// probes (`command-injection`'s body/sleep siblings are not the sweep's).
var sweepOASTClasses = []string{"ssrf", "command-injection"}

// sweepMaxPerClass caps how many endpoint+parameter items one class may be
// proposed against, so no single family can monopolize the sweep's budget share
// on a large surface.
const sweepMaxPerClass = 20

// sweepClassCostRequests is the sweep's per-item request ESTIMATE, used only to
// bound the proposal list before any probe is sent: the expected number of
// target requests one item spends on a target that does not inject. It is a
// planning estimate, not a limit — the execute floor measures the ACTUAL spend
// against the same reservation, so an under-estimate can never over-spend.
var sweepClassCostRequests = map[string]int{
	"sql-injection":     16, // error + boolean + numeric families, then the UNION ramp
	"reflected-xss":     2,  // baseline + marked payload
	"open-redirect":     4,  // one probe per redirect variant
	"crlf":              2,  // baseline + CRLF probe
	"ssti":              8,  // baseline + one canary per dialect
	"nosql-injection":   2,  // baseline + operator probe
	"ssrf":              2,  // one collaborator-URL probe
	"command-injection": 12, // out-of-band callback variants + the echo probe
}

// Risk-signal tables. A candidate's score only ORDERS it; the budget and the
// per-class cap decide what is actually proposed, so a low signal costs a
// candidate its priority, never its safety.
var (
	// sweepParamSignalTokens mark a parameter whose value plausibly reaches a
	// query, a shell, a template, a URL fetch or a privileged code path.
	sweepParamSignalTokens = map[string]bool{
		"id": true, "url": true, "uri": true, "next": true, "q": true,
		"query": true, "file": true, "path": true, "redirect": true,
		"dest": true, "cmd": true, "exec": true, "target": true,
		"admin": true, "debug": true, "token": true,
	}
	// sweepPathAuthTokens mark auth/admin-ish route shapes.
	sweepPathAuthTokens = map[string]bool{
		"admin": true, "auth": true, "login": true, "signin": true,
		"internal": true, "private": true, "manage": true, "account": true,
		"dashboard": true, "actuator": true, "debug": true, "console": true,
	}
	// sweepPathWriteTokens mark write-ish route shapes.
	sweepPathWriteTokens = map[string]bool{
		"write": true, "update": true, "create": true, "delete": true,
		"edit": true, "upload": true, "import": true, "set": true,
		"reset": true, "transfer": true,
	}
)

// Ranking weights. The weights are fixed (not tuned at runtime) so the order is
// reproducible run to run; an observed anonymous 401 dominates, because that is
// the one signal that proves a real authentication wall rather than a name.
const (
	sweepScoreParamSignal = 4
	sweepScorePathAuth    = 3
	sweepScorePathWrite   = 2
	// sweepScoreAuthGated must outrank every reachable combination of the weaker
	// signals (a param name can yield several signal tokens), so it is set above
	// sweepScoreParamSignal * maxSignalTokens + path weights.
	sweepScoreAuthGated = 100
)

// sweepCandidate is one (endpoint, parameter) pair the sweep may exercise, with
// the risk signals that ranked it and the identity its probes must act as.
type sweepCandidate struct {
	// Target is the absolute in-scope URL that carries the parameter.
	Target string
	Param  string
	Score  int
	// Signals are the human-readable reasons for the score, in a fixed order,
	// recorded in the item's Rationale.
	Signals []string
	// AccountID is the primary account when the endpoint was observed answering
	// 401 anonymously ("" = anonymous).
	AccountID string
}

// sweepTokens splits a URL path or parameter name into lowercase word tokens on
// non-alphanumeric boundaries and camelCase humps, dropping trailing digits, so
// "userId", "user_id", "USER-ID2" and "id" all yield the token "id".
func sweepTokens(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) == 0 {
			return
		}
		tok := strings.TrimRight(strings.ToLower(string(cur)), "0123456789")
		cur = cur[:0]
		if tok != "" {
			out = append(out, tok)
		}
	}
	var prev rune
	for _, r := range s {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			flush()
		case unicode.IsUpper(r) && unicode.IsLower(prev):
			// camelCase hump boundary (userId -> user|id)
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
		prev = r
	}
	flush()
	return out
}

// sweepRisk scores one candidate deterministically from its parameter name, its
// path shape and an observed anonymous 401, returning the score and the signals
// in a fixed order (param signals, auth path, write path, auth-gated).
func sweepRisk(target, param string, authGated bool) (int, []string) {
	score := 0
	var signals []string
	for _, tok := range sweepTokens(param) {
		if sweepParamSignalTokens[tok] {
			signals = append(signals, "param="+tok)
		}
	}
	score += sweepScoreParamSignal * len(signals)

	u, err := url.Parse(target)
	if err != nil {
		u = &url.URL{}
	}
	authHits, writeHits := 0, 0
	for _, tok := range sweepTokens(u.Path) {
		switch {
		case sweepPathAuthTokens[tok]:
			authHits++
			signals = append(signals, "auth-path="+tok)
		case sweepPathWriteTokens[tok]:
			writeHits++
			signals = append(signals, "write-path="+tok)
		}
	}
	score += sweepScorePathAuth*authHits + sweepScorePathWrite*writeHits

	if authGated {
		score += sweepScoreAuthGated
		signals = append(signals, "observed-401-anonymously")
	}
	return score, signals
}

// sweepCandidates mines and ranks the injection sweep's candidates from the
// ALREADY-CAPTURED surface — it sends no request and needs no model.
//
// Sources: every discovered endpoint carrying query parameters (the surface
// already folds in the OpenAPI-spec paths WITH their declared query parameters,
// plus the JS-mined literals), plus EVERY field of every captured GET form — the form
// plan items only ever carry the first field, so a multi-field form's later
// inputs would otherwise never be attacked. POST forms are deliberately
// excluded: their fields can only be injected with a mutating request, and the
// sweep proposes read-class probes only. Path-template params (OpenAPI
// "/pets/{petId}") are not candidates either: none of the read-class oracles
// injects into a path segment.
//
// An endpoint the crawl observed answering 401 to an ANONYMOUS request gets the
// primary account as its acting identity, so the sweep reaches the authenticated
// surface instead of bouncing off the login wall.
//
// Deduped on (canonical target, parameter) and ordered by risk: highest score
// first, with an explicit (target, parameter) tiebreak so the order — and
// therefore which candidates survive the per-class cap and the budget cut-off —
// is reproducible run to run (never map iteration order).
func sweepCandidates(surface recon.Surface, forms []browserrecon.Form, targets []string, primaryAccountID string, pol *policy.Engine) []sweepCandidate {
	inScope := func(target string) bool { return pol == nil || pol.CheckScope(target).Allowed }
	authGated := make(map[string]bool, len(surface.AuthRequired))
	for _, raw := range surface.AuthRequired {
		authGated[plan.CanonTarget(raw)] = true
	}
	bases := make([]*url.URL, 0, len(targets))
	for _, t := range targets {
		if b, err := url.Parse(strings.TrimSpace(t)); err == nil && b.Host != "" {
			bases = append(bases, b)
		}
	}

	seen := map[string]bool{}
	var cands []sweepCandidate
	add := func(target, param string) {
		if param == "" || !inScope(target) {
			return
		}
		key := plan.CanonTarget(target) + "\x00" + param
		if seen[key] {
			return
		}
		seen[key] = true
		gated := authGated[plan.CanonTarget(target)]
		score, signals := sweepRisk(target, param, gated)
		account := ""
		if gated {
			account = primaryAccountID
		}
		cands = append(cands, sweepCandidate{Target: target, Param: param, Score: score, Signals: signals, AccountID: account})
	}

	// Discovered endpoints carrying query parameters (sorted for determinism).
	endpoints := append([]string(nil), surface.Endpoints...)
	sort.Strings(endpoints)
	for _, ep := range endpoints {
		for _, base := range bases {
			abs := resolveEndpoint(base, ep)
			if abs == "" {
				continue
			}
			u, err := url.Parse(abs)
			if err != nil {
				continue
			}
			names := make([]string, 0, len(u.Query()))
			for name := range u.Query() {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				add(abs, name)
			}
		}
	}

	// Every field of every captured GET form. A blank method is GET (the HTML
	// default, same rule browserrecon.FormItems uses).
	for _, form := range forms {
		method := strings.ToUpper(strings.TrimSpace(form.Method))
		if method != "" && method != "GET" {
			continue
		}
		target := strings.TrimSpace(form.Action)
		if target == "" {
			target = strings.TrimSpace(form.PageURL)
		}
		fields := append([]string(nil), form.Fields...)
		sort.Strings(fields)
		for _, name := range fields {
			add(target, name)
		}
	}

	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].Score != cands[j].Score {
			return cands[i].Score > cands[j].Score
		}
		if cands[i].Target != cands[j].Target {
			return cands[i].Target < cands[j].Target
		}
		return cands[i].Param < cands[j].Param
	})
	return cands
}

// injectionSweepProposals turns the ranked candidates into read-class plan
// items, bounded by the sweep's share of the request budget (`remaining`
// requests left when the proposal is made) and by the per-class cap.
//
// It is pure arithmetic, so the numbers are exact and testable: one allowance
// for the whole sweep (plan.SweepBudgetRequests, 40% of remaining, floored) and
// one estimated cost per item (sweepClassCostRequests). A candidate/family pair
// is proposed only while both still fit, which makes the proposed list
// deterministic for a given (candidates, remaining, oastEnabled) input. Zero
// remaining yields zero items and no error — no budget is not a failure.
//
// The returned coverage counts CANDIDATE PARAMS, not items: Candidates is what
// the surface offered, so the report can state how much of it the run reached.
func injectionSweepProposals(cands []sweepCandidate, remaining int, oastEnabled bool) ([]plan.Item, report.SweepCoverage) {
	classes := append([]string(nil), sweepReadClasses...)
	if oastEnabled {
		classes = append(classes, sweepOASTClasses...)
	}
	cov := report.SweepCoverage{Candidates: len(cands)}
	allowance := plan.SweepBudgetRequests(remaining)
	spent := 0
	perClass := make(map[string]int, len(classes))
	var items []plan.Item
	for _, c := range cands {
		for _, class := range classes {
			if perClass[class] >= sweepMaxPerClass {
				continue // per-class cap
			}
			cost := sweepClassCostRequests[class]
			if spent+cost > allowance {
				continue // budget reservation
			}
			rationale := "deterministic injection sweep: " + strings.Join(c.Signals, "; ")
			if len(c.Signals) == 0 {
				rationale = "deterministic injection sweep: no risk signal (ranked below the signalled candidates)"
			}
			spent += cost
			perClass[class]++
			items = append(items, plan.Item{
				ID:        plan.NewID(),
				Class:     class,
				Target:    c.Target,
				Param:     c.Param,
				AccountID: c.AccountID,
				Rationale: rationale,
				Mutating:  plan.Classify(class, "GET"),
				Status:    plan.StatusProposed,
			})
		}
	}
	return items, cov
}

// signalsHostKey returns the host[:port] key recon uses for a target's signals
// (the parsed URL's Host), so a profile can be matched back to its target URL.
func signalsHostKey(target string) string {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil || u.Host == "" {
		return strings.TrimSpace(target)
	}
	return u.Host
}

// loadOrNewResults loads the persisted findings, or an empty store on first run.
func loadOrNewResults(w *workspace.Workspace) (*finding.Store, error) {
	s, err := w.LoadResults()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return finding.NewStore(), nil
		}
		return nil, err
	}
	return s, nil
}

// loadPlanOrEmpty loads the plan, or nil on first run.
func loadPlanOrEmpty(w *workspace.Workspace) ([]plan.Item, error) {
	items, err := w.LoadPlan()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return items, nil
}

// runDiscover runs the discover-phase agent: recon the surface, let the model
// map it passively and propose intrusive tests, then persist surface, merged
// plan, passive findings and transcript, accumulate the consumed budget, and
// advance to PhaseDiscovered.
func runDiscover(ctx context.Context, w *workspace.Workspace, cfg *config.Engagement, provider llm.Provider) (err error) {
	if err := checkProduction(cfg); err != nil {
		return err
	}
	// Source-phase guard: discover runs normally only from PhaseNew. A manual
	// re-invocation from a completed phase is a bounded loop-back; past the cap it
	// stops the engagement (phase already persisted) without touching the provider.
	if stopped, gerr := guardSource(w, "discover", effectiveMaxLoopbacks(cfg)); gerr != nil {
		return gerr
	} else if stopped {
		return nil
	}
	// Open (or reuse) the per-run audit log and start the discover phase span. The
	// span travels on ctx so recon/agent/store HTTP+finding events nest under it;
	// a nil log makes every audit call a no-op and the phase byte-identical.
	ctx, alog, closeAudit := acquireAudit(ctx, cfg, w.Dir)
	defer closeAudit()
	pol, eng, budgets, seedTokens := phaseEngine(cfg, w.State.Consumed)
	span := audit.Span{ID: audit.NewSpanID(), Phase: "discover"}
	ctx = audit.WithSpan(ctx, span)
	// Opt-in OAST collaborator (config oast block): registered up front so the
	// promotion proposals below and the execute-phase tools can rely on it.
	// Fail-closed nil when unconfigured or unreachable.
	oastClient := buildOAST(ctx, cfg, alog)
	// phaseOutcome is the TRUE stop reason for the phase-complete event. agent.Run
	// returns nil for a budget/stall/truncation stop as well as a clean finish, so
	// the real reason is read from ag.Outcome() below. An error return (recon or an
	// artifact save) falls back to "stopped" while the outcome keeps its "ok"
	// default. The defer is registered before ag exists, so the variable is the
	// single source of truth it reads.
	phaseOutcome := "ok"
	if alog != nil {
		eng.SetAudit(alog)
		emitPhase(alog, span, "discover start", "", 0)
		defer func() {
			outcome := phaseOutcome
			if outcome == "ok" && err != nil {
				outcome = "stopped"
			}
			emitPhase(alog, span, "discover complete", outcome, eng.RequestsUsed())
		}()
	}
	start := time.Now()
	surface, err := recon.Discover(ctx, eng, cfg.Targets, cfg.APISpecPath)
	if err != nil {
		phaseOutcome = "stopped"
		// Persist the requests recon already spent before returning, so a retry does
		// not re-spend them against the engagement cap (budget durable before exit).
		writeBackBudget(w, eng, time.Since(start))
		if serr := w.Save(); serr != nil {
			return serr
		}
		return fmt.Errorf("recon: %w", err)
	}
	// Authenticated crawl: an app behind a login serves a different surface to a
	// signed-in caller, so crawl again as the primary account and merge what only
	// that identity can see. Those endpoints are auth-gated BY CONSTRUCTION, so
	// they are recorded in Surface.AuthRequired (which makes the injection sweep
	// plan them as the authenticated variant) and added to the surface. Additive
	// and budget-capped exactly like the anonymous crawl; a failure degrades to the
	// anonymous surface instead of failing the phase.
	if len(cfg.Accounts) > 0 && cfg.Accounts[0].ID != "" {
		authSurface, aerr := recon.DiscoverAs(ctx, eng, cfg.Targets, cfg.APISpecPath, cfg.Accounts[0].ID)
		if aerr != nil {
			fmt.Fprintf(stderr, "NOTE: authenticated crawl as %q stopped: %s; continuing with the anonymous surface.\n", cfg.Accounts[0].ID, llm.Redact(aerr.Error()))
			auditWarn(ctx, "authenticated crawl failed; anonymous surface kept")
		} else {
			authOnly := recon.AuthOnlyEndpoints(surface, authSurface)
			surface = browserrecon.MergeSurface(surface, authSurface)
			surface.AuthRequired = append(surface.AuthRequired, authOnly...)
		}
	}
	// Opt-in browser-recon pass. Default OFF. It runs only when the
	// operator enabled it AND a Chrome binary is available (an explicit
	// chrome_path or a discovered binary). It is strictly ADDITIVE: browser-
	// harvested endpoints merge into the static surface before anything downstream
	// consumes it, and discovered forms become approval-gated proposed plan items.
	// Chrome absent (or browser_recon off) degrades to exactly today's static-only
	// discover. The captured session is held in memory and persisted LOCALLY in the
	// artifact block below; it is never sent to the provider.
	var browserForms []plan.Item
	var rawBrowserForms []browserrecon.Form
	var browserSession browserrecon.Session
	var haveSession bool
	var browserRan bool
	if cfg.BrowserRecon && !cfg.AllowDestructive {
		fmt.Fprintln(stderr, "NOTE: browser_recon carries an off-scope-leak privacy residual and requires allow_destructive; skipping the browser pass (static discovery only).")
	} else if cfg.BrowserRecon {
		if cfg.ChromePath != "" || chromeAvailable() {
			var bs recon.Surface
			bs, browserForms, browserSession, haveSession, rawBrowserForms = runBrowserPass(ctx, w, cfg, pol, eng)
			browserRan = true
			// The merged surface is what every downstream consumer (fingerprinting,
			// the agent, SaveSurface) sees — the browser pass feeds onward exactly as
			// the static surface does.
			surface = browserrecon.MergeSurface(surface, bs)
		} else {
			fmt.Fprintln(stderr, "NOTE: browser_recon is enabled but no local Chrome/Chromium was found; continuing with static discovery only.")
		}
	}
	// Tech fingerprinting: detect per-host profiles, thread them into the
	// agent (run_nuclei targeting + a model-visible tech summary), and derive the
	// deterministic native stack-check proposals. The kb stays open through the
	// agent run (run_nuclei consults it) and is closed on return.
	k, profiles := detectTechProfiles(ctx, pol, cfg.Targets, surface)
	if k != nil {
		defer k.Close()
	}
	stackProposals := stackCheckProposals(profiles, cfg.Targets, pol, k)

	store, err := loadOrNewResults(w)
	if err != nil {
		return err
	}
	if alog != nil {
		store.SetAudit(alog)
	}
	existingPlan, err := loadPlanOrEmpty(w)
	if err != nil {
		return err
	}
	seedTr, err := w.LoadTranscript("discover")
	if err != nil {
		return err
	}
	ag := agent.New(provider, eng, store, surface, cfg.Accounts, budgets, pol, cfg.Targets, cfg.SourceRepoPath, nil,
		netOptionsFor(cfg),
		agent.PhaseOptions{Phase: "discover", SeedTokens: seedTokens, SeedTranscript: seedTr,
			TechProfiles: profiles, KB: k, AllowDestructive: cfg.AllowDestructive, OAST: oastClient})
	if alog != nil {
		ag.SetAudit(alog)
	}
	runErr := ag.Run(ctx)
	elapsed := time.Since(start)
	// The phase-complete outcome is the agent's real stop reason: Run returns nil
	// for a budget/stall/truncation/iteration-cap stop, so without this such a run
	// would be logged "ok". A genuine provider error is non-nil and logged "error".
	if runErr != nil {
		phaseOutcome = "error"
	} else if oc := ag.Outcome(); oc != "" && oc != agent.OutcomeCompleted {
		phaseOutcome = oc
	}

	// Persist the budget spend first: a later artifact-save failure must never
	// drop the engagement's request/token accounting, or a retry would re-spend
	// against the cap. The phase is advanced only after the artifacts are durable.
	writeBackConsumed(w, eng, ag, elapsed, "discover")
	if err := w.Save(); err != nil {
		return err
	}
	if err := w.SaveSurface(surface); err != nil {
		return err
	}
	// Deterministic SRI floor: grade cross-origin subresources served without an
	// integrity attribute, straight from the already-captured recon markup. No
	// requests, no provider call, no gating — always runs so the finding survives
	// even if the agent loop never scans. Passive observation, Unverified=false
	// (proven from served markup).
	for _, f := range checks.SRIFindings(surface) {
		store.Add(ctx, f)
	}
	// Passive command-injection / XXE concern surfacer, run only after the
	// budget is durable (above) since it makes a network call. A deterministic
	// signal pass over the merged recon surface plus ONE bounded, out-of-budget
	// provider call for a rationale + confidence per candidate; NO injection payload
	// is ever sent. It runs only when enabled and the agent run did not error. A
	// provider failure or an unparseable reply emits nothing (a redacted warning is
	// logged). Survivors are recorded as Unverified review candidates
	// (Verification="concern"), routed to the report's review tier; store is saved below.
	if cfg.InjectionConcerns && runErr == nil {
		cctx, cancel := context.WithTimeout(ctx, concernSurfacerTimeout)
		concerns, cerr := checks.SurfaceInjectionConcerns(cctx, provider, surface, cfg.InjectionConcernFloor)
		cancel()
		if cerr != nil {
			fmt.Fprintf(stderr, "NOTE: injection-concern surfacer emitted nothing: %s\n", llm.Redact(cerr.Error()))
			auditWarn(ctx, "injection-concern surfacer emitted nothing")
		}
		before := len(store.List())
		for _, f := range concerns {
			store.Add(ctx, f)
		}
		// store.Add silently drops a finding whose class+endpoint already exists
		// (by-design dedupe). Surface how many concerns did not land so a dropped
		// concern is not silent; one aggregate line (not one per concern) keeps a
		// re-run quiet.
		if dropped := len(concerns) - (len(store.List()) - before); dropped > 0 {
			fmt.Fprintf(stderr, "NOTE: %d injection concern(s) already recorded for the same class+endpoint; not re-added\n", dropped)
		}
	}
	// Passive CSRF concern: deterministic, no network, browser-ran path only.
	// Forms carry full field lists; cookies carry SameSite from the login session.
	if browserRan {
		for _, f := range csrfConcerns(rawBrowserForms, browserSession.Cookies, pol) {
			store.Add(ctx, f)
		}
	}
	// Persist the RAW browser session LOCALLY (never provider-bound), after the
	// budget is durable so the budget-first invariant holds.
	if haveSession {
		if err := w.SaveSession(browserSession); err != nil {
			return err
		}
	}
	// Merge the model's proposals, the deterministic stack-check proposals AND the
	// browser-discovered form items into the plan; plan.Merge dedups so a re-run
	// (or an overlapping proposal) never double-adds an item.
	merged := plan.Merge(existingPlan, ag.Proposed())
	merged = plan.Merge(merged, stackProposals)
	merged = plan.Merge(merged, postureCheckProposals(cfg.Targets, pol))
	// Deterministic surface-driven active checks: drive the unauthenticated-
	// exposure check over every in-scope PRIVILEGED endpoint (discovered admin/
	// actuator/metrics/debug paths plus a small seed), so a working check is always
	// aimed at the real sinks.
	// Non-mutating, so the --all-safe sweep approves them; plan.Merge dedups.
	merged = plan.Merge(merged, exposureProposals(surface, cfg.Targets, pol))
	// Deterministic IDOR/BOLA: for each account carrying a JWT, derive the URL of
	// an object it owns (e.g. /rest/basket/{bid}) and propose a cross-account read
	// comparison. Non-mutating GETs, so the --all-safe sweep approves them; the
	// CompareAccess check only fires when a NON-owner retrieves the owner's object,
	// so it is false-positive-safe. plan.Merge dedups.
	// An engagement with fewer than two accounts is a legitimate unauthenticated
	// scan: cross-account checks are simply not proposed. Say so once, so a report
	// with no access-control items is not mistaken for "tested, clean".
	if len(cfg.Accounts) < 2 {
		fmt.Fprintf(stderr, "NOTE: %d account(s) configured; cross-account (IDOR/BOLA) checks need two identities and are skipped for this engagement.\n", len(cfg.Accounts))
	}
	merged = plan.Merge(merged, idorProposals(cfg.Accounts, cfg.Targets, pol))
	merged = plan.Merge(merged, browserForms)
	// A07: deterministically propose the switch-gated jwt-forgery item when
	// allow_destructive is on and an account carries a JWT. plan.Merge dedups so a
	// re-run never double-adds it, and its switch-gated class keeps it out of the
	// --all-safe sweep (approve --item only).
	merged = plan.Merge(merged, jwtForgeryProposals(cfg, surface, pol))
	// A07: when the browser pass ran and a browser_login is configured, propose the
	// non-mutating session-fixation / session-invalidation items. They are
	// auto-approvable (not switch-gated), so the --all-safe sweep approves them;
	// plan.Merge dedups so a re-run never double-adds either.
	merged = plan.Merge(merged, sessionLifecycleProposals(cfg, surface, pol, browserRan))
	// A07: when the browser pass ran AND allow_destructive is on, propose the
	// switch-gated missing-rate-limit item targeting the configured login page. Its
	// switch-gated class keeps it out of the --all-safe sweep (approve --item only);
	// plan.Merge dedups so a re-run never double-adds it.
	merged = plan.Merge(merged, rateLimitProposals(cfg, pol, browserRan))
	// A03: when the browser pass ran AND allow_destructive is on, propose the
	// destructive login SQL-injection item targeting the configured login page. It
	// is mutating (POSTs the injection to the auth endpoint), so it is NOT
	// auto-approvable and reaches execution only via an explicit approve --item;
	// plan.Merge dedups so a re-run never double-adds it.
	merged = plan.Merge(merged, loginSQLiProposals(cfg, pol, browserRan))
	// CSRF active proof: for each form that qualifies for the passive concern, and
	// only when the browser ran AND allow_destructive is on, propose the
	// switch-gated, mutating cross-origin replay. Never auto-approved.
	merged = plan.Merge(merged, csrfProposals(rawBrowserForms, browserSession.Cookies, cfg, pol, browserRan))
	// Stored XSS: for each captured form that can carry a payload, and only when
	// the browser ran AND allow_destructive is on, propose the switch-gated,
	// mutating stored-XSS proof (submit the marked payload, then re-fetch the
	// sinks). Never auto-approved.
	merged = plan.Merge(merged, storedXSSProposals(rawBrowserForms, cfg, pol, browserRan))
	// Blind (time-based) SQL injection: for numeric-context and id-style query
	// parameters, and only when allow_destructive is on, propose the switch-gated,
	// mutating time-based probe — the only family that can prove injection where a
	// quote is a syntax error. Never auto-approved; capped, because every probe
	// stalls the target for the configured delay.
	merged = plan.Merge(merged, sqlInjectionTimeProposals(surface, cfg, pol))
	// Body-field SSRF: for captured non-GET forms whose field names are URL-ish,
	// and only when allow_destructive is on with an OAST collaborator configured,
	// propose the mutating body probe (form-urlencoded + JSON). Never auto-approved.
	merged = plan.Merge(merged, ssrfBodyProposals(rawBrowserForms, cfg, pol, oastClient != nil))
	// A03 DOM-XSS: when the browser pass ran, propose a non-mutating DOM-XSS check
	// for each hash-routed fragment sink discovered in the surface (falling back to
	// the well-known #/search?q= seed when none was found) on every in-scope target.
	// Non-mutating read-class, so the --all-safe sweep accepts it.
	// plan.Merge dedups so a re-run never double-adds it.
	merged = plan.Merge(merged, domXSSProposals(cfg, surface, pol, browserRan))
	// A07: when the browser pass ran AND allow_destructive is on, propose the
	// switch-gated missing-rate-limit-reset item targeting the configured
	// password-reset page. Its distinct class keeps it from colliding with the login
	// rate-limit item after CanonTarget drops a hash-routed SPA's fragment, and
	// being switch-gated keeps it out of the --all-safe sweep (approve --item only);
	// plan.Merge dedups so a re-run never double-adds it.
	merged = plan.Merge(merged, resetRateLimitProposals(cfg, pol, browserRan))
	// A07: when the browser pass ran AND allow_destructive is on AND a login
	// identity exists to duplicate, propose the switch-gated
	// missing-rate-limit-registration item targeting the configured sign-up page.
	// Its distinct class keeps it from colliding with the login/reset rate-limit
	// items after CanonTarget drops a hash-routed SPA's fragment, and being
	// switch-gated keeps it out of the --all-safe sweep (approve --item only);
	// plan.Merge dedups so a re-run never double-adds it.
	merged = plan.Merge(merged, registrationRateLimitProposals(cfg, pol, browserRan))
	// PR-3 OAST: when the collaborator registered, promote the deterministic
	// injection-risk candidates to active-oracle items (URL-ish params → ssrf,
	// shell-ish params → command-injection, XML endpoints → mutating xxe).
	// Without it this is nil and the candidates stay concern-only; plan.Merge
	// dedups so a re-run never double-adds an item.
	merged = plan.Merge(merged, oastProposals(surface, cfg.Targets, pol, oastClient != nil))
	// PR-5 SWEEP: the deterministic, risk-ranked injection sweep. Candidates are
	// mined from the captured surface (query-bearing endpoints, which already
	// include the OpenAPI-spec paths with their declared query parameters and the
	// JS-mined params) and EVERY field of the captured GET forms — no model
	// involved — then proposed read-class only (plus ssrf /
	// command-injection when the collaborator registered), per-class capped and
	// bounded by 40% of the requests still left at this point. Being read-class
	// they are auto-approvable exactly as before, so `approve --all-safe` and the
	// model gate behave unchanged; plan.Merge dedups against the model's and the
	// other deterministic proposals. The coverage record is persisted in the
	// workspace state for the report's coverage line.
	primaryAccount := ""
	if len(cfg.Accounts) > 0 {
		primaryAccount = cfg.Accounts[0].ID
	}
	sweepItems, sweepCov := injectionSweepProposals(
		sweepCandidates(surface, rawBrowserForms, cfg.Targets, primaryAccount, pol),
		eng.RequestsRemaining(), oastClient != nil)
	merged = plan.Merge(merged, sweepItems)
	w.State.InjectionSweep = sweepCov
	if err := w.SavePlan(merged); err != nil {
		return err
	}
	if err := w.SaveResults(store); err != nil {
		return err
	}
	if err := w.SaveTechProfiles(profiles); err != nil {
		return err
	}
	if err := w.SaveTranscript("discover", ag.Transcript()); err != nil {
		return err
	}
	w.State.Phase = workspace.PhaseDiscovered
	if err := w.Save(); err != nil {
		return err
	}
	return runErr
}

// runExecute gates on the plan verifier, then (on advance) runs the
// execute-phase agent against the approved plan, persisting active findings,
// transcript and consumed budget and advancing to PhaseExecuted. On a pause it
// prints how to approve and returns ran=false without running the agent.
func runExecute(ctx context.Context, w *workspace.Workspace, cfg *config.Engagement, provider llm.Provider, v verifier.Verifier, out io.Writer) (ran bool, err error) {
	// Source-phase guard: execute runs normally only from discovered/plan-approved.
	// A manual re-invocation from an already-executed phase is a bounded loop-back;
	// past the cap it stops the engagement without running the agent.
	if stopped, gerr := guardSource(w, "execute", effectiveMaxLoopbacks(cfg)); gerr != nil {
		return false, gerr
	} else if stopped {
		fmt.Fprintln(out, OutcomeLoopCapReached)
		return false, nil
	}
	// Open (or reuse) the per-run audit log and start the execute phase span. A nil
	// log makes every audit call below a no-op. eng is pre-declared so the
	// completion defer can read RequestsUsed() on every return path (including the
	// plan-gate pause, where eng is still nil).
	ctx, alog, closeAudit := acquireAudit(ctx, cfg, w.Dir)
	defer closeAudit()
	var eng *httpengine.Engine
	span := audit.Span{ID: audit.NewSpanID(), Phase: "execute"}
	ctx = audit.WithSpan(ctx, span)
	// phaseOutcome carries the agent's real stop reason, since agent.Run returns
	// nil for a budget/stall stop as well as a clean finish. A plan-gate pause
	// (ran=false) or an error falls back to "stopped" while the outcome keeps its
	// "ok" default.
	phaseOutcome := "ok"
	if alog != nil {
		emitPhase(alog, span, "execute start", "", 0)
		defer func() {
			outcome := phaseOutcome
			if outcome == "ok" && (err != nil || !ran) {
				outcome = "stopped"
			}
			reqs := 0
			if eng != nil {
				reqs = eng.RequestsUsed()
			}
			emitPhase(alog, span, "execute complete", outcome, reqs)
		}()
	}
	// Snapshot the proposed/approved plan statuses so the model plan gate's
	// per-item approve/reject decisions can be emitted as gate events after
	// ReviewPlan (which persists its decisions to the plan). Best-effort: a load
	// error simply yields no gate events.
	var preGate []plan.Item
	if alog != nil {
		preGate, _ = loadPlanOrEmpty(w)
	}
	dec, err := v.ReviewPlan(ctx, w)
	if err != nil {
		return false, err
	}
	if alog != nil {
		emitPlanGateDecisions(ctx, preGate, w)
	}
	if dec.Action != "advance" {
		fmt.Fprintf(out, "execute: the plan gate did not advance (decision: %q).\n", dec.Action)
		fmt.Fprintln(out, "Approve the plan before executing, then re-run execute:")
		fmt.Fprintf(out, "    rat approve -workspace %s --all-safe    # approve all non-mutating items\n", w.Dir)
		fmt.Fprintf(out, "    rat approve -workspace %s --item <ID>   # approve a specific (incl. mutating) item\n", w.Dir)
		fmt.Fprintf(out, "    rat approve -workspace %s --done        # mark the plan approved\n", w.Dir)
		return false, nil
	}
	// A prior results-gate verdict is now stale: this execute run produces fresh
	// results that a human (or model) must judge anew. Leaving the old verdict in
	// place would let a loop-to-execute decision re-fire every round and drive the
	// engagement to the loop cap with no new decision.
	if err := removeVerdict(w); err != nil {
		return false, err
	}
	pol, eng, budgets, seedTokens := phaseEngine(cfg, w.State.Consumed)
	if alog != nil {
		eng.SetAudit(alog)
	}
	// Opt-in OAST collaborator (config oast block), registered only once the
	// plan gate has advanced so a paused execute never registers. Fail-closed
	// nil when unconfigured or unreachable: the OOB tools then skip.
	oastClient := buildOAST(ctx, cfg, alog)
	// Opt-in execute browser for the gated DOM-XSS native check. nil when
	// browser-recon is off or Chrome is absent, so run_dom_xss is simply not
	// offered and execute proceeds without it. The browser shares the
	// scope-gated policy + the per-engagement request budget (its only safety).
	execBrowser := buildExecuteBrowser(ctx, w, cfg, pol, eng)
	// Surface the execute browser's out-of-scope aborts (from login/inject in
	// buildExecuteBrowser and from DOM-XSS probes during the agent run) into the
	// engagement tally, mirroring the discover browser pass (runBrowserPass), so
	// the final report warns about off-scope near-misses during execute. It is
	// tallied exactly once; the deferred call is a safety net for the degraded/
	// early-return paths below and is a no-op after the normal-path call.
	tallied := false
	tallyExecAborts := func() {
		if tallied || execBrowser == nil {
			return
		}
		tallied = true
		if ab, ok := execBrowser.(interface{ AbortedOutOfScope() int }); ok {
			w.State.OutOfScopeBlocked += ab.AbortedOutOfScope()
		}
	}
	if execBrowser != nil {
		defer execBrowser.Close()
		defer tallyExecAborts()
	}
	surface, err := w.LoadSurface()
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
		surface = recon.Surface{}
	}
	items, err := loadPlanOrEmpty(w)
	if err != nil {
		return false, err
	}
	var approved []plan.Item
	for _, it := range items {
		if it.Status == plan.StatusApproved {
			approved = append(approved, it)
		}
	}
	store, err := loadOrNewResults(w)
	if err != nil {
		return false, err
	}
	if alog != nil {
		store.SetAudit(alog)
	}
	seedTr, err := w.LoadTranscript("execute")
	if err != nil {
		return false, err
	}
	// Thread the profiles detected in discover so execute-phase targeting (the
	// stack checks, and run_nuclei should it ever be offered here) sees them.
	profiles, err := w.LoadTechProfiles()
	if err != nil {
		return false, err
	}
	ag := agent.New(provider, eng, store, surface, cfg.Accounts, budgets, pol, cfg.Targets, cfg.SourceRepoPath, nil,
		netOptionsFor(cfg),
		agent.PhaseOptions{Phase: "execute", Plan: approved, SeedTokens: seedTokens, SeedTranscript: seedTr,
			TechProfiles: profiles, Browser: execBrowser, LoginSpec: cfg.BrowserLogin, ResetFlow: cfg.PasswordResetFlow, RegistrationFlow: cfg.RegistrationFlow, AllowDestructive: cfg.AllowDestructive,
			RateLimitN: cfg.RateLimitAttempts, JWTPublicKey: cfg.JWTPublicKey, OAST: oastClient,
			// test_session's login+logout clobbers the shared execute browser's
			// identity; restore it afterwards via the same auth path used to first
			// authenticate the browser, so a later run_dom_xss runs authenticated.
			ReauthBrowser: func(c context.Context) {
				if execBrowser != nil {
					authenticateExecuteBrowser(c, w, cfg, pol, execBrowser)
				}
			}})
	if alog != nil {
		ag.SetAudit(alog)
	}
	// Snapshot the findings carried in from discover (passive) so the ones this
	// phase adds can be flagged active afterwards.
	preRun := map[string]bool{}
	for _, f := range store.List() {
		preRun[f.ID] = true
	}
	// Deterministic checks run BEFORE the agent loop so the guaranteed detection
	// floor is never starved by the LLM's budget consumption: a model that burns
	// the whole request budget on exploration must not deprive the posture and
	// surface-exposure sweeps of the handful of requests they need. (Observed: a
	// run where the agent loop hit the 300-request cap left every deterministic
	// check failing "request budget exceeded".) Both still precede MarkActiveExcept
	// below, so their findings are flagged Active.
	primaryAccountID := ""
	if len(cfg.Accounts) > 0 {
		primaryAccountID = cfg.Accounts[0].ID
	}
	runPostureChecks(ctx, approved, eng, primaryAccountID, cfg.IsProduction, store)
	runSurfaceChecks(ctx, approved, eng, store, cfg.Accounts)
	// The deterministic injection sweep runs in the same floor: it is aimed by
	// discovery, not by the model, so a model that spends the whole budget
	// exploring cannot leave the injection surface untested.
	runInjectionSweep(ctx, approved, eng, oastClient, store, &w.State.InjectionSweep)
	runLoginSQLiCheck(ctx, approved, eng, execBrowser, cfg, pol, w, store)
	var csrfCookies []*http.Cookie
	if sess, err := w.LoadSession(); err == nil {
		csrfCookies = sess.Cookies
	}
	runCSRFChecks(ctx, approved, execBrowser, eng, csrfCookies, store)
	runStoredXSSChecks(ctx, approved, execBrowser, eng, store, cfg.Accounts, surface)
	runSSRFBodyChecks(ctx, approved, eng, oastClient, store, cfg.Accounts)
	runTimeSQLiChecks(ctx, approved, eng, store, cfg.Accounts)
	runDOMXSSChecks(ctx, approved, execBrowser, store)
	start := time.Now()
	runErr := ag.Run(ctx)
	// Record the agent's real stop reason for the phase-complete event: Run returns
	// nil both for a clean finish and for a budget/stall/truncation/iteration-cap
	// stop, so the outcome is taken from ag.Outcome(). A genuine provider error is
	// non-nil and logged "error".
	if runErr != nil {
		phaseOutcome = "error"
	} else if oc := ag.Outcome(); oc != "" && oc != agent.OutcomeCompleted {
		phaseOutcome = oc
	}
	elapsed := time.Since(start)

	// Findings produced this phase came from executing approved tests: flag them
	// active, leaving discover's passive findings unchanged. The report relies on
	// this active-vs-passive distinction.
	store.MarkActiveExcept(preRun)

	// Surface the execute browser's out-of-scope aborts before the budget write-
	// back persists the state.
	tallyExecAborts()

	// Persist the budget spend first: a later artifact-save failure must never
	// drop the engagement's request/token accounting, or a retry would re-spend
	// against the cap. The phase is advanced only after the artifacts are durable.
	writeBackConsumed(w, eng, ag, elapsed, "execute")
	if err := w.Save(); err != nil {
		return true, err
	}
	if err := w.SaveResults(store); err != nil {
		return true, err
	}
	if err := w.SaveTranscript("execute", ag.Transcript()); err != nil {
		return true, err
	}
	w.State.Phase = workspace.PhaseExecuted
	if err := w.Save(); err != nil {
		return true, err
	}
	return true, runErr
}

// runPostureChecks runs every approved item whose CheckID is a registered
// posture check and records the findings. Traffic goes through eng (shared
// budget + scope gate), except transport-security, whose probes are
// budget-charged via TakeRequest but dial the target's own host directly
// (host-scoped at proposal time), bypassing the scope gate and evidence capture. A check error is logged (redacted) and skipped: the
// sweep is never fatal. It deliberately does not set Active; runExecute's
// MarkActiveExcept does, so this must run before it.
func runPostureChecks(ctx context.Context, approved []plan.Item, eng *httpengine.Engine, accountID string, isProduction bool, store *finding.Store) {
	parent, hasParent := audit.SpanFrom(ctx)
	for _, it := range approved {
		// The engine builds requests without the context; stop here when the
		// execute is cancelled so no more sweep GETs fire.
		if ctx.Err() != nil {
			return
		}
		check, ok := checks.PostureRegistry[it.CheckID]
		if !ok {
			continue
		}
		// Give each posture check its own child span so its http/finding events
		// group under a per-check node (stack/DOM checks already get a child span
		// via dispatch). When ctx carries no span, use the fallback span.
		cctx := ctx
		if hasParent {
			cctx = audit.WithSpan(ctx, audit.Span{ID: audit.NewSpanID(), Phase: parent.Phase, ParentID: parent.ID})
		}
		fs, err := check.Run(cctx, eng, it.Target, accountID, isProduction)
		// Keep partial findings even when a later probe errored (e.g. the
		// authenticated cookie probe hit the spent budget).
		for _, f := range fs {
			store.Add(cctx, f)
		}
		if err != nil {
			log.Printf("WARNING: posture check %q on %q failed: %v", it.CheckID, it.Target, llm.Redact(err.Error()))
			auditWarn(cctx, "posture check "+it.CheckID+" failed")
			continue
		}
	}
}

// runSurfaceChecks runs every approved deterministic surface-driven active check
// against its target through the shared engine (shared budget + scope gate) and
// records the findings. Currently drives the unauthenticated-exposure check.
// Mirrors runPostureChecks: a check error is logged (redacted) and skipped so the
// sweep is never fatal, and it deliberately does not set Active — runExecute's
// MarkActiveExcept does, so this must run before it.
func runSurfaceChecks(ctx context.Context, approved []plan.Item, eng *httpengine.Engine, store *finding.Store, accounts []config.Account) {
	for _, it := range approved {
		switch it.CheckID {
		case checks.UnauthExposureCheckID:
			f, err := checks.RunUnauthExposure(ctx, eng, it.Target)
			if err != nil {
				log.Printf("WARNING: unauth-exposure check on %q failed: %v", it.Target, llm.Redact(err.Error()))
				auditWarn(ctx, "unauth-exposure check failed")
				continue
			}
			if f != nil {
				store.Add(ctx, *f)
			}
		case checks.IDORCheckID:
			// The item's Target is an object owned by it.Param; test whether any
			// OTHER configured account can read it. One confirmed cross-account read
			// proves the class, so stop at the first finding for this resource.
			ownerID := it.Param
			// The owner is identified in the object body by its user id, not the
			// account label, so derive the marker from the owner account's JWT.
			ownerMarker := ownerID
			for _, a := range accounts {
				if a.ID == ownerID {
					ownerMarker = checks.AccountOwnerMarker(a)
					break
				}
			}
			for _, other := range accounts {
				if other.ID == "" || other.ID == ownerID {
					continue
				}
				f, err := checks.CompareAccessMarked(ctx, eng, ownerID, other.ID, it.Target, ownerMarker)
				if err != nil {
					log.Printf("WARNING: idor check on %q (%s vs %s) failed: %v", it.Target, ownerID, other.ID, llm.Redact(err.Error()))
					auditWarn(ctx, "idor check failed")
					continue
				}
				if f != nil {
					store.Add(ctx, *f)
					break
				}
			}
		}
	}
}

// isSweepClass reports whether class is one the deterministic injection sweep
// owns (and therefore executes as a floor).
func isSweepClass(class string) bool {
	c := plan.CanonClass(class)
	for _, s := range sweepReadClasses {
		if s == c {
			return true
		}
	}
	for _, s := range sweepOASTClasses {
		if s == c {
			return true
		}
	}
	return false
}

// sweepParamKey identifies one candidate parameter for coverage counting.
func sweepParamKey(it plan.Item) string { return plan.CanonTarget(it.Target) + "\x00" + it.Param }

// runInjectionSweep executes the approved deterministic injection-sweep items as
// part of the surface floor, before the agent loop, so injection coverage no
// longer depends on the model choosing targets. It mirrors runSurfaceChecks: it
// runs only APPROVED items (the plan/approve gate is unchanged), logs and skips a
// failing check (redacted, never fatal), never sends a mutating probe, and does
// not set Active — runExecute's MarkActiveExcept does, so it must run before it.
//
// The spend is bounded twice: by the same 40% reservation the proposals were
// budgeted against (plan.SweepBudgetRequests, measured on the ACTUAL requests
// the oracles spent), and by the per-class cap baked into the plan. Items it does
// not reach are counted as skipped in cov, which the report prints as the
// sweep's coverage line.
//
// cov is the discover-time coverage record, updated in place: Candidates comes
// from discovery, Exercised is set here. A hand-built plan with no discovery
// record still gets a truthful line, because Candidates is raised to the number
// of distinct approved sweep parameters actually present.
// The sweep's out-of-band phase is bounded in WALL CLOCK, not only in requests:
// collaborator polls are not target requests, so the request reservation cannot
// bound it. Each out-of-band item waits at most sweepOOBWindow (a callback
// normally arrives within a second or two), and at most sweepMaxOOBItems items
// run, so the phase costs at most ~sweepMaxOOBItems x sweepOOBWindow before the
// agent loop starts.
//
// They are variables so a test can shrink them; nothing reassigns them at runtime.
var (
	sweepOOBWindow   = 10 * time.Second
	sweepMaxOOBItems = 12
)

// oobClass reports whether a sweep class can only be proven out of band.
func oobClass(class string) bool {
	switch plan.CanonClass(class) {
	case "ssrf", "command-injection":
		return true
	}
	return false
}

// sweepCollaborator bounds every wait the sweep performs: it forwards to the
// collaborator's short-window wait when available, so the per-item cost is
// sweepOOBWindow instead of the engagement's configured wait.
type sweepCollaborator struct {
	oast.Collaborator
	window time.Duration
}

func (s sweepCollaborator) WaitForHits(ctx context.Context, markers []string) (oast.Hit, error) {
	if ww, ok := s.Collaborator.(oast.WindowWaiter); ok {
		return ww.WaitForHitsWithin(ctx, markers, s.window)
	}
	return s.Collaborator.WaitForHits(ctx, markers)
}

func runInjectionSweep(ctx context.Context, approved []plan.Item, eng *httpengine.Engine, col oast.Collaborator, store *finding.Store, cov *report.SweepCoverage) {
	var items []plan.Item
	planned := map[string]bool{}
	for _, it := range approved {
		if !isSweepClass(it.Class) || it.Mutating {
			continue
		}
		// ssrf / command-injection can only be proven out of band: without the
		// collaborator there is no oracle to run, so skip rather than burn budget.
		if col == nil && (plan.CanonClass(it.Class) == "ssrf" || plan.CanonClass(it.Class) == "command-injection") {
			continue
		}
		items = append(items, it)
		planned[sweepParamKey(it)] = true
	}
	if len(items) == 0 {
		return
	}
	// Cap the out-of-band items (they are the ones whose wait cannot be charged
	// against the request budget) and bound each of their waits.
	if col != nil {
		oob, inline := 0, items[:0:0]
		for _, it := range items {
			if oobClass(it.Class) {
				oob++
				if oob > sweepMaxOOBItems {
					delete(planned, sweepParamKey(it))
					continue
				}
			}
			inline = append(inline, it)
		}
		items = inline
		col = sweepCollaborator{Collaborator: col, window: sweepOOBWindow}
	}
	if cov.Candidates < len(planned) {
		cov.Candidates = len(planned)
	}

	allowance := plan.SweepBudgetRequests(eng.RequestsRemaining())
	start := eng.RequestsUsed()
	exercised := make(map[string]bool, len(planned))
	for _, it := range items {
		if ctx.Err() != nil {
			break
		}
		if eng.RequestsUsed()-start >= allowance {
			break // budget-capped: the rest of the sweep does not run
		}
		f, err := runSweepItem(ctx, eng, col, it)
		if errors.Is(err, httpengine.ErrBudget) {
			break
		}
		// A parameter counts as exercised only when the oracle actually ran: an
		// auth failure or a transport error means no probe reached the target, so
		// counting it would inflate the coverage line's N and understate skipped.
		if err == nil {
			exercised[sweepParamKey(it)] = true
		}
		if err != nil {
			// An auth failure is an expected "not testable anonymously" verdict, not a
			// sweep defect; the rest are worth a redacted warning.
			if !errors.Is(err, httpengine.ErrAuthFailed) {
				log.Printf("WARNING: injection sweep %s on %q (%s) failed: %v", it.Class, it.Target, it.Param, llm.Redact(err.Error()))
				auditWarn(ctx, "injection sweep item failed")
			}
			continue
		}
		if f != nil {
			store.Add(ctx, *f)
		}
	}
	cov.Exercised = len(exercised)
}

// runSweepItem runs one sweep item's native oracle in the item's planned
// identity ("" = anonymous). A nil finding means "not proven" — never a
// concern: the passive injection-concern surfacer already covers unproven
// leads, and the sweep's contract is proof only.
func runSweepItem(ctx context.Context, eng *httpengine.Engine, col oast.Collaborator, it plan.Item) (*finding.Finding, error) {
	switch plan.CanonClass(it.Class) {
	case "sql-injection":
		return checks.CheckSQLi(ctx, eng, it.Target, it.Param, it.AccountID)
	case "reflected-xss":
		return checks.CheckReflectedXSS(ctx, eng, it.Target, it.Param, it.AccountID)
	case "open-redirect":
		return sweptValue(checks.CheckOpenRedirect(ctx, eng, it.Target, it.Param, it.AccountID))
	case "crlf":
		return sweptValue(checks.CheckCRLF(ctx, eng, it.Target, it.Param, it.AccountID))
	case "ssti":
		return sweptValue(checks.CheckSSTI(ctx, eng, it.Target, it.Param, it.AccountID))
	case "nosql-injection":
		return sweptValue(checks.CheckNoSQLi(ctx, eng, it.Target, it.Param, it.AccountID))
	case "ssrf":
		return sweptValue(checks.CheckSSRF(ctx, eng, col, it.Target, it.Param, it.AccountID))
	case "command-injection":
		return sweptValue(checks.CheckCommandInjection(ctx, eng, col, it.Target, it.Param, it.AccountID))
	}
	return nil, nil
}

// sweptValue adapts an oracle's value-returning contract (a zero Finding means
// no signal) to the sweep's pointer contract.
func sweptValue(f finding.Finding, err error) (*finding.Finding, error) {
	if err != nil {
		return nil, err
	}
	if f.Class == "" {
		return nil, nil
	}
	return &f, nil
}

// runLoginSQLiCheck runs the deterministic login SQL-injection bypass check when
// an approved login-sqli item is present and the engagement is armed (a browser,
// a configured login, allow_destructive). It drives the browser through a real
// login to capture the credential-bearing POST, replays it with a tautology
// payload via the shared engine, records any finding, then restores the browser's
// authenticated identity (the capture logs in afresh, clobbering it) so the agent
// run that follows is still authenticated. Errors are logged (redacted) and
// non-fatal. Like the other deterministic sweeps it runs before MarkActiveExcept.
func runLoginSQLiCheck(ctx context.Context, approved []plan.Item, eng *httpengine.Engine, b browserrecon.Browser, cfg *config.Engagement, pol *policy.Engine, w *workspace.Workspace, store *finding.Store) {
	if b == nil || cfg.BrowserLogin.URL == "" || !cfg.AllowDestructive {
		return
	}
	armed := false
	for _, it := range approved {
		if it.CheckID == checks.LoginSQLiCheckID {
			armed = true
			break
		}
	}
	if !armed {
		return
	}
	// Restore the authenticated identity afterwards regardless of outcome: the
	// capture performs a fresh login that clobbers the execute browser's session.
	defer authenticateExecuteBrowser(ctx, w, cfg, pol, b)

	_, capd, err := browserrecon.LoginWithCapture(ctx, b, cfg.BrowserLogin)
	if err != nil || capd == nil {
		log.Printf("WARNING: login-sqli: could not capture the login request: %v", llm.Redact(fmt.Sprint(err)))
		auditWarn(ctx, "login-sqli: login capture failed")
		return
	}
	f, err := checks.CheckLoginSQLiBypass(ctx, eng, *capd)
	if err != nil {
		log.Printf("WARNING: login-sqli check failed: %v", llm.Redact(err.Error()))
		auditWarn(ctx, "login-sqli check failed")
		return
	}
	if f.Class != "" {
		store.Add(ctx, f)
	}
}

// runCSRFChecks runs the active CSRF proof for each approved csrf item: it
// re-renders the page to read the form's live values (no submit), then replays
// control + forged requests. A proven finding supersedes the passive concern;
// otherwise the concern stays as a review candidate. Errors are logged
// (redacted) and non-fatal.
func runCSRFChecks(ctx context.Context, approved []plan.Item, b browserrecon.Browser, eng *httpengine.Engine, cookies []*http.Cookie, store *finding.Store) {
	if b == nil {
		return
	}
	for _, it := range approved {
		if it.Class != checks.CSRFCheckID {
			continue
		}
		index, _ := strconv.Atoi(it.Param)
		fr, ok := b.(browserrecon.FormReader)
		if !ok {
			log.Printf("WARNING: csrf check skipped: browser cannot read form values")
			auditWarn(ctx, "csrf check skipped: no form reader")
			continue
		}
		fv, err := fr.ReadFormValues(ctx, it.Target, index)
		if err != nil {
			log.Printf("WARNING: csrf form read on %q failed: %v", it.Target, llm.Redact(err.Error()))
			auditWarn(ctx, "csrf form read failed")
			continue
		}
		// The live form action is the raw attribute (often relative): resolve it
		// so the replay is requestable and the finding's endpoint matches the
		// discover concern's (resolved) endpoint for Supersede.
		fv.Action = resolveFormAction(fv.Action, it.Target)
		f, err := checks.CheckCSRF(ctx, eng, fv, cookies, "https://attacker.example")
		if err != nil {
			log.Printf("WARNING: csrf check on %q failed: %v", it.Target, llm.Redact(err.Error()))
			auditWarn(ctx, "csrf check failed")
			continue
		}
		if f.Class != "" {
			// Supersede reuses the concern's discover-phase ID, which MarkActiveExcept
			// skips; mark Active explicitly so the proven finding is reported as such.
			f.Active = true
			store.Supersede(ctx, f)
		}
	}
}

// runDOMXSSChecks runs the deterministic DOM-XSS driver: for every approved
// dom-xss-sink item it renders the target in the execute browser with a uniquely-
// marked, non-destructive payload and records a native-verified finding only when
// the marker is observed executing in a DOM sink. It needs the execute browser
// (launched only under allow_destructive); without it the driver is a silent
// no-op. A check error is logged (redacted) and skipped so the sweep is never
// fatal, and like the other deterministic sweeps it runs before MarkActiveExcept
// so its findings are flagged Active.
func runDOMXSSChecks(ctx context.Context, approved []plan.Item, b browserrecon.Browser, store *finding.Store) {
	if b == nil {
		return
	}
	for _, it := range approved {
		if it.CheckID != browserrecon.DOMXSSCheckID {
			continue
		}
		hit, ev, err := browserrecon.CheckDOMXSS(ctx, b, it.Target, it.Param)
		if err != nil {
			log.Printf("WARNING: dom-xss check on %q (param %q) failed: %v", it.Target, it.Param, llm.Redact(err.Error()))
			auditWarn(ctx, "dom-xss check failed")
			continue
		}
		if hit {
			store.Add(ctx, browserrecon.DOMXSSFinding(it.Target, it.Param, ev))
		}
	}
}

// runApprove applies approval decisions to the plan. --all-safe approves every
// auto-approvable proposed item (non-mutating AND not switch-gated, per
// plan.AutoApprovable); a mutating or switch-gated item (e.g. jwt-forgery) is
// only ever approved by an explicit --item. --reject rejects an item; --done
// marks the plan approved.
func runApprove(w *workspace.Workspace, allSafe bool, itemID, rejectID string, done bool) (err error) {
	// Source-phase guard: approve only edits/finalises a plan after discover and
	// before/at plan-approval. Refuse from any other phase — notably, --done must
	// never flip an already-executed engagement back to plan-approved (an uncounted
	// re-arm of execute).
	if _, gerr := guardSource(w, "approve", 0); gerr != nil {
		return gerr
	}
	// approve has no config in scope; reuse the engagement's audit.db when one
	// already exists (a separate phase reopens the same log). A nil log makes
	// the gate/phase events below no-ops.
	ctx, alog, closeAudit := acquireAudit(context.Background(), nil, w.Dir)
	defer closeAudit()
	span := audit.Span{ID: audit.NewSpanID(), Phase: "approve"}
	ctx = audit.WithSpan(ctx, span)
	emitPhase(alog, span, "approve start", "", 0)
	// The phase-complete outcome reflects the real returned err: a failed approve
	// (e.g. a plan-save failure) must not be logged "ok".
	defer func() {
		outcome := "ok"
		if err != nil {
			outcome = "error"
		}
		emitPhase(alog, span, "approve complete", outcome, 0)
	}()
	items, err := loadPlanOrEmpty(w)
	if err != nil {
		return err
	}
	// An explicit --item/--reject must match a real plan item and be
	// applicable: a silently ignored ID would leave the operator believing a
	// switch-gated check was armed. Validation runs BEFORE any mutation, so an
	// invalid approve never half-applies a combined --all-safe sweep. Re-arming
	// an already-approved item is an idempotent no-op, so a scripted re-run of
	// the same approve (optionally with --done) succeeds.
	itemAlreadyApproved := false
	if itemID != "" {
		idx := findPlanItem(items, itemID)
		if idx < 0 {
			return fmt.Errorf("approve: --item %q matches no plan item (IDs are in %s)", itemID, filepath.Join(w.Dir, "plan.json"))
		}
		switch items[idx].Status {
		case plan.StatusProposed:
			// applied by the decision loop below
		case plan.StatusApproved:
			itemAlreadyApproved = true
		default:
			return fmt.Errorf("approve: --item %q cannot be approved: the item is %s (only %s items can be approved)",
				itemID, items[idx].Status, plan.StatusProposed)
		}
	}
	if rejectID != "" && findPlanItem(items, rejectID) < 0 {
		return fmt.Errorf("approve: --reject %q matches no plan item (IDs are in %s)", rejectID, filepath.Join(w.Dir, "plan.json"))
	}
	// Collect the gate decisions as the plan is mutated, but emit them only AFTER
	// the plan is persisted: a SavePlan failure must never log a decision that did
	// not survive. An item already in the target state is neither re-transitioned
	// nor re-logged.
	type gateDecision struct{ id, class, decision string }
	var decisions []gateDecision
	changed := false
	for i := range items {
		it := &items[i]
		if allSafe && it.Status == plan.StatusProposed && plan.AutoApprovable(*it) {
			it.Status = plan.StatusApproved
			changed = true
			decisions = append(decisions, gateDecision{it.ID, it.Class, "approved"})
		}
		if itemID != "" && it.ID == itemID && it.Status == plan.StatusProposed {
			it.Status = plan.StatusApproved
			changed = true
			decisions = append(decisions, gateDecision{it.ID, it.Class, "approved"})
		}
		if rejectID != "" && it.ID == rejectID && it.Status != plan.StatusRejected {
			it.Status = plan.StatusRejected
			changed = true
			decisions = append(decisions, gateDecision{it.ID, it.Class, "rejected"})
		}
	}
	if changed {
		if err := w.SavePlan(items); err != nil {
			return err
		}
	}
	for _, d := range decisions {
		emitGate(ctx, d.id, d.class, d.decision)
	}
	// Operator feedback: one line per applied decision, then a summary of the
	// resulting plan state, so every approve confirms what changed.
	if itemAlreadyApproved {
		fmt.Printf("approve: %s already approved (no change)\n", itemID)
	}
	for _, d := range decisions {
		fmt.Printf("approve: %s %s (%s)\n", d.decision, d.id, d.class)
	}
	var nApproved, nRejected, nProposed int
	for _, it := range items {
		switch it.Status {
		case plan.StatusApproved:
			nApproved++
		case plan.StatusRejected:
			nRejected++
		case plan.StatusProposed:
			nProposed++
		}
	}
	fmt.Printf("approve: summary: %d approved, %d rejected, %d still proposed\n", nApproved, nRejected, nProposed)
	if done {
		w.State.Phase = workspace.PhasePlanApproved
		if err := w.Save(); err != nil {
			return err
		}
	}
	return nil
}

// findPlanItem returns the index of the plan item with the given ID, or -1
// when no item matches.
func findPlanItem(items []plan.Item, id string) int {
	for i := range items {
		if items[i].ID == id {
			return i
		}
	}
	return -1
}

// runVerify records the operator's results-gate verdict and moves the
// engagement: --advance verifies; --loop-to re-arms an earlier phase, bounded by
// RecordLoop. Exceeding the loop cap sets a terminal phase and returns the
// loop-cap outcome string for the caller to print.
func runVerify(w *workspace.Workspace, advance bool, loopTo, note string, maxLoopbacks int) (outcome string, err error) {
	// Source-phase guard: the results gate only runs once something has been
	// executed. Refusing from a pre-execute phase stops `verify --advance` from
	// marking findings verified with nothing executed.
	if _, gerr := guardSource(w, "verify", maxLoopbacks); gerr != nil {
		return "", gerr
	}
	// Reuse the engagement's audit.db when present (verify is its own phase/process).
	_, alog, closeAudit := acquireAudit(context.Background(), nil, w.Dir)
	defer closeAudit()
	span := audit.Span{ID: audit.NewSpanID(), Phase: "verify"}
	emitPhase(alog, span, "verify start", "", 0)
	// The phase-complete outcome reflects the real result: an error is "error", a
	// loop-cap stop carries its OutcomeLoopCapReached string, and a clean advance or
	// loop-back is "ok". A failed verify must not be logged "ok".
	defer func() {
		oc := "ok"
		switch {
		case err != nil:
			oc = "error"
		case outcome != "":
			oc = outcome
		}
		emitPhase(alog, span, "verify complete", oc, 0)
	}()
	if advance {
		if err := writeVerdict(w, verifier.Decision{Action: "advance"}); err != nil {
			return "", err
		}
		if err := markVerified(w); err != nil {
			return "", err
		}
		w.State.Phase = workspace.PhaseVerified
		if err := w.Save(); err != nil {
			return "", err
		}
		return "", nil
	}
	target, ok := loopTargets[loopTo]
	if !ok {
		return "", fmt.Errorf("verify: --loop-to must be %q or %q, got %q", "discover", "execute", loopTo)
	}
	if err := writeVerdict(w, verifier.Decision{Action: "loop", To: loopTo, Notes: note}); err != nil {
		return "", err
	}
	err = w.RecordLoop("verify", w.State.Phase, loopTo, note, maxLoopbacks)
	if errors.Is(err, workspace.ErrLoopCap) {
		w.State.Phase = workspace.PhaseStopped // terminal: halted short of completion
		if saveErr := w.Save(); saveErr != nil {
			return "", saveErr
		}
		return OutcomeLoopCapReached, nil
	}
	if err != nil {
		return "", err
	}
	w.State.Phase = target
	if err := w.Save(); err != nil {
		return "", err
	}
	return "", nil
}

// writeVerdict persists the results-gate decision the HumanVerifier reads back.
func writeVerdict(w *workspace.Workspace, d verifier.Decision) error {
	data, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(w.Dir, verifier.VerdictFile), data, 0o600)
}

// removeVerdict deletes any persisted results-gate verdict so a stale decision
// cannot be re-read. A missing file is not an error (one-shot consumption).
func removeVerdict(w *workspace.Workspace) error {
	err := os.Remove(filepath.Join(w.Dir, verifier.VerdictFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// openOrCreate opens an existing workspace (rejecting a config-digest mismatch)
// or creates a new one stamped with the config digest.
func openOrCreate(dir string, cfg *config.Engagement) (*workspace.Workspace, error) {
	digest := workspace.ConfigDigest(cfg)
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err == nil {
		w, err := workspace.Open(dir)
		if err != nil {
			return nil, err
		}
		if w.State.ConfigDigest != digest {
			return nil, fmt.Errorf("workspace %q was created with a different engagement config (digest mismatch); start a fresh workspace", dir)
		}
		return w, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return workspace.Create(dir, digest)
}

// --- CLI handlers -----------------------------------------------------------

func discoverHandler(args []string) int {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	wsDir := fs.String("workspace", "", "engagement workspace directory")
	cfgPath := fs.String("config", "", "path to engagement config (YAML)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "discover: %v\n", err)
		return 2
	}
	if *wsDir == "" {
		fmt.Fprintln(os.Stderr, "discover: -workspace is required")
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "discover: -config is required")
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := runDiscover(ctx, w, cfg, provider); err != nil {
		printErr(err)
		return 1
	}
	if w.State.Phase == workspace.PhaseStopped {
		// A manual re-run that exceeded the loop-back cap halted the engagement.
		fmt.Println(OutcomeLoopCapReached)
		return 0
	}
	fmt.Printf("discover complete: phase=%s, requests used=%d. Review the plan, then `approve`.\n", w.State.Phase, w.State.Consumed.Requests)
	return 0
}

func approveHandler(args []string) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	wsDir := fs.String("workspace", "", "engagement workspace directory")
	allSafe := fs.Bool("all-safe", false, "approve all non-mutating proposed items")
	item := fs.String("item", "", "approve a specific plan item by ID")
	reject := fs.String("reject", "", "reject a specific plan item by ID")
	done := fs.Bool("done", false, "mark the plan approved (advance to plan-approved)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "approve: %v\n", err)
		return 2
	}
	if *wsDir == "" {
		fmt.Fprintln(os.Stderr, "approve: -workspace is required")
		return 2
	}
	w, err := workspace.Open(*wsDir)
	if err != nil {
		printErr(err)
		return 1
	}
	if err := runApprove(w, *allSafe, *item, *reject, *done); err != nil {
		printErr(err)
		return 1
	}
	return 0
}

func executeHandler(args []string) int {
	fs := flag.NewFlagSet("execute", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	wsDir := fs.String("workspace", "", "engagement workspace directory")
	cfgPath := fs.String("config", "", "path to engagement config (YAML)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "execute: %v\n", err)
		return 2
	}
	if *wsDir == "" {
		fmt.Fprintln(os.Stderr, "execute: -workspace is required")
		return 2
	}
	w, err := workspace.Open(*wsDir)
	if err != nil {
		printErr(err)
		return 1
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "execute: -config is required")
		return 1
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		printErr(err)
		return 1
	}
	warnUnscopedTargets(cfg)
	if workspace.ConfigDigest(cfg) != w.State.ConfigDigest {
		fmt.Fprintln(os.Stderr, "error: config does not match this workspace (digest mismatch)")
		return 1
	}
	provider, err := newProvider(cfg.Provider)
	if err != nil {
		printErr(err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if _, err := runExecute(ctx, w, cfg, provider, verifier.HumanVerifier{}, os.Stdout); err != nil {
		printErr(err)
		return 1
	}
	return 0
}

func verifyHandler(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	wsDir := fs.String("workspace", "", "engagement workspace directory")
	cfgPath := fs.String("config", "", "path to engagement config (YAML); supplies max_loopbacks")
	advance := fs.Bool("advance", false, "accept the results and advance to verified")
	loopTo := fs.String("loop-to", "", "loop back to an earlier phase: discover|execute")
	note := fs.String("note", "", "reason recorded with a loop-back")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "verify: %v\n", err)
		return 2
	}
	if *wsDir == "" {
		fmt.Fprintln(os.Stderr, "verify: -workspace is required")
		return 2
	}
	w, err := workspace.Open(*wsDir)
	if err != nil {
		printErr(err)
		return 1
	}
	if *advance == (*loopTo != "") {
		fmt.Fprintln(os.Stderr, "verify: exactly one of --advance or --loop-to is required")
		return 1
	}
	// The loop-back cap comes from the engagement config when one is supplied,
	// else the built-in default.
	maxLoopbacks := defaultMaxLoopbacks
	if *cfgPath != "" {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			printErr(err)
			return 1
		}
		maxLoopbacks = cfg.MaxLoopbacks
	}
	outcome, err := runVerify(w, *advance, *loopTo, *note, maxLoopbacks)
	if err != nil {
		printErr(err)
		return 1
	}
	if outcome != "" {
		fmt.Println(outcome)
	}
	return 0
}

func reportHandler(args []string) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	wsDir := fs.String("workspace", "", "engagement workspace directory")
	cfgPath := fs.String("config", "", "optional engagement config (YAML); its output_dir overrides the workspace directory")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "report: %v\n", err)
		return 2
	}
	if *wsDir == "" {
		fmt.Fprintln(os.Stderr, "report: -workspace is required")
		return 2
	}
	w, err := workspace.Open(*wsDir)
	if err != nil {
		printErr(err)
		return 1
	}
	// Without a config-provided output_dir the artifacts render into a report/
	// subdir of the workspace, separate from the raw workspace state.
	outDir := filepath.Join(w.Dir, "report")
	var repCfg *config.Engagement
	if *cfgPath != "" {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			printErr(err)
			return 1
		}
		repCfg = cfg
		if cfg.OutputDir != "" {
			outDir = cfg.OutputDir
		}
	}
	if err := runReportFor(context.Background(), w, outDir, repCfg); err != nil {
		printErr(err)
		return 1
	}
	fmt.Printf("report complete: written to %s\n", outDir)
	return 0
}

// sqlInjectionTimeMaxProposals bounds how many blind-SQL candidates one
// engagement proposes: every probe deliberately stalls the target for at least
// the configured delay, so a wide fan-out would dominate the request budget and
// the wall clock.
const sqlInjectionTimeMaxProposals = 5

// sqlInjectionTimeProposals deterministically proposes the switch-gated blind
// SQL-injection probe for query parameters that are most likely interpreted
// numerically — a numeric observed value, or a name from the id-signal set.
// Numeric context is exactly where the read-class families cannot help (an
// appended quote is a syntax error, and the boolean differential needs a
// well-formed query), so the time-based oracle is the only family that can prove
// those points.
//
// Every item is mutating and switch-gated: it is proposed only when
// allow_destructive is on, it is never auto-approvable (plan.AutoApprovable
// excludes it, so `approve --all-safe` and the default-safe model gate both
// refuse it), and it must be armed by an explicit `approve --item`. Without an
// approved item the oracle's gate refuses and sends no probe at all.
func sqlInjectionTimeProposals(surface recon.Surface, cfg *config.Engagement, pol *policy.Engine) []plan.Item {
	if !cfg.AllowDestructive {
		return nil
	}
	// Deterministic order: sort the captured endpoints so the same surface always
	// yields the same proposal set (plan.Merge dedups, but stable ordering keeps
	// the run reproducible).
	eps := append([]string(nil), surface.Endpoints...)
	sort.Strings(eps)
	seen := map[string]bool{}
	var out []plan.Item
	for _, ep := range eps {
		var base *url.URL
		for _, t := range cfg.Targets {
			if b, err := url.Parse(strings.TrimSpace(t)); err == nil && b.Host != "" {
				base = b
				break
			}
		}
		target := resolveEndpoint(base, ep)
		if target == "" {
			continue
		}
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			continue
		}
		if pol != nil && !pol.Check("GET", target).Allowed {
			continue
		}
		params := make([]string, 0, len(u.Query()))
		for name := range u.Query() {
			params = append(params, name)
		}
		sort.Strings(params)
		for _, name := range params {
			if !blindSQLiCandidate(name, u.Query().Get(name)) {
				continue
			}
			key := plan.CanonTarget(target) + "\x00" + name
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, plan.Item{
				ID:        plan.NewID(),
				Class:     checks.SQLiTimeClass,
				Target:    target,
				Param:     name,
				Mutating:  plan.Classify(checks.SQLiTimeClass, "GET"),
				Status:    plan.StatusProposed,
				Rationale: "the parameter carries a numeric value or an id-style name, where the read-class SQL families cannot form a valid query; a blind time-based probe (injected database delay) is the only way to prove injection. Destructive: every probe stalls the target for the configured delay — approve explicitly to run.",
			})
			if len(out) >= sqlInjectionTimeMaxProposals {
				return out
			}
		}
	}
	return out
}

// isNumericValue reports whether v is a plain numeric literal (an integer, a
// decimal, or scientific notation) — the shape that puts a parameter into a
// numeric SQL context.
func isNumericValue(v string) bool {
	s := strings.TrimSpace(v)
	if s == "" {
		return false
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return true
	}
	return false
}

// blindSQLiCandidate reports whether a parameter is worth a blind time-based
// probe: a numeric observed value (numeric SQL context) or an id-style name.
func blindSQLiCandidate(name, value string) bool {
	if strings.TrimSpace(value) != "" && isNumericValue(strings.TrimSpace(value)) {
		return true
	}
	lower := strings.ToLower(name)
	for _, tok := range strings.FieldsFunc(lower, func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	}) {
		switch strings.TrimRight(tok, "0123456789") {
		case "id", "uid", "pid", "key", "num", "count", "page", "offset", "limit", "year", "month", "no":
			return true
		}
	}
	return false
}

// runTimeSQLiChecks runs the approved blind-SQL (time-based) items in the execute
// floor. The class is switch-gated and mutating, so an item is only ever here
// after an explicit operator approval; every probe deliberately stalls the target,
// which is why the proposer caps how many exist.
func runTimeSQLiChecks(ctx context.Context, approved []plan.Item, eng *httpengine.Engine, store *finding.Store, accounts []config.Account) {
	for _, it := range approved {
		if plan.CanonClass(it.Class) != checks.SQLiTimeClass {
			continue
		}
		account := ""
		if len(accounts) > 0 {
			account = accounts[0].ID // the primary identity reaches the authenticated surface
		}
		f, err := checks.CheckSQLiTime(ctx, eng, it.Target, it.Param, "GET", account, checks.DefaultTimeSQLiOptions())
		if err != nil {
			if errors.Is(err, httpengine.ErrAuthFailed) {
				continue // not testable as this identity: no signal, not a defect
			}
			log.Printf("WARNING: time-based SQLi on %q failed: %v", it.Target, llm.Redact(err.Error()))
			auditWarn(ctx, "time-based SQLi check failed")
			continue
		}
		if f != nil {
			store.Add(ctx, *f)
		}
	}
}

// runStoredXSSChecks runs the approved stored-XSS items in the execute floor. The
// captured form's field VALUES are re-read from the live page (like the CSRF
// proof) instead of being persisted in the plan, so anti-CSRF tokens and hidden
// ids are current and never stored. Best-effort: without a browser, or when the
// form cannot be re-read, the item is skipped with a warning.
func runStoredXSSChecks(ctx context.Context, approved []plan.Item, b browserrecon.Browser, eng *httpengine.Engine, store *finding.Store, accounts []config.Account, surface recon.Surface) {
	if b == nil {
		return
	}
	fr, ok := b.(browserrecon.FormReader)
	if !ok {
		return
	}
	submitter := ""
	if len(accounts) > 0 {
		submitter = accounts[0].ID
	}
	var accountIDs []string
	for _, a := range accounts {
		if a.ID != "" {
			accountIDs = append(accountIDs, a.ID)
		}
	}
	for _, it := range approved {
		if plan.CanonClass(it.Class) != checks.StoredXSSClass {
			continue
		}
		index, err := strconv.Atoi(it.Param)
		if err != nil {
			continue
		}
		fv, err := fr.ReadFormValues(ctx, it.Target, index)
		if err != nil {
			log.Printf("WARNING: stored-XSS form read on %q failed: %v", it.Target, llm.Redact(err.Error()))
			auditWarn(ctx, "stored-XSS form read failed")
			continue
		}
		action := resolveFormAction(fv.Action, it.Target)
		f, err := checks.CheckStoredXSS(ctx, eng, checks.StoredXSSInput{
			Form: checks.StoredXSSForm{
				Action:  action,
				Method:  fv.Method,
				Fields:  fv.Fields,
				PageURL: it.Target,
			},
			Account:  submitter,
			Accounts: accountIDs,
			Surface:  surface.Endpoints,
		})
		if err != nil {
			log.Printf("WARNING: stored-XSS check on %q failed: %v", it.Target, llm.Redact(err.Error()))
			auditWarn(ctx, "stored-XSS check failed")
			continue
		}
		if f != nil {
			store.Add(ctx, *f)
		}
	}
}

// ssrfBodyProposals proposes the mutating body-field SSRF proof for every
// captured NON-GET form that carries a URL-ish field name — the shape modern APIs
// use for image/webhook/callback URLs, where a query-parameter probe can never
// reach the sink.
//
// Every item is mutating (a body probe mutates) and needs the OAST collaborator
// (the callback is the proof channel), so it is proposed only when
// allow_destructive is on AND a collaborator is configured, it is never
// auto-approvable, and it reaches execution only through an explicit
// approve --item.
func ssrfBodyProposals(forms []browserrecon.Form, cfg *config.Engagement, pol *policy.Engine, collaboratorConfigured bool) []plan.Item {
	if !(cfg.AllowDestructive && collaboratorConfigured) {
		return nil
	}
	seen := map[string]bool{}
	var out []plan.Item
	for _, form := range forms {
		method := strings.ToUpper(strings.TrimSpace(form.Method))
		if method == "" || method == "GET" || method == "HEAD" {
			continue // a body probe needs a non-idempotent form
		}
		action := strings.TrimSpace(form.Action)
		if action == "" {
			action = strings.TrimSpace(form.PageURL)
		}
		action = resolveFormAction(action, form.PageURL)
		if action == "" {
			continue
		}
		if pol != nil && (!pol.CheckScope(action).Allowed || !pol.CheckScope(form.PageURL).Allowed) {
			continue
		}
		fields := append([]string(nil), form.Fields...)
		sort.Strings(fields)
		for _, name := range fields {
			if !checks.SSRFParamNames(name) {
				continue
			}
			key := plan.CanonTarget(action) + "\x00" + name
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, plan.Item{
				ID:        plan.NewID(),
				Class:     checks.ClassSSRF,
				Target:    action,
				Param:     name,
				Mutating:  true,
				Status:    plan.StatusProposed,
				Rationale: "a state-changing form carries a URL-ish field whose value likely feeds a server-side fetch; submit a uniquely-marked collaborator callback URL in that field (form-urlencoded and JSON) and prove SSRF out-of-band. Destructive (the request mutates): approve explicitly to run.",
			})
		}
	}
	return out
}

// runSSRFBodyChecks executes the approved body-field SSRF items in the execute
// floor. Read-class ssrf items (query parameters) are executed by the injection
// sweep or the agent tools; only the mutating body items land here.
func runSSRFBodyChecks(ctx context.Context, approved []plan.Item, eng *httpengine.Engine, col oast.Collaborator, store *finding.Store, accounts []config.Account) {
	if col == nil {
		return
	}
	account := ""
	if len(accounts) > 0 {
		account = accounts[0].ID
	}
	for _, it := range approved {
		if plan.CanonClass(it.Class) != "ssrf" || !it.Mutating {
			continue
		}
		f, err := checks.CheckSSRFBody(ctx, eng, col, it.Target, it.Param, "POST", account)
		if err != nil {
			if errors.Is(err, httpengine.ErrAuthFailed) {
				continue
			}
			log.Printf("WARNING: body SSRF on %q failed: %v", it.Target, llm.Redact(err.Error()))
			auditWarn(ctx, "body SSRF check failed")
			continue
		}
		if f.Class != "" {
			store.Add(ctx, f)
		}
	}
}
