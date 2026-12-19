package browserrecon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/launcher/flags"
	"github.com/go-rod/rod/lib/proto"

	"github.com/cntunglam/rat/internal/policy"
)

// lookPath locates a pre-installed Chrome/Chromium. It is a variable so tests
// can stub it. It never downloads anything.
var lookPath = launcher.LookPath

// launcherHook, when non-nil, is invoked on the configured launcher just before
// launch. Production leaves it nil; integration tests use it to add flags such
// as host-resolver-rules. It runs AFTER the lockdown flags so a test cannot
// accidentally weaken them without being explicit.
var launcherHook func(*launcher.Launcher)

// ErrNoChrome is returned when no Chrome/Chromium binary can be found.
var ErrNoChrome = errors.New("browserrecon: no Chrome/Chromium binary found (auto-download is disabled; install Chrome or set the binary path)")

// Options configures NewRodBrowser.
type Options struct {
	// ChromePath is an explicit Chrome/Chromium path. When empty, the binary is
	// discovered on the local machine.
	ChromePath string
	// Pol is the policy engine every intercepted request is gated against. It is
	// required: a nil policy fails closed and NewRodBrowser returns an error.
	Pol *policy.Engine
	// Budget is the per-engagement request budget every allowed browser request
	// is charged against, whatever its resource type or method. It is required: a
	// nil budget fails closed. Passive decoration GETs
	// (image/font/stylesheet/media/texttrack) are additionally bounded by a
	// per-browser ceiling sized from this budget's maximum, so one asset-heavy
	// page cannot spend the whole budget on decorations.
	Budget BudgetCounter
	// SecretSource is the source passwordless login flows use to obtain an
	// emailed link or OTP code. Optional.
	SecretSource SecretSource
}

// ChromeAvailable reports whether a local Chrome/Chromium binary exists.
func ChromeAvailable() bool {
	_, ok := lookPath()
	return ok
}

func resolveBin(opts Options) (string, error) {
	if opts.ChromePath != "" {
		if _, err := os.Stat(opts.ChromePath); err != nil {
			return "", fmt.Errorf("browserrecon: configured browser binary: %w", err)
		}
		return opts.ChromePath, nil
	}
	p, ok := lookPath()
	if !ok || p == "" {
		return "", ErrNoChrome
	}
	return p, nil
}

type rodBrowser struct {
	browser  *rod.Browser
	launcher *launcher.Launcher
	router   *rod.HijackRouter

	pol    *policy.Engine
	budget BudgetCounter
	// subresources is this browser's ceiling on passive decoration GETs (see
	// isPassiveSubresource); the engagement budget still charges every request.
	subresources *subresourceBudget

	// secretSource, when set, is the source passwordless login flows use to
	// obtain an emailed link or OTP code.
	secretSource SecretSource

	// renderMu serializes Render calls so the single browser-level interceptor
	// attributes allowed requests to exactly one active collector.
	renderMu sync.Mutex
	// mu guards collector (read by interceptor goroutines, swapped by Render).
	mu        sync.Mutex
	collector *[]Request
	// bearer, when set via SetSession, is attached to allowed requests only
	// (see continueWithAuth); guarded by mu.
	bearer string
	// capturing + capturedReqs are a one-shot login-request capture buffer,
	// armed by armLoginCapture only around a login submit and read by
	// disarmLoginCapture; guarded by mu. The captured bodies hold the submitted
	// credentials, so they are kept local and never logged.
	capturing    bool
	capturedReqs *[]capturedReq

	abortedScope   atomic.Int64
	abortedBlocked atomic.Int64
	abortedBudget  atomic.Int64
}

// lockdownLauncher applies defense-in-depth flags so traffic the CDP Fetch
// interceptor cannot pause (popups / window.open targets) cannot escape the
// gate. rod's defaults already disable background/telemetry networking
// (disable-background-networking, disable-sync, metrics-recording-only,
// disable-breakpad, disable-client-side-phishing-detection); this adds
// popup/new-target blocking and removes rod's popup-blocker-off default. It is
// a pure function on the launcher so it can be unit-tested with Has/GetFlags.
func lockdownLauncher(l *launcher.Launcher) *launcher.Launcher {
	// "If true, then all pop-ups and calls to window.open will fail."
	l.Set(flags.Flag("block-new-web-contents"))
	// rod's defaults turn the popup blocker OFF; drop that so it stays on.
	l.Delete(flags.Flag("disable-popup-blocking"))
	return l
}

// NewRodBrowser launches a headless Chrome using an already-installed binary,
// locked down and with a browser-level scope+budget interceptor installed
// BEFORE any navigation. The launcher is always given an explicit Bin path, so
// go-rod's download-on-missing fallback is never reached; when no binary exists
// an error is returned instead. A nil Pol or Budget fails closed.
func NewRodBrowser(opts Options) (Browser, error) {
	bin, err := resolveBin(opts)
	if err != nil {
		return nil, err
	}
	if opts.Pol == nil {
		return nil, errors.New("browserrecon: Options.Pol is required (every browser request must be scope-gated)")
	}
	if opts.Budget == nil {
		return nil, errors.New("browserrecon: Options.Budget is required (every browser request must be budgeted)")
	}
	// Leakless(true) makes rod's helper kill Chrome if this process dies. It
	// extracts an embedded helper locally (no network); use Leakless(false) as
	// the escape hatch for AV-restricted or read-only-FS environments.
	l := launcher.New().Bin(bin).Headless(true).Leakless(true)
	lockdownLauncher(l)
	if launcherHook != nil {
		launcherHook(l)
	}
	u, err := l.Launch()
	if err != nil {
		l.Cleanup()
		return nil, fmt.Errorf("browserrecon: launch: %w", err)
	}
	b := rod.New().ControlURL(u)
	if err := b.Connect(); err != nil {
		l.Kill()
		l.Cleanup()
		return nil, fmt.Errorf("browserrecon: connect: %w", err)
	}
	r := &rodBrowser{browser: b, launcher: l, pol: opts.Pol, budget: opts.Budget, secretSource: opts.SecretSource, subresources: newSubresourceBudgetFor(opts.Budget)}
	// Fail closed: if the interceptor cannot be installed, nothing renders
	// ungated.
	if err := r.installHijack(); err != nil {
		_ = b.Close()
		l.Kill()
		l.Cleanup()
		return nil, err
	}
	return r, nil
}

// Close shuts the browser down, then stops the interceptor and removes the
// launcher's temp user-data-dir. The browser is closed FIRST: router.Stop sends
// Fetch.disable, and doing that while Chrome is still alive would leave any
// still-open tab (e.g. one from a render whose context was cancelled) loading
// ungated. Closing the browser first tears every tab down; Stop then only ends
// the event goroutine, and its error (connection already gone) is ignored.
func (r *rodBrowser) Close() error {
	err := r.browser.Close()
	if r.router != nil {
		_ = r.router.Stop()
	}
	r.launcher.Cleanup()
	return err
}

// InScope reports whether rawURL is in engagement scope. It implements
// ScopeGuard so Login can refuse an off-scope login URL before any navigation.
func (r *rodBrowser) InScope(rawURL string) bool { return r.pol.CheckScope(rawURL).Allowed }

type rodPage struct {
	links   []string
	scripts []ScriptBody
	forms   []Form
	reqs    []Request
	sess    Session
}

func (p *rodPage) InterceptedRequests() []Request { return p.reqs }
func (p *rodPage) Links() []string                { return p.links }
func (p *rodPage) Scripts() []ScriptBody          { return p.scripts }
func (p *rodPage) Forms() []Form                  { return p.forms }
func (p *rodPage) Session() Session               { return p.sess }

// newGatedPage opens a blank page and applies the setup every page must have
// before it navigates: the Network domain enabled and service workers bypassed
// so the interceptor sees all traffic. It is the ONE setup path shared by Render
// and the live login page; it fails closed (closing the page) on any error.
func (r *rodBrowser) newGatedPage(ctx context.Context) (*rod.Page, error) {
	page, err := r.browser.Context(ctx).Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		return nil, err
	}
	// Route service-worker fetches to the network so the interceptor sees them;
	// otherwise a worker could serve or originate traffic outside the hijacked
	// path. Fail closed if this cannot be set.
	if err := (proto.NetworkEnable{}).Call(page); err != nil {
		_ = page.Close()
		return nil, fmt.Errorf("browserrecon: enable network domain: %w", err)
	}
	if err := (proto.NetworkSetBypassServiceWorker{Bypass: true}).Call(page); err != nil {
		_ = page.Close()
		return nil, fmt.Errorf("browserrecon: bypass service worker: %w", err)
	}
	return page, nil
}

// renderIdleWindow is how long a rendered page's network must be quiet before
// Render extracts the DOM; renderIdleCap bounds the total wait so one chatty page
// (polling, long-poll, streaming) cannot stall the crawl.
const (
	renderIdleWindow = 500 * time.Millisecond
	renderIdleCap    = 5 * time.Second
)

// settlingPage is the capability Render needs around a navigation: arm a
// network-idle wait, then evaluate the DOM snapshot. rodSettlingPage adapts
// *rod.Page; the interface exists so the ordering and the context bounds are
// unit-testable without a real browser.
type settlingPage interface {
	// armIdleWait registers the network-idle listener under ctx and returns the
	// function that blocks until the page has been quiet for d. It must be called
	// BEFORE the navigation: rod counts only the requests announced after the
	// listener is registered, so arming later leaves the document request and any
	// bootstrap XHR issued while parsing invisible to the wait.
	armIdleWait(ctx context.Context, d time.Duration) func()
	evalSnapshot() (*proto.RuntimeRemoteObject, error)
}

// rodSettlingPage adapts a *rod.Page to settlingPage.
type rodSettlingPage struct{ p *rod.Page }

// armIdleWait binds rod's WaitRequestIdle to a clone of the page under ctx, so
// the wait ends when ctx is cancelled or its deadline passes.
func (r rodSettlingPage) armIdleWait(ctx context.Context, d time.Duration) func() {
	return r.p.Context(ctx).WaitRequestIdle(d, nil, nil, nil)
}

func (r rodSettlingPage) evalSnapshot() (*proto.RuntimeRemoteObject, error) {
	return r.p.Eval(renderSnapshotJS)
}

// renderSnapshotJS extracts everything Harvest needs from a settled page: anchor
// hrefs as resolved absolute URLs (fragments included, so hash routes survive),
// script srcs/bodies, localStorage and the form inventory.
const renderSnapshotJS = `() => ({
		links: Array.from(document.querySelectorAll('a[href]')).map(a => a.href),
		scripts: Array.from(document.scripts).map(s => ({url: s.src, body: s.src ? '' : s.textContent})),
		ls: Object.fromEntries(Object.keys(localStorage).map(k => [k, localStorage.getItem(k)])),
		forms: (` + formsJS + `)()
	})`

// renderSettled arms the network-idle wait, navigates, waits for load, lets the
// network go quiet, and only then extracts the DOM. Arming before the navigation
// is what makes the wait cover the whole page lifecycle: bootstrap XHRs start
// while the document is still parsing and async route rendering continues after
// the load event, and a listener armed after WaitLoad counts neither. The wait
// is bounded — it runs on a context clone capped at renderIdleCap and derived
// from ctx, so it also ends when ctx is cancelled — and a still-chatty page is
// not an error: the snapshot proceeds with whatever has rendered. A navigation
// or load failure aborts before any snapshot is taken.
func renderSettled(ctx context.Context, p settlingPage, navigate, waitLoad func() error) (*proto.RuntimeRemoteObject, error) {
	idleCtx, cancel := context.WithTimeout(ctx, renderIdleCap)
	defer cancel()
	settled := p.armIdleWait(idleCtx, renderIdleWindow)
	if err := navigate(); err != nil {
		return nil, err
	}
	if err := waitLoad(); err != nil {
		return nil, err
	}
	settled()
	return p.evalSnapshot()
}

// Render navigates to url and extracts links, inline scripts and session state.
// The DOM is extracted once the page's network has been quiet for
// renderIdleWindow (bounded by renderIdleCap and ctx), with the idle listener
// armed before the navigation so requests issued during parsing and SPA
// bootstrap traffic after load are both captured. Every network request the page
// makes is gated by the installed interceptor; allowed requests are recorded and
// exposed via InterceptedRequests.
func (r *rodBrowser) Render(ctx context.Context, url string) (Page, error) {
	// Defense in depth: refuse an off-scope navigation target BEFORE opening the
	// page. The Fetch interceptor gates every request, but Chrome can open a
	// speculative connection to a navigation target before Fetch pauses it, so an
	// out-of-scope target must never be navigated to.
	if d := r.pol.CheckScope(url); !d.Allowed {
		r.abortedScope.Add(1)
		return nil, fmt.Errorf("browserrecon: refusing to render out-of-scope target (%s)", d.Reason)
	}
	// Serialize renders so the browser-level interceptor attributes requests to
	// this render's collector.
	r.renderMu.Lock()
	defer r.renderMu.Unlock()

	var reqs []Request
	r.mu.Lock()
	r.collector = &reqs
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.collector = nil
		r.mu.Unlock()
	}()

	page, err := r.newGatedPage(ctx)
	if err != nil {
		return nil, err
	}
	defer page.Close()

	out := &rodPage{}
	res, err := renderSettled(ctx, rodSettlingPage{page},
		func() error { return page.Navigate(url) }, page.WaitLoad)
	if err != nil {
		return nil, err
	}
	for _, l := range res.Value.Get("links").Arr() {
		out.links = append(out.links, l.Str())
	}
	for _, s := range res.Value.Get("scripts").Arr() {
		out.scripts = append(out.scripts, ScriptBody{URL: s.Get("url").Str(), Body: s.Get("body").Str()})
	}
	out.forms = parseForms(res.Value.Get("forms").Arr())
	out.sess.LocalStorage = map[string]string{}
	for k, v := range res.Value.Get("ls").Map() {
		out.sess.LocalStorage[k] = v.Str()
	}
	// Cookies are best-effort: a failure here is deliberately ignored.
	cookies, err := page.Cookies([]string{url})
	if err == nil {
		for _, c := range cookies {
			out.sess.Cookies = append(out.sess.Cookies, &http.Cookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, SameSite: cdpSameSite(c.SameSite)})
		}
	}
	// Snapshot the requests the interceptor allowed during this render.
	r.mu.Lock()
	out.reqs = append([]Request(nil), reqs...)
	r.mu.Unlock()
	return out, nil
}

// ProbeDOMXSS navigates to injectedURL (which already carries the marked,
// non-destructive payload in param) in a gated page and reports whether the
// marker executed in a DOM sink — i.e. whether window[domXSSMarkerGlobal]
// equals this probe's unique marker. It is NON-DESTRUCTIVE: it only renders and
// reads a marker global; it takes no other action. The target is scope-checked
// before navigation (defense in depth) even though the browser-level interceptor
// also gates every request the page makes. It serializes with Render via
// renderMu so the interceptor attributes requests to this probe alone.
func (r *rodBrowser) ProbeDOMXSS(ctx context.Context, injectedURL, param, marker string) (DOMXSSObservation, error) {
	if d := r.pol.CheckScope(injectedURL); !d.Allowed {
		r.abortedScope.Add(1)
		return DOMXSSObservation{}, fmt.Errorf("browserrecon: dom-xss: refusing to inject into out-of-scope target (%s)", d.Reason)
	}

	r.renderMu.Lock()
	defer r.renderMu.Unlock()

	var reqs []Request
	r.mu.Lock()
	r.collector = &reqs
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.collector = nil
		r.mu.Unlock()
	}()

	page, err := r.newGatedPage(ctx)
	if err != nil {
		return DOMXSSObservation{}, err
	}
	defer page.Close()
	if err := page.Navigate(injectedURL); err != nil {
		return DOMXSSObservation{}, err
	}
	if err := page.WaitLoad(); err != nil {
		return DOMXSSObservation{}, err
	}

	// An <img onerror> sink fires asynchronously after the (failed) image load,
	// so poll the marker briefly. The marker VALUE is
	// unique per probe, so a true read is proof THIS payload executed.
	executed := false
	for i := 0; i < 20; i++ {
		res, err := page.Context(ctx).Eval(`(g, m) => window[g] === m`, domXSSMarkerGlobal, marker)
		if err != nil {
			return DOMXSSObservation{}, err
		}
		if res.Value.Bool() {
			executed = true
			break
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	obs := DOMXSSObservation{Executed: executed, Sink: "script-executing DOM sink"}
	if info, ierr := page.Info(); ierr == nil {
		obs.FinalURL = info.URL
	}
	return obs, nil
}

// ReadFormValues renders pageURL in a gated page and reads
// document.forms[index]'s current field values (hidden inputs included). It is
// READ-ONLY: it navigates and evaluates a pure DOM read, and never submits,
// clicks or requestSubmits. Scope-checked and serialized like ProbeDOMXSS.
func (r *rodBrowser) ReadFormValues(ctx context.Context, pageURL string, index int) (FormValues, error) {
	if d := r.pol.CheckScope(pageURL); !d.Allowed {
		r.abortedScope.Add(1)
		return FormValues{}, fmt.Errorf("browserrecon: read form: refusing out-of-scope target (%s)", d.Reason)
	}
	r.renderMu.Lock()
	defer r.renderMu.Unlock()

	var reqs []Request
	r.mu.Lock()
	r.collector = &reqs
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.collector = nil
		r.mu.Unlock()
	}()

	page, err := r.newGatedPage(ctx)
	if err != nil {
		return FormValues{}, err
	}
	defer page.Close()
	if err := page.Navigate(pageURL); err != nil {
		return FormValues{}, err
	}
	if err := page.WaitLoad(); err != nil {
		return FormValues{}, err
	}
	res, err := page.Context(ctx).Eval(formValuesJS, index)
	if err != nil {
		return FormValues{}, fmt.Errorf("read form %d: %w", index, err)
	}
	if res.Value.Nil() {
		return FormValues{}, fmt.Errorf("form %d not found", index)
	}
	out := FormValues{
		Action: res.Value.Get("action").Str(),
		Method: res.Value.Get("method").Str(),
		Fields: map[string]string{},
	}
	for k, v := range res.Value.Get("fields").Map() {
		out.Fields[k] = v.Str()
	}
	return out, nil
}
