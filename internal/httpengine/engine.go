// Package httpengine is the single gateway for all target-touching HTTP. It
// holds per-account auth, enforces policy before sending, enforces a request
// budget, refuses off-scope redirects, and captures raw evidence.
package httpengine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cntunglam/rat/internal/audit"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/policy"
)

var (
	// ErrBlocked means policy denied the request; nothing was sent.
	ErrBlocked = errors.New("request blocked by policy")
	// ErrBudget means the request budget is exhausted; nothing was sent.
	ErrBudget = errors.New("request budget exceeded")
	// ErrAuthFailed means the response looks like an authentication/authorization
	// failure (401/403 or redirect to a login path). Evidence is still returned.
	ErrAuthFailed = errors.New("authentication failed")
)

const (
	maxRedirects = 10
	maxBodyBytes = 1 << 20
)

// Request is a target request to send.
type Request struct {
	Method, URL string
	Headers     map[string]string
	Body        string
}

// Engine sends policy-checked, budgeted requests and captures evidence.
type Engine struct {
	accMu        sync.RWMutex // guards accounts (AddAccount may run at runtime)
	accounts     map[string]config.Account
	pol          *policy.Engine
	max          int64
	used         atomic.Int64
	blockedScope atomic.Int64 // requests denied for being out of scope
	blockedOther atomic.Int64 // requests denied by other policy (read-only, blocked path)
	client       *http.Client
	audit        audit.Sink // nil = no audit logging
}

// BlockedOutOfScope reports how many requests the engine refused because the
// URL was out of scope. A large count on a run that found nothing usually means
// the scope config does not cover the hosts actually under test.
func (e *Engine) BlockedOutOfScope() int { return int(e.blockedScope.Load()) }

// BlockedByOtherPolicy reports requests denied for non-scope reasons
// (read-only policy, blocked paths).
func (e *Engine) BlockedByOtherPolicy() int { return int(e.blockedOther.Load()) }

// New builds an Engine. maxRequests bounds total requests actually sent
// (including followed redirect hops).
func New(accounts []config.Account, pol *policy.Engine, maxRequests int) *Engine {
	e := &Engine{accounts: map[string]config.Account{}, pol: pol, max: int64(maxRequests)}
	for _, a := range accounts {
		e.accounts[a.ID] = a
	}
	e.client = &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return http.ErrUseLastResponse
			}
			if d := e.pol.Check(req.Method, req.URL.String()); !d.Allowed {
				return http.ErrUseLastResponse // return the redirect itself
			}
			if !e.reserve() {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	return e
}

// AddAccount registers (or replaces) an account at runtime.
func (e *Engine) AddAccount(a config.Account) {
	e.accMu.Lock()
	defer e.accMu.Unlock()
	e.accounts[a.ID] = a
}

// SetAudit installs the audit sink that receives one "http" event per request.
// nil (the default) disables logging.
func (e *Engine) SetAudit(s audit.Sink) { e.audit = s }

// SeedRequests presets the consumed-request counter so the engagement-wide
// budget carries across phases: a later phase's engine starts where the prior
// phase left off instead of getting a fresh per-process allowance. It is set
// once at engine construction, before any request is sent.
func (e *Engine) SeedRequests(n int) {
	if n < 0 {
		n = 0
	}
	e.used.Store(int64(n))
}

// RequestsUsed reports the total requests reserved so far (including the seed),
// written back into the engagement's Consumed budget after a phase.
func (e *Engine) RequestsUsed() int { return int(e.used.Load()) }

// MaxRequests reports the total request budget.
func (e *Engine) MaxRequests() int { return int(e.max) }

// RequestsRemaining reports how many requests the budget still allows.
func (e *Engine) RequestsRemaining() int {
	if r := e.max - e.used.Load(); r > 0 {
		return int(r)
	}
	return 0
}

// TakeRequest atomically claims one unit of the shared per-engagement request
// budget and reports whether the cap still allowed it. It lets the headless
// browser interceptor (browserrecon.BudgetCounter) count rendered-page requests
// against the SAME budget as HTTP requests; false means the budget is exhausted
// and the caller must abort the request. It is safe for concurrent use.
func (e *Engine) TakeRequest() bool { return e.reserve() }

// reserve atomically claims one unit of budget.
func (e *Engine) reserve() bool {
	for {
		n := e.used.Load()
		if n >= e.max {
			return false
		}
		if e.used.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// Do sends req authenticated as the named account. ctx carries only the audit
// span for correlation; it does not cancel the request.
func (e *Engine) Do(ctx context.Context, accountID string, req Request) (finding.Evidence, error) {
	e.accMu.RLock()
	acct, ok := e.accounts[accountID]
	e.accMu.RUnlock()
	if !ok {
		return finding.Evidence{}, fmt.Errorf("unknown account %q", accountID)
	}
	return e.do(ctx, &acct, req)
}

// DoAnonymous sends req with no account auth.
func (e *Engine) DoAnonymous(ctx context.Context, req Request) (finding.Evidence, error) {
	return e.do(ctx, nil, req)
}

// logHTTP emits one http audit event. It never records headers or bodies, and
// the raw URL goes only in Target (audit.Log redacts it).
func (e *Engine) logHTTP(ctx context.Context, method, rawURL, token, outcome string) {
	if e.audit == nil {
		return
	}
	sp, ok := audit.SpanFrom(ctx)
	if !ok {
		sp = audit.Span{ID: audit.NewSpanID(), Phase: "unknown"}
	}
	e.audit.Log(audit.Event{
		Phase: sp.Phase, Kind: "http", SpanID: sp.ID, ParentID: sp.ParentID,
		Target: rawURL, Summary: method + " " + token, Outcome: outcome,
		ReqsUsed: e.RequestsUsed(),
	})
}

func (e *Engine) do(ctx context.Context, acct *config.Account, req Request) (ev finding.Evidence, err error) {
	// A cancelled context must not consume budget: reserve() and the request come
	// below, so a cancelled run would otherwise burn a request per call (and that
	// spend persists across phases). Bail before any side effect, so no budget is
	// reserved and no http event is logged.
	if cerr := ctx.Err(); cerr != nil {
		return finding.Evidence{}, cerr
	}
	method := strings.ToUpper(req.Method)
	if method == "" {
		method = http.MethodGet
	}
	token, outcome := "error", "error"
	defer func() {
		switch {
		case errors.Is(err, ErrBlocked), errors.Is(err, ErrBudget):
			token, outcome = "blocked", "blocked"
		case ev.Response.Status != 0:
			token, outcome = strconv.Itoa(ev.Response.Status), "ok"
		}
		e.logHTTP(ctx, method, req.URL, token, outcome)
	}()
	if d := e.pol.Check(method, req.URL); !d.Allowed {
		if strings.Contains(d.Reason, "out of scope") {
			e.blockedScope.Add(1)
		} else {
			e.blockedOther.Add(1)
		}
		return finding.Evidence{}, fmt.Errorf("%w: %s", ErrBlocked, d.Reason)
	}
	hr, err := http.NewRequestWithContext(ctx, method, req.URL, strings.NewReader(req.Body))
	if err != nil {
		return finding.Evidence{}, err
	}
	for k, v := range req.Headers {
		hr.Header.Set(k, v)
	}
	if acct != nil {
		if acct.BearerToken != "" {
			hr.Header.Set("Authorization", "Bearer "+acct.BearerToken)
		}
		for n, v := range acct.Cookies {
			hr.AddCookie(&http.Cookie{Name: n, Value: v})
		}
	}
	if !e.reserve() {
		return finding.Evidence{}, ErrBudget
	}

	ev = finding.Evidence{Request: finding.CapturedRequest{
		Method: method, URL: req.URL, Headers: flatten(hr.Header), Body: req.Body,
	}}
	resp, err := e.client.Do(hr)
	if err != nil {
		return ev, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return ev, err
	}
	ev.Response = finding.CapturedResponse{Status: resp.StatusCode, Headers: flatten(resp.Header), Body: string(body)}
	if final := resp.Request.URL.String(); final != req.URL {
		ev.Note = finalURLNotePrefix + final
	}
	if looksLikeAuthFailure(resp) {
		return ev, ErrAuthFailed
	}
	return ev, nil
}

// finalURLNotePrefix labels the post-redirect URL recorded in an evidence Note
// when the request was redirected. FinalURL is its only reader.
const finalURLNotePrefix = "final URL after redirects: "

// FinalURL returns the post-redirect URL the engine recorded in ev.Note, or ""
// when the request was not redirected. A caller that must grade a transport-level
// property (HSTS, cookie Secure) on the scheme the browser actually ended on reads
// it here instead of re-parsing the note format.
func FinalURL(ev finding.Evidence) string {
	if i := strings.Index(ev.Note, finalURLNotePrefix); i >= 0 {
		return strings.TrimSpace(ev.Note[i+len(finalURLNotePrefix):])
	}
	return ""
}

func flatten(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		// Set-Cookie is the one header where a comma join is lossy: a cookie's
		// Expires date and its value can both contain commas, so comma-joining
		// several Set-Cookie lines makes the cookie boundaries un-recoverable.
		// Join on newline (which never appears unescaped in a header value) so a
		// parser can split cookies unambiguously.
		sep := ", "
		if k == "Set-Cookie" {
			sep = "\n"
		}
		out[k] = strings.Join(v, sep)
	}
	return out
}

func looksLikeAuthFailure(resp *http.Response) bool {
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return true
	}
	if isLoginPath(resp.Request.URL.Path) { // followed redirect landed on login
		return true
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if u, err := url.Parse(resp.Header.Get("Location")); err == nil && isLoginPath(u.Path) {
			return true
		}
	}
	return false
}

func isLoginPath(p string) bool {
	p = strings.ToLower(p)
	for _, m := range []string{"/login", "/signin", "/sign-in"} {
		if strings.Contains(p, m) {
			return true
		}
	}
	return false
}
