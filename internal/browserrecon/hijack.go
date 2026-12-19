package browserrecon

import (
	"fmt"
	"strings"
	"sync"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"

	"github.com/cntunglam/rat/internal/policy"
)

// KnownScopeLimitation describes the residual scope risk the CDP-Fetch
// interceptor cannot close, for the operator-facing warning. The browser-recon
// pass ships OPT-IN and accepts this residual with an explicit warning (no
// forward proxy and no host-resolver egress lock). It is printed prominently
// whenever the browser pass is enabled.
//
// What IS gated: every HTTP(S) request the page makes — document, script, XHR,
// fetch, image/media/font/stylesheet, and redirect hops (each hop re-pauses) —
// plus CONNECT, because these surface as CDP Fetch.requestPaused and are
// aborted when out of scope. What is NOT gated: WebSocket (ws/wss) handshakes
// and <link rel=preconnect>/dns-prefetch, which open a connection with no
// Fetch.requestPaused event, and which no Chrome flag disables. A rendered
// in-scope page could therefore open one of those to an out-of-scope host.
const KnownScopeLimitation = "browser-recon gates all HTTP/fetch/XHR/redirect traffic via CDP Fetch, but CANNOT gate WebSocket (ws/wss) handshakes or <link rel=preconnect>/dns-prefetch: these open a connection with no interceptable request and have no disabling Chrome flag. A rendered in-scope page could open one to an out-of-scope host. Ensure the engagement authorization covers this, or disable browser_recon."

// Fixed deny reasons the interceptor controls (never contain target-supplied
// text), so aborts can be classified for the tally without substring-matching
// reasons that embed the request URL.
const (
	reasonBudgetExhausted = "request budget exhausted"
	reasonNoBudget        = "no request budget configured (fail closed)"
	reasonNoPolicy        = "no policy engine configured (fail closed)"
	reasonUnparsableURL   = "unparsable request URL (fail closed)"
	// reasonSubresourceBudgetExhausted is the deny reason for a passive
	// decoration request once this browser's decoration ceiling is spent. It is a
	// distinct constant so the tally can tell "the engagement budget is gone"
	// (every later check starves) from "this page stopped loading decorations"
	// (harmless).
	reasonSubresourceBudgetExhausted = "passive subresource budget exhausted"
)

// BudgetCounter is the per-engagement request budget every allowed browser
// request is charged against, whatever its resource type or method.
// TakeRequest atomically claims one unit and returns false once the budget is
// exhausted. httpengine.Engine satisfies it, so browser-initiated requests count
// against the SAME budget as HTTP requests and the engagement's max_requests cap
// holds across browser instances and phases.
type BudgetCounter interface {
	TakeRequest() bool
}

// passiveResourceTypes are the decoration resources a page fetches in order to
// render itself. They carry no application surface, so they are additionally
// bounded by a per-browser ceiling (see subresourceBudget). Everything outside
// this allowlist — documents, XHR/fetch, scripts, pings (navigator.sendBeacon
// and <a ping> POSTs), preflights, prefetches, manifests, CSP violation reports,
// WebSockets, event sources, and any type this Chrome build does not name — is
// application traffic. Keys are lowercase (Request.ResourceType comes from CDP
// as "Image"/"Font"/...).
var passiveResourceTypes = map[string]bool{
	strings.ToLower(string(proto.NetworkResourceTypeImage)):      true,
	strings.ToLower(string(proto.NetworkResourceTypeFont)):       true,
	strings.ToLower(string(proto.NetworkResourceTypeStylesheet)): true,
	strings.ToLower(string(proto.NetworkResourceTypeMedia)):      true,
	strings.ToLower(string(proto.NetworkResourceTypeTextTrack)):  true,
}

// isPassiveSubresource reports whether req is a decoration subresource: an
// allowlisted resource type requested with GET. The method check matters — a
// state-changing request is never a decoration, whatever type Chrome labels it
// with — and the allowlist is explicit, so an unrecognised type is application
// traffic.
func isPassiveSubresource(req Request) bool {
	if !strings.EqualFold(strings.TrimSpace(req.Method), "GET") {
		return false
	}
	return passiveResourceTypes[strings.ToLower(strings.TrimSpace(req.ResourceType))]
}

// Decoration-ceiling sizing: the smaller of maxSubresourceRequests and
// max_requests/subresourceBudgetDivisor (25%), so decorations can never take more
// than a quarter of the engagement budget away from the checks that need it.
const (
	maxSubresourceRequests   = 500
	subresourceBudgetDivisor = 4
)

// subresourceBudgetSize returns the decoration ceiling for an engagement budget
// of maxRequests units. A counter that does not report its maximum gets the cap:
// the ceiling only ever narrows what the engagement budget already allows.
func subresourceBudgetSize(maxRequests int) int {
	if maxRequests <= 0 {
		return maxSubresourceRequests
	}
	if n := maxRequests / subresourceBudgetDivisor; n < maxSubresourceRequests {
		return n
	}
	return maxSubresourceRequests
}

// subresourceBudget is one browser's ceiling on passive decoration requests (see
// isPassiveSubresource). Decorations are charged to the engagement budget like
// every other request, so the global cap holds across browser instances and
// phases; the ceiling exists because a single asset-heavy page can issue hundreds
// of decorations and they are worth less to the engagement than a document or an
// XHR. Every request is charged: a repeat of an already-seen URL costs a unit
// like any other, so a page cannot loop a decoration fetch for free. A nil
// *subresourceBudget denies (fail closed), as a nil BudgetCounter does.
type subresourceBudget struct {
	mu        sync.Mutex
	remaining int
	// uniqueURLs holds the distinct decoration URLs seen. It is an accounting
	// statistic only (uniqueSubresourceURLs); it never makes a repeat free.
	uniqueURLs map[string]bool
}

func newSubresourceBudget(size int) *subresourceBudget {
	if size < 0 {
		size = 0
	}
	return &subresourceBudget{remaining: size, uniqueURLs: map[string]bool{}}
}

// newSubresourceBudgetFor sizes a browser's decoration ceiling from the
// engagement budget's maximum when it reports one (httpengine.Engine does).
func newSubresourceBudgetFor(budget BudgetCounter) *subresourceBudget {
	maxReqs := 0
	if reporter, ok := budget.(interface{ MaxRequests() int }); ok {
		maxReqs = reporter.MaxRequests()
	}
	return newSubresourceBudget(subresourceBudgetSize(maxReqs))
}

// take claims one decoration unit for rawURL and returns false once the ceiling
// is spent. Repeats are charged; only the distinct-URL count is deduped.
func (s *subresourceBudget) take(rawURL string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uniqueURLs[rawURL] = true
	if s.remaining <= 0 {
		return false
	}
	s.remaining--
	return true
}

// uniqueSubresourceURLs reports how many distinct decoration URLs this browser
// was asked for.
func (s *subresourceBudget) uniqueSubresourceURLs() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.uniqueURLs)
}

// gateDecision is the pure, unit-testable interception decision for one
// browser-initiated request. It denies — and never charges any budget — when the
// request is out of scope or hits a blocked path. Every allowed request charges
// one unit of the shared engagement budget, whatever its type or method, so the
// engagement's max_requests cap bounds browser traffic too; a passive decoration
// GET must additionally fit under this browser's decoration ceiling (see
// subresourceBudget). reason is recorded for the abort tally.
//
// SAFETY — ordering: scope/blocked_paths are checked FIRST so an aborted (never
// sent) request does not consume engagement budget. The decoration ceiling is
// claimed before the engagement budget so a request the ceiling denies does not
// spend a scarce shared unit; a ceiling unit spent on a request the exhausted
// engagement budget then denies is harmless.
//
// SCOPE, not full policy.Check: the gate uses policy.CheckScope (host-in-scope +
// blocked_paths), NOT the read-only/method rule. Page-initiated requests —
// including the app's own POSTs — are observed, not attacked; login/mutation
// submits are controlled elsewhere. A nil policy or nil budget fails closed.
func gateDecision(pol *policy.Engine, budget BudgetCounter, sub *subresourceBudget, req Request) (allow bool, reason string) {
	if pol == nil {
		return false, reasonNoPolicy
	}
	if d := pol.CheckScope(req.URL); !d.Allowed {
		return false, d.Reason
	}
	if budget == nil {
		return false, reasonNoBudget
	}
	if isPassiveSubresource(req) && !sub.take(req.URL) {
		return false, reasonSubresourceBudgetExhausted
	}
	if !budget.TakeRequest() {
		return false, reasonBudgetExhausted
	}
	return true, "allowed: in scope and within budget"
}

// installHijack wires a browser-level request interceptor BEFORE any page is
// created, so every request from every target (pages, subframes, and any target
// that still slips through the lockdown) is gated. It fails closed: if the
// Fetch domain cannot be enabled, no browser is returned and nothing renders
// ungated.
//
// Coverage: CDP Fetch pauses every HTTP(S) request (document, script, XHR,
// fetch, media, and each redirect hop) and CONNECT, which this handler aborts
// when out of scope. It does NOT pause WebSocket handshakes or preconnect/
// dns-prefetch — those have no interceptable request and no disabling Chrome
// flag. That residual is accepted under the opt-in browser-recon decision and
// surfaced to the operator via KnownScopeLimitation; see that doc.
func (r *rodBrowser) installHijack() error {
	router := r.browser.HijackRequests()
	// "*" with an empty resource type matches every request of every type.
	// Add returns the Fetch.enable error that HijackRequests() itself swallows;
	// a failure here would let requests flow UNGATED, so we propagate it.
	if err := router.Add("*", "", r.handleHijack); err != nil {
		return fmt.Errorf("browserrecon: install request interceptor: %w", err)
	}
	go router.Run()
	r.router = router
	return nil
}

// handleHijack gates a single intercepted request. Exactly one of
// ContinueRequest (allow) or Response.Fail (deny) is set on every path; falling
// through would fulfil a fake empty 200.
func (r *rodBrowser) handleHijack(h *rod.Hijack) {
	// rod's URL() re-parses the raw URL and returns nil on failure; a nil deref
	// here would panic an unrecovered rod goroutine and crash the process. A URL
	// Chrome itself could not parse is denied, fail-closed.
	u := h.Request.URL()
	if u == nil {
		r.tallyAbort(reasonUnparsableURL)
		h.Response.Fail(proto.NetworkErrorReasonAborted)
		return
	}
	req := Request{
		Method:       h.Request.Method(),
		URL:          u.String(),
		ResourceType: string(h.Request.Type()),
	}
	allow, reason := gateDecision(r.pol, r.budget, r.subresources, req)
	if !allow {
		r.tallyAbort(reason)
		// Abort the request: nothing leaves the browser for this URL.
		h.Response.Fail(proto.NetworkErrorReasonAborted)
		return
	}
	r.record(req)
	r.maybeCapture(h, req)
	h.ContinueRequest(r.continueWithAuth(h))
}

// maybeCapture records an allowed, non-GET request into the login-capture buffer
// when capture is armed (around a login submit). It reads the request's body and
// headers via CDP — the body holds the submitted credentials, so the captured
// data is kept on rodBrowser and never logged. GETs are skipped: a credential
// submit is never a GET, and this keeps page-load noise out of the buffer. This
// is separate from record(): the normal discover-pass collector is untouched.
func (r *rodBrowser) maybeCapture(h *rod.Hijack, req Request) {
	if strings.EqualFold(req.Method, "GET") {
		return
	}
	r.mu.Lock()
	armed := r.capturing && r.capturedReqs != nil
	r.mu.Unlock()
	if !armed {
		return
	}
	headers := map[string]string{}
	var ct string
	// Do not use HijackRequest.Header(): a missing key yields a zero gson value
	// whose String() is not "".
	for name, v := range h.Request.Headers() {
		hv := v.String()
		headers[name] = hv
		if strings.EqualFold(name, "Content-Type") {
			ct = hv
		}
	}
	cr := capturedReq{
		Method:      req.Method,
		URL:         req.URL,
		ContentType: ct,
		Body:        h.Request.Body(),
		Headers:     headers,
	}
	r.mu.Lock()
	if r.capturing && r.capturedReqs != nil {
		*r.capturedReqs = append(*r.capturedReqs, cr)
	}
	r.mu.Unlock()
}

// armLoginCapture starts a fresh one-shot capture buffer. It must be paired with
// disarmLoginCapture and armed only around a single login submit.
func (r *rodBrowser) armLoginCapture() {
	buf := make([]capturedReq, 0, 4)
	r.mu.Lock()
	r.capturedReqs = &buf
	r.capturing = true
	r.mu.Unlock()
}

// disarmLoginCapture stops capture and returns the requests observed while it was
// armed (nil if it was never armed). The returned bodies hold credentials.
func (r *rodBrowser) disarmLoginCapture() []capturedReq {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.capturing = false
	buf := r.capturedReqs
	r.capturedReqs = nil
	if buf == nil {
		return nil
	}
	return *buf
}

// continueWithAuth builds the continue params for an ALLOWED (in-scope,
// in-budget) request. When an injected bearer token is configured it is added
// as Authorization here, in the gate's allow path, and never as a page-global
// extra header, which would also ride the WebSocket/preconnect connections the
// gate cannot pause. A request that already carries Authorization is left
// alone. CDP replaces the whole header set when Headers is given, so the
// original headers are carried over.
func (r *rodBrowser) continueWithAuth(h *rod.Hijack) *proto.FetchContinueRequest {
	cq := &proto.FetchContinueRequest{}
	r.mu.Lock()
	tok := r.bearer
	r.mu.Unlock()
	if tok == "" {
		return cq
	}
	// Do not use HijackRequest.Header(): a missing key yields a zero gson value
	// whose String() is not "".
	for name, v := range h.Request.Headers() {
		if strings.EqualFold(name, "Authorization") {
			return cq
		}
		cq.Headers = append(cq.Headers, &proto.FetchHeaderEntry{Name: name, Value: v.String()})
	}
	cq.Headers = append(cq.Headers, &proto.FetchHeaderEntry{Name: "Authorization", Value: "Bearer " + tok})
	return cq
}

// tallyAbort classifies an abort by reason. Budget/misconfig reasons are matched
// by exact constant (they carry no target text), the engagement budget and the
// decoration ceiling both counting as budget aborts. Scope and blocked-path
// reasons come from policy and embed the request URL, so an out-of-scope URL whose
// path contains the word "budget" is NOT miscounted as a budget abort. "out of
// scope" is checked before "blocked path" (an out-of-scope host always wins in
// policy).
func (r *rodBrowser) tallyAbort(reason string) {
	switch {
	case reason == reasonBudgetExhausted || reason == reasonNoBudget || reason == reasonSubresourceBudgetExhausted:
		r.abortedBudget.Add(1)
	case strings.Contains(reason, "out of scope"):
		r.abortedScope.Add(1)
	case strings.Contains(reason, "blocked path"):
		r.abortedBlocked.Add(1)
	default:
		// no-policy / unparsable-URL fail-closed aborts: count as scope, the
		// most alarming bucket, so they surface on a run.
		r.abortedScope.Add(1)
	}
}

// record appends an allowed request to the active render's collector, if any.
func (r *rodBrowser) record(req Request) {
	r.mu.Lock()
	if r.collector != nil {
		*r.collector = append(*r.collector, req)
	}
	r.mu.Unlock()
}

// AbortedOutOfScope reports how many browser requests the interceptor aborted
// because the target host was out of scope. This should be zero on a clean run;
// a non-zero count is a near-miss worth surfacing (a page reached for an
// off-scope resource and the gate stopped it).
func (r *rodBrowser) AbortedOutOfScope() int { return int(r.abortedScope.Load()) }

// AbortedBlockedPath reports requests aborted for hitting a blocked path.
func (r *rodBrowser) AbortedBlockedPath() int { return int(r.abortedBlocked.Load()) }

// AbortedBudget reports requests aborted because a budget was exhausted: the
// shared engagement budget, or this browser's ceiling on passive decorations
// (image/font/stylesheet/media/texttrack GETs).
func (r *rodBrowser) AbortedBudget() int { return int(r.abortedBudget.Load()) }
