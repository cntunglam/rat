package browserrecon

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// FakePage is a canned Page for tests in any package.
type FakePage struct {
	Requests   []Request
	LinkList   []string
	ScriptList []ScriptBody
	Sess       Session

	// Login-form support (FormPage).
	Form           []FormField
	LoginSession   Session         // post-login Session returned by SubmitForm
	PreAuthSession Session         // pre-submit baseline returned as SubmitResult.PreAuth
	Submitted      *FormSubmission // if non-nil, receives the submission
	IndexLog       *[]int          // if non-nil, every SubmitFormByIndex index is appended

	// CapturedLogin overrides the canned login request returned by
	// CapturedLoginRequest (loginCapturer); when nil a deterministic default is
	// synthesised so downstream tests have input without a real browser.
	CapturedLogin *LoginRequest

	// Generalized form-flow capture (formFlowCapturer). FlowCapture, when
	// non-nil, is the exact set of requests CaptureFormFlow returns (so a test
	// can script a GET-only / no-marker "no match"); when nil a deterministic
	// canned POST carrying every filled field value is synthesised. FlowFields
	// and FlowSubmitSel, when non-nil, receive the resolved fields and submit
	// selector so a test can assert selector resolution.
	FlowCapture   []capturedReq
	FlowFields    *[]FormFlowField
	FlowSubmitSel *string
	// FlowCaptureURL, when non-empty, overrides the URL of the DEFAULT canned
	// capture (the synthesised POST) so a test can point the captured reset request
	// at an in-scope endpoint it controls while still letting the runtime-random
	// marker flow through the field values. It is ignored when FlowCapture is set.
	FlowCaptureURL string

	FormList []Form // forms on the page (Page.Forms)
}

func (p FakePage) Forms() []Form { return p.FormList }

func (p FakePage) InterceptedRequests() []Request { return p.Requests }
func (p FakePage) Links() []string                { return p.LinkList }
func (p FakePage) Scripts() []ScriptBody          { return p.ScriptList }
func (p FakePage) Session() Session               { return p.Sess }

// FakeBrowser returns canned pages keyed by URL and records every Render call.
type FakeBrowser struct {
	Pages map[string]FakePage

	mu              sync.Mutex
	Rendered        []string // URLs passed to Render, in call order (including misses)
	Injected        Session  // last Session passed to SetSession
	SetSessionCalls int      // number of SetSession calls (so a test can see the shared browser re-authenticated)

	// DOMXSSSinks scripts the fake DOM-XSS prober: a param mapped to true is an
	// UNESCAPED sink where an injected marker executes; any other param (false or
	// absent) is escaped/encoded and the marker never fires.
	DOMXSSSinks map[string]bool
	// DOMXSSProbes records every ProbeDOMXSS call, so a test can assert that NO
	// browser action was taken on a gate refusal (it stays empty).
	DOMXSSProbes []DOMXSSProbe

	// Aborted is the out-of-scope abort tally reported by AbortedOutOfScope, so a
	// test can assert the execute browser's aborts are surfaced into the state.
	Aborted int

	// FormValuesByIndex scripts ReadFormValues: the FormValues returned for a
	// document.forms index. An unscripted index is an error ("form not found").
	FormValuesByIndex map[int]FormValues

	// Secrets is the SecretSource the fake carries (SecretSourced), letting a
	// test supply a source to a passwordless login flow.
	Secrets SecretSource

	// InScopeFunc scripts the ScopeGuard: a nil func reports every URL in scope;
	// set it to report selected URLs out of scope.
	InScopeFunc func(string) bool
}

// SecretSource makes FakeBrowser a SecretSourced, returning the carried source.
func (f *FakeBrowser) SecretSource() SecretSource { return f.Secrets }

// InScope makes FakeBrowser a ScopeGuard. A nil InScopeFunc reports everything
// in scope.
func (f *FakeBrowser) InScope(rawURL string) bool {
	if f.InScopeFunc == nil {
		return true
	}
	return f.InScopeFunc(rawURL)
}

// ReadFormValues makes FakeBrowser a FormReader, returning the scripted values
// for index. It takes no action.
func (f *FakeBrowser) ReadFormValues(_ context.Context, _ string, index int) (FormValues, error) {
	fv, ok := f.FormValuesByIndex[index]
	if !ok {
		return FormValues{}, fmt.Errorf("fake browser: form %d not found", index)
	}
	return fv, nil
}

// AbortedOutOfScope reports the scripted out-of-scope abort tally, matching the
// rod browser's method so a FakeBrowser can stand in where the caller folds the
// browser's aborts into the engagement's OutOfScopeBlocked total.
func (f *FakeBrowser) AbortedOutOfScope() int { return f.Aborted }

// DOMXSSProbe records one ProbeDOMXSS call made against the fake browser.
type DOMXSSProbe struct {
	URL    string
	Param  string
	Marker string
}

// NewFakeBrowser builds a FakeBrowser serving the given pages.
func NewFakeBrowser(pages map[string]FakePage) *FakeBrowser {
	return &FakeBrowser{Pages: pages}
}

func (f *FakeBrowser) Render(_ context.Context, url string) (Page, error) {
	f.mu.Lock()
	f.Rendered = append(f.Rendered, url)
	f.mu.Unlock()
	p, ok := f.Pages[url]
	if !ok {
		return nil, fmt.Errorf("fake browser: no page for %q", url)
	}
	return p, nil
}

func (f *FakeBrowser) Close() error { return nil }

// FormFields, SubmitForm make FakePage a FormPage. Form describes the page's
// inputs; a submit returns LoginSession and, when Submitted is non-nil,
// records the submission there.
func (p FakePage) FormFields() []FormField { return p.Form }

func (p FakePage) SubmitForm(_ context.Context, sub FormSubmission) (SubmitResult, error) {
	if p.Submitted != nil {
		*p.Submitted = sub
	}
	return SubmitResult{Session: p.LoginSession, PreAuth: p.PreAuthSession}, nil
}

// CapturedLoginRequest makes FakePage a loginCapturer so LoginWithCapture
// returns a deterministic *LoginRequest without a real browser: CapturedLogin
// when set, otherwise a canned form-urlencoded login request carrying username.
// The body holds no real password (a placeholder), so it is safe for tests.
func (p FakePage) CapturedLoginRequest(username string) *LoginRequest {
	if p.CapturedLogin != nil {
		return p.CapturedLogin
	}
	return &LoginRequest{
		URL:         "https://app.example.test/api/login",
		Method:      "POST",
		ContentType: "application/x-www-form-urlencoded",
		Body:        "username=" + username + "&password=fake-captured",
		Headers:     map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		UserField:   "username",
		HasCSRF:     false,
	}
}

// CaptureFormFlow makes FakePage a formFlowCapturer so CaptureFormRequest drives
// a generic form (e.g. a password-reset email submit) without a real browser. It
// records the resolved fields/submit selector when asked, then returns
// FlowCapture verbatim when set, else a deterministic canned form-urlencoded
// POST carrying every filled field value (so selectLoginRequest finds the
// marker). The body holds only the test's filled values, so it is safe for tests.
func (p FakePage) CaptureFormFlow(_ context.Context, fields []FormFlowField, submitSelector string) ([]capturedReq, error) {
	if p.FlowFields != nil {
		*p.FlowFields = fields
	}
	if p.FlowSubmitSel != nil {
		*p.FlowSubmitSel = submitSelector
	}
	if p.FlowCapture != nil {
		return p.FlowCapture, nil
	}
	var b strings.Builder
	for i, f := range fields {
		if i > 0 {
			b.WriteByte('&')
		}
		fmt.Fprintf(&b, "f%d=%s", i, f.Value)
	}
	capURL := "https://app.example.test/api/reset"
	if p.FlowCaptureURL != "" {
		capURL = p.FlowCaptureURL
	}
	return []capturedReq{{
		Method:      "POST",
		URL:         capURL,
		ContentType: "application/x-www-form-urlencoded",
		Body:        b.String(),
		Headers:     map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
	}}, nil
}

// FlowCall records one CaptureFormFlow invocation against a FakeLivePage (the
// resolved fields and submit selector), so a test can assert the ordered steps
// of a multi-step flow and the values they carried.
type FlowCall struct {
	Fields         []FormFlowField
	SubmitSelector string
}

// FakeLivePage is a stateful fake LiveFormPage for the multi-step passwordless
// flows (otp) that hold ONE page open across both submits and the operator
// paste. It implements LiveFormPage, formFlowCapturer and a live Session() that
// walks three states: Pre before any submit, AfterRequest once a non-code
// CaptureFormFlow (the request step) has run, and Post once a call fills
// CodeFieldSelector (the code submit mints the credential). Modelling a cookie
// set by the request step lets a test exercise the baseline-after-step-1
// ordering. Every CaptureFormFlow call is appended to FlowCalls in order (with a
// copy of its fields), so a test can assert step 1 (email/password) then step 2
// (code) ran with the right selectors and that the code value reached step 2.
type FakeLivePage struct {
	Form []FormField
	// Pre is the session before any submit; AfterRequest after the request step;
	// Post after the code submit. An unset state is the zero session.
	Pre, AfterRequest, Post Session
	// CodeFieldSelector is the field selector whose fill flips Session() to Post.
	CodeFieldSelector string
	// CodeSubmitErr, when true, makes the code-submit CaptureFormFlow call fail
	// with an error that echoes the filled code value, so a test can prove the
	// caller scrubs the code out of the returned error.
	CodeSubmitErr bool

	FlowCalls []FlowCall
	Closed    bool
	// SettledCalls counts SettledSession calls, so a test can assert the flow
	// reads its baselines through the retry-hardened path.
	SettledCalls int
	// SettledUnreadable makes SettledSession report ok=false (a read that never
	// settled), so a test can drive the fail-closed baseline path.
	SettledUnreadable bool

	requestSubmitted bool
	codeSubmitted    bool
}

func (p *FakeLivePage) InterceptedRequests() []Request { return nil }
func (p *FakeLivePage) Links() []string                { return nil }
func (p *FakeLivePage) Scripts() []ScriptBody          { return nil }
func (p *FakeLivePage) Forms() []Form                  { return nil }
func (p *FakeLivePage) FormFields() []FormField        { return p.Form }

// Session reports the live session for the current state: Post once the code has
// been submitted, else AfterRequest once the request step has run, else Pre.
func (p *FakeLivePage) Session() Session {
	switch {
	case p.codeSubmitted:
		return p.Post
	case p.requestSubmitted:
		return p.AfterRequest
	default:
		return p.Pre
	}
}

// SettledSession makes FakeLivePage a settledSessioner (the interface the live
// flows read baselines through); the fake needs no retry, so it records the call
// and returns the current Session() with ok=true, or ok=false when
// SettledUnreadable is set (to drive the fail-closed baseline path).
func (p *FakeLivePage) SettledSession(context.Context) (Session, bool) {
	p.SettledCalls++
	return p.Session(), !p.SettledUnreadable
}

// SubmitForm is unused by the otp flow (which drives CaptureFormFlow); it errors
// so a misrouted caller fails loudly rather than silently.
func (p *FakeLivePage) SubmitForm(context.Context, FormSubmission) (SubmitResult, error) {
	return SubmitResult{}, fmt.Errorf("fake live page: SubmitForm is not used by the otp flow")
}

// Close records that the page was closed, so a test can assert the page stayed
// open across the operator paste and was closed on return.
func (p *FakeLivePage) Close() error {
	p.Closed = true
	return nil
}

// CaptureFormFlow records the call, flips Session() to Post once CodeFieldSelector
// is filled, and returns a canned form-urlencoded POST carrying every filled
// value. With CodeSubmitErr set, the code-submit call instead fails with an error
// embedding the code value, so a test can assert that value is scrubbed.
func (p *FakeLivePage) CaptureFormFlow(_ context.Context, fields []FormFlowField, submitSelector string) ([]capturedReq, error) {
	rec := make([]FormFlowField, len(fields))
	copy(rec, fields)
	p.FlowCalls = append(p.FlowCalls, FlowCall{Fields: rec, SubmitSelector: submitSelector})

	var codeValue string
	codeThisCall := false
	for _, f := range fields {
		if p.CodeFieldSelector != "" && f.Selector == p.CodeFieldSelector {
			codeThisCall = true
			codeValue = f.Value
		}
	}
	if codeThisCall && p.CodeSubmitErr {
		return nil, fmt.Errorf("fake live page: code submit failed for value %q", codeValue)
	}
	if codeThisCall {
		p.codeSubmitted = true
	} else {
		p.requestSubmitted = true
	}

	var b strings.Builder
	for i, f := range fields {
		if i > 0 {
			b.WriteByte('&')
		}
		fmt.Fprintf(&b, "f%d=%s", i, f.Value)
	}
	return []capturedReq{{
		Method:      "POST",
		URL:         "https://app.example.test/api/otp",
		ContentType: "application/x-www-form-urlencoded",
		Body:        b.String(),
		Headers:     map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
	}}, nil
}

// FakeLiveBrowser is a FakeBrowser that also implements LiveRenderer, returning
// LivePage for every RenderLive call and recording the URLs. It makes the
// multi-step passwordless flows (otp), which require a live page held open
// across the operator paste, testable. The embedded FakeBrowser still carries
// the SecretSource, ScopeGuard and SessionInjector behaviours.
type FakeLiveBrowser struct {
	*FakeBrowser
	LivePage     *FakeLivePage
	LiveRendered []string
	// LiveErr, when set, makes RenderLive fail instead of returning LivePage.
	LiveErr error
}

// RenderLive makes FakeLiveBrowser a LiveRenderer. It records url and returns the
// configured LivePage (or LiveErr); a nil LivePage is reported as an error rather
// than returned, so a caller never dereferences a nil live page.
func (f *FakeLiveBrowser) RenderLive(_ context.Context, url string) (LiveFormPage, error) {
	f.LiveRendered = append(f.LiveRendered, url)
	if f.LiveErr != nil {
		return nil, f.LiveErr
	}
	if f.LivePage == nil {
		return nil, fmt.Errorf("fake live browser: no live page configured for %q", url)
	}
	return f.LivePage, nil
}

// SetSession makes FakeBrowser a SessionInjector; the value is kept in Injected.
func (f *FakeBrowser) SetSession(s Session) error {
	f.mu.Lock()
	f.Injected = s
	f.SetSessionCalls++
	f.mu.Unlock()
	return nil
}

// ProbeDOMXSS makes FakeBrowser a DOMXSSProber: it records the probe and reports
// the marker as executed only for a param scripted as an unescaped sink in
// DOMXSSSinks. It takes no real action — it is a scripted stand-in for a live
// browser's sink observation.
func (f *FakeBrowser) ProbeDOMXSS(_ context.Context, injectedURL, param, marker string) (DOMXSSObservation, error) {
	f.mu.Lock()
	f.DOMXSSProbes = append(f.DOMXSSProbes, DOMXSSProbe{URL: injectedURL, Param: param, Marker: marker})
	f.mu.Unlock()
	if f.DOMXSSSinks[param] {
		return DOMXSSObservation{Executed: true, Sink: "img-onerror", FinalURL: injectedURL}, nil
	}
	return DOMXSSObservation{Executed: false}, nil
}

// SubmitFormByIndex makes FakePage an IndexSubmitter, recording the index. Like
// the real driver it refuses a non-GET form.
func (p FakePage) SubmitFormByIndex(_ context.Context, index int) error {
	for _, f := range p.FormList {
		if f.Index == index && formMethod(f) != "GET" {
			return fmt.Errorf("fake: refusing to submit non-GET form %d", index)
		}
	}
	if p.IndexLog != nil {
		*p.IndexLog = append(*p.IndexLog, index)
	}
	return nil
}
