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
