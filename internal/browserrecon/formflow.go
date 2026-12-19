package browserrecon

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// FormFlowField is one field to fill on a generic form flow. Selector is a CSS
// selector addressing the input; an empty Selector is resolved by a role
// heuristic (currently an email-input finder, for a password-reset email field).
// Value is the text to type into it.
type FormFlowField struct {
	Selector, Value string
}

// FormFlowSpec describes a configured form submit to drive and capture. URL is
// the page to load; Fields are the inputs to fill; SubmitSelector is the submit
// control (empty => the form's submit is located heuristically); MarkerValue is
// the value that must appear in the captured request body to identify the
// submit's request (for a reset flow it is the nonexistent email filled into the
// email field).
type FormFlowSpec struct {
	URL            string
	Fields         []FormFlowField
	SubmitSelector string
	MarkerValue    string
}

// formFlowCapturer is a page that can fill an arbitrary set of fields and submit
// programmatically with the login-capture buffer armed, returning the requests
// observed around the submit (the same one-shot capture the login path uses).
// It parallels SubmitForm + CapturedLoginRequest but without the login path's
// password and session requirements, so a reset form (email + submit only) can
// be driven. The returned bodies may carry a CSRF token or the filled value, so
// callers keep them local and never log them. A page that cannot capture (no CDP
// interceptor) does not implement it; CaptureFormRequest then degrades to nil.
type formFlowCapturer interface {
	CaptureFormFlow(ctx context.Context, fields []FormFlowField, submitSelector string) ([]capturedReq, error)
}

// CaptureFormRequest navigates to spec.URL, fills spec.Fields (an explicit
// selector wins; an empty selector is resolved by the email heuristic), submits
// the form programmatically with request capture armed, and returns the captured
// identity-bearing request (reusing LoginRequest; SubmittedUser = MarkerValue),
// so a later check can replay it (e.g. to test for missing password-reset
// rate-limiting). It parallels loginFlow but requires NO password field.
//
// The capture is BEST-EFFORT: the result is nil (NOT an error) when no request
// carrying MarkerValue was observed, or when the browser cannot capture (a page
// without the CDP interceptor). The returned LoginRequest.Body holds the filled
// value (and possibly a CSRF token); callers must keep it local and never log it.
//
// SAFETY: spec.URL is scope-checked BEFORE any navigation and the flow fails
// closed on an out-of-scope URL, exactly as loginFlow (Chrome's speculative
// pre-connect to a navigation target cannot be paused by the Fetch interceptor).
// The form action is re-checked before the submit, as SubmitForm does.
func CaptureFormRequest(ctx context.Context, b Browser, spec FormFlowSpec) (*LoginRequest, error) {
	// Reset callers discard the session, so wantSession=false skips the settled
	// read (up to 5×200ms on a live page) that only a passwordless baseline needs.
	req, _, _, err := captureFormRequestCore(ctx, b, spec, false)
	return req, err
}

// captureFormRequestWithSession is the CaptureFormRequest flow that also returns
// the form page's pre-verification baseline session and whether that read was
// reliable (ok=false when a live read never settled). A passwordless login flow
// uses the session to gate success on a real session change, and fails closed
// when the baseline is unreadable.
func captureFormRequestWithSession(ctx context.Context, b Browser, spec FormFlowSpec) (*LoginRequest, Session, bool, error) {
	return captureFormRequestCore(ctx, b, spec, true)
}

// captureFormRequestCore drives the form and captures the identity request. It
// reads and returns the page session (settled) ONLY when wantSession is set;
// otherwise it returns a zero session with ok=true, so reset callers pay nothing
// for a baseline they discard. On an error the session is unused by callers.
func captureFormRequestCore(ctx context.Context, b Browser, spec FormFlowSpec, wantSession bool) (*LoginRequest, Session, bool, error) {
	// Pre-navigation scope check: refuse an off-scope URL before ANY navigation
	// (KnownScopeLimitation preconnect residual), identical to loginFlow.
	if sg, ok := b.(ScopeGuard); ok && !sg.InScope(spec.URL) {
		return nil, Session{}, false, fmt.Errorf("browserrecon: form-flow url out of scope: %s", spec.URL)
	}
	var (
		page Page
		err  error
	)
	if lr, ok := b.(LiveRenderer); ok {
		lp, err := lr.RenderLive(ctx, spec.URL)
		if err != nil {
			return nil, Session{}, false, fmt.Errorf("browserrecon: load form page: %w", err)
		}
		defer lp.Close()
		page = lp
	} else if page, err = b.Render(ctx, spec.URL); err != nil {
		return nil, Session{}, false, fmt.Errorf("browserrecon: load form page: %w", err)
	}
	fp, ok := page.(FormPage)
	if !ok {
		return nil, Session{}, false, fmt.Errorf("browserrecon: form page is not drivable: %w", ErrUnsupported)
	}
	cap, ok := page.(formFlowCapturer)
	if !ok {
		// Best-effort: a page that cannot capture yields a nil request, never an
		// error, exactly like the login capture degrades.
		sess, sok := baselineSession(ctx, page, wantSession)
		return nil, sess, sok, nil
	}
	fields := fp.FormFields()
	resolved := make([]FormFlowField, 0, len(spec.Fields))
	for _, f := range spec.Fields {
		sel := f.Selector
		if sel == "" {
			ef := findEmailField(fields)
			if ef == nil {
				return nil, Session{}, false, errors.New("browserrecon: no email field found on form page (set an explicit field selector)")
			}
			sel = ef.Selector
		}
		resolved = append(resolved, FormFlowField{Selector: sel, Value: f.Value})
	}
	submitSel := spec.SubmitSelector
	if submitSel == "" {
		if sf := findSubmit(fields); sf != nil {
			submitSel = sf.Selector
		}
	}
	captured, err := cap.CaptureFormFlow(ctx, resolved, submitSel)
	if err != nil {
		return nil, Session{}, false, fmt.Errorf("browserrecon: submit form flow: %w", err)
	}
	// Pure selection: the non-GET request whose body carries the marker. A nil
	// result (no match) is returned as-is, never an error.
	sess, sok := baselineSession(ctx, page, wantSession)
	return selectLoginRequest(captured, spec.MarkerValue), sess, sok, nil
}

// baselineSession reads page's settled session when want is set (a passwordless
// baseline), else returns a zero session as reliable so reset callers skip the
// read entirely.
func baselineSession(ctx context.Context, page Page, want bool) (Session, bool) {
	if !want {
		return Session{}, true
	}
	return settledSession(ctx, page)
}

// findEmailField locates an email input for a reset-style flow: a field whose
// type is email, or whose name/id contains "email"/"e-mail". It is restricted to
// email so it never fills an unrelated text input, and it does NOT require (or
// look for) a password field. Returns nil when no email input is present.
func findEmailField(fields []FormField) *FormField {
	for i := range fields {
		if strings.EqualFold(fields[i].Type, "email") {
			return &fields[i]
		}
	}
	for i := range fields {
		switch strings.ToLower(fields[i].Type) {
		case "", "text", "email":
		default:
			continue
		}
		hay := strings.ToLower(fields[i].Name + " " + fields[i].ID)
		if strings.Contains(hay, "email") || strings.Contains(hay, "e-mail") {
			return &fields[i]
		}
	}
	return nil
}
