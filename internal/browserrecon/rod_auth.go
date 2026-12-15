package browserrecon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/proto"
)

// requestSubmitJS submits the element's form programmatically (requestSubmit)
// rather than with a synthetic mouse click: a real pointer event lets Chrome's
// navigation predictor open a speculative preconnect to the form action, a
// connection the Fetch gate cannot pause. It falls back to a click only when the
// form lacks requestSubmit. Shared by the login submit (SubmitForm) and the
// generalized form-flow submit (CaptureFormFlow) so both keep the same
// preconnect-safe behavior.
const requestSubmitJS = `() => { if (this.form && this.form.requestSubmit) { this.form.requestSubmit(this.type === 'submit' ? this : undefined); } else { this.click(); } }`

// formFieldsJS lists the page's inputs and buttons with a selector for each.
const formFieldsJS = `() => {
	const sel = (el) => {
		if (el.id) return '#' + CSS.escape(el.id);
		const tag = el.tagName.toLowerCase();
		if (el.getAttribute('name')) {
			const s = tag + '[name="' + CSS.escape(el.getAttribute('name')) + '"]';
			if (document.querySelectorAll(s).length === 1) return s;
		}
		const parts = [];
		for (let e = el; e && e.nodeType === 1 && e !== document.documentElement; e = e.parentElement) {
			let i = 1;
			for (let s = e.previousElementSibling; s; s = s.previousElementSibling) if (s.tagName === e.tagName) i++;
			parts.unshift(e.tagName.toLowerCase() + ':nth-of-type(' + i + ')');
		}
		return 'html > ' + parts.join(' > ');
	};
	return Array.from(document.querySelectorAll('input, button')).map(el => ({
		selector: sel(el), name: el.getAttribute('name') || '', id: el.id || '',
		type: (el.getAttribute('type') || (el.tagName === 'BUTTON' ? 'submit' : 'text')).toLowerCase(),
		placeholder: el.getAttribute('placeholder') || '', autocomplete: el.getAttribute('autocomplete') || ''
	}));
}`

// storageJS reads local and session storage. Cookies are read via CDP, never
// document.cookie, so HttpOnly session cookies are captured.
const storageJS = `() => ({
	local: Object.fromEntries(Object.keys(localStorage).map(k => [k, localStorage.getItem(k)])),
	session: Object.fromEntries(Object.keys(sessionStorage).map(k => [k, sessionStorage.getItem(k)])),
	hasPassword: !!document.querySelector('input[type=password]')
})`

// livePage is an open, gated page that can be driven. It holds the browser's
// render lock until Close so the interceptor attributes traffic to it alone.
type livePage struct {
	r      *rodBrowser
	page   *rod.Page
	url    string
	closed bool
	// captured holds the requests observed around the last SubmitForm; its
	// bodies may carry credentials, so it is kept local and never logged.
	captured []capturedReq
}

// CapturedLoginRequest returns the credential-bearing request observed during
// the most recent SubmitForm whose body carried username, or nil when none was
// seen (degrade safely: a nil capture is never an error). It makes livePage a
// loginCapturer so LoginWithCapture can retrieve the real browser's capture.
func (p *livePage) CapturedLoginRequest(username string) *LoginRequest {
	return selectLoginRequest(p.captured, username)
}

// RenderLive opens url in a gated page (same setup as Render, via
// newGatedPage) and keeps it open for driving. The caller MUST Close it; it
// holds the render lock, so Render/RenderLive must not be called on the same
// browser meanwhile.
func (r *rodBrowser) RenderLive(ctx context.Context, url string) (LiveFormPage, error) {
	// Defense in depth: refuse an off-scope navigation target BEFORE opening the
	// page (see Render). Chrome's speculative pre-connect to a navigation target
	// cannot be paused by the Fetch interceptor, so a login URL out of scope must
	// never be navigated to. Login also pre-checks via ScopeGuard.
	if d := r.pol.CheckScope(url); !d.Allowed {
		r.abortedScope.Add(1)
		return nil, fmt.Errorf("browserrecon: refusing to open out-of-scope login target (%s)", d.Reason)
	}
	r.renderMu.Lock()
	// Each live login starts from a clean identity: the browser shares one
	// cookie jar, so without this a login for account B would carry (and
	// capture) account A's cookies and bearer.
	if err := r.resetIdentity(); err != nil {
		r.renderMu.Unlock()
		return nil, err
	}
	page, err := r.newGatedPage(ctx)
	if err != nil {
		r.renderMu.Unlock()
		return nil, err
	}
	if err := page.Navigate(url); err != nil {
		_ = page.Close()
		r.renderMu.Unlock()
		return nil, err
	}
	if err := page.WaitLoad(); err != nil {
		_ = page.Close()
		r.renderMu.Unlock()
		return nil, err
	}
	return &livePage{r: r, page: page, url: url}, nil
}

// resetIdentity clears the browser-wide cookie jar and the injected bearer so
// the next login/injection starts with no prior account's credentials. It fails
// closed: if the jar cannot be cleared the caller must not proceed.
func (r *rodBrowser) resetIdentity() error {
	if err := r.browser.SetCookies(nil); err != nil { // nil => Storage.clearCookies
		return fmt.Errorf("browserrecon: clear cookies: %w", err)
	}
	r.mu.Lock()
	r.bearer = ""
	r.mu.Unlock()
	return nil
}

func (p *livePage) Close() error {
	if p.closed {
		return nil
	}
	p.closed = true
	err := p.page.Close()
	p.r.renderMu.Unlock()
	return err
}

func (p *livePage) InterceptedRequests() []Request { return nil }
func (p *livePage) Links() []string                { return nil }
func (p *livePage) Scripts() []ScriptBody          { return nil }
func (p *livePage) Session() Session               { s, _, _ := p.capture(); return s }

// SettledSession reads the session, retrying briefly while the read is
// unreliable (capture reports !ok on a mid-navigation Eval failure, which still
// returns cookies but EMPTY LocalStorage/BearerToken): it returns the first
// reliable capture with ok=true, else the last read with ok=false. The
// passwordless flows read their pre/post baselines through it so a transiently-
// unreadable storage cannot make a real login look like no session change (and a
// baseline that never settles fails closed). ctx bounds the wait (it returns
// early on cancellation). The one-shot Session() is left unchanged.
func (p *livePage) SettledSession(ctx context.Context) (Session, bool) {
	return settleCapture(ctx, func() (Session, bool) {
		s, _, ok := p.capture()
		return s, ok
	})
}

// settleCapture retries capture up to 5×200ms while a read is unreliable
// (ok==false): it returns the first reliable read, else the last read with
// ok=false. ctx bounds the wait (it returns early on cancellation). It is the
// pure retry seam behind livePage.SettledSession, split out so the loop is
// unit-testable without a live browser.
func settleCapture(ctx context.Context, capture func() (Session, bool)) (Session, bool) {
	var sess Session
	for i := 0; i < 5; i++ {
		s, ok := capture()
		sess = s
		if ok {
			return sess, true
		}
		if i == 4 {
			break
		}
		select {
		case <-ctx.Done():
			return sess, false
		case <-time.After(200 * time.Millisecond):
		}
	}
	return sess, false
}

func (p *livePage) FormFields() []FormField {
	res, err := p.page.Eval(formFieldsJS)
	if err != nil {
		return nil
	}
	var out []FormField
	for _, f := range res.Value.Arr() {
		out = append(out, FormField{
			Selector: f.Get("selector").Str(), Name: f.Get("name").Str(), ID: f.Get("id").Str(),
			Type: f.Get("type").Str(), Placeholder: f.Get("placeholder").Str(),
			Autocomplete: f.Get("autocomplete").Str(),
		})
	}
	return out
}

// SubmitForm fills and submits the form, waits for the network to settle and
// returns the captured session. A page that still shows a password field, or
// that ended on a browser error page, is reported as a failed login.
func (p *livePage) SubmitForm(ctx context.Context, sub FormSubmission) (SubmitResult, error) {
	pg := p.page.Context(ctx).Timeout(30 * time.Second)
	user, err := pg.Element(sub.UserSelector)
	if err != nil {
		return SubmitResult{}, fmt.Errorf("username field %q: %w", sub.UserSelector, err)
	}
	pass, err := pg.Element(sub.PassSelector)
	if err != nil {
		return SubmitResult{}, fmt.Errorf("password field %q: %w", sub.PassSelector, err)
	}
	// Baseline BEFORE submit so pre-login anonymous/CSRF cookies are not
	// mistaken for a session; this snapshot is also returned as PreAuth so a
	// later check can compare the pre- and post-authentication session.
	before, _, _ := p.capture()
	if err := user.Input(sub.UserValue); err != nil {
		return SubmitResult{}, fmt.Errorf("fill username: %w", err)
	}
	if err := pass.Input(sub.PassValue); err != nil {
		return SubmitResult{}, fmt.Errorf("fill password: %w", err)
	}
	// Pre-submit scope check on the form's real target. The Fetch gate aborts
	// an off-scope POST, but Chrome opens a speculative connection to a
	// navigation target BEFORE the request is interceptable (measured: 2
	// connections reach an off-scope listener). Refuse to submit at all instead.
	if err := p.checkFormAction(pg, pass, sub.SubmitSelector); err != nil {
		return SubmitResult{}, err
	}
	wait := pg.WaitRequestIdle(500*time.Millisecond, nil, nil, nil)
	// Arm login-request capture ONLY around the submit->settle window so the
	// credential POST is recorded while page-load traffic is not. Always
	// disarmed; the capture is read best-effort via CapturedLoginRequest and is
	// discarded when nobody asks for it.
	p.r.armLoginCapture()
	if sub.SubmitSelector != "" {
		btn, err := pg.Element(sub.SubmitSelector)
		if err != nil {
			p.captured = p.r.disarmLoginCapture()
			return SubmitResult{}, fmt.Errorf("submit element %q: %w", sub.SubmitSelector, err)
		}
		// Submit programmatically rather than with a synthetic mouse click: a
		// real pointer event lets Chrome's navigation predictor open a
		// speculative preconnect to the form action, a connection the Fetch
		// gate cannot pause.
		if _, err := btn.Eval(requestSubmitJS); err != nil {
			p.captured = p.r.disarmLoginCapture()
			return SubmitResult{}, fmt.Errorf("submit form: %w", err)
		}
	} else if err := pg.Keyboard.Type(input.Enter); err != nil {
		p.captured = p.r.disarmLoginCapture()
		return SubmitResult{}, fmt.Errorf("press enter: %w", err)
	}
	wait()
	p.captured = p.r.disarmLoginCapture()
	_ = pg.WaitLoad() // best effort: SPA logins may not navigate

	if info, err := p.page.Info(); err == nil && strings.HasPrefix(info.URL, "chrome-error:") {
		return SubmitResult{}, errors.New("login submission did not complete (blocked or failed navigation)")
	}
	// Storage can be unreadable mid-navigation; retry briefly, and treat a
	// persistent failure as a failed login rather than "no password field".
	var (
		sess  Session
		still bool
		ok    bool
	)
	for i := 0; i < 5; i++ {
		if sess, still, ok = p.capture(); ok {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !ok {
		return SubmitResult{}, errors.New("login outcome could not be determined (page state unreadable after submit)")
	}
	if still {
		return SubmitResult{}, errors.New("login failed: the login form is still showing a password field")
	}
	if !sessionChanged(before, sess) {
		return SubmitResult{}, errors.New("login failed: no new or changed session credential after submit")
	}
	return SubmitResult{Session: sess, PreAuth: before}, nil
}

// sessionChanged reports whether after carries a credential that was not in
// before: a new or changed cookie, a new or changed storage entry, or a new
// bearer token. A cookie that merely existed before submit (anonymous/CSRF) does
// not count as a login.
func sessionChanged(before, after Session) bool {
	prev := map[string]string{}
	for _, c := range before.Cookies {
		prev[c.Domain+"|"+c.Path+"|"+c.Name] = c.Value
	}
	for _, c := range after.Cookies {
		if v, ok := prev[c.Domain+"|"+c.Path+"|"+c.Name]; !ok || v != c.Value {
			return true
		}
	}
	for k, v := range after.LocalStorage {
		if pv, ok := before.LocalStorage[k]; !ok || pv != v {
			return true
		}
	}
	return after.BearerToken != "" && after.BearerToken != before.BearerToken
}

// checkFormAction resolves where submitting the password field's form would
// go (honouring a submit button's formaction) and refuses when that URL is out
// of scope. A password field outside any form is allowed (script-driven login;
// its requests are still gated by the interceptor).
func (p *livePage) checkFormAction(pg *rod.Page, pass *rod.Element, submitSel string) error {
	targets := []*rod.Element{pass}
	if submitSel != "" {
		if btn, err := pg.Element(submitSel); err == nil {
			targets = append(targets, btn)
		}
	}
	// Enter-key submit: the browser's implicit submitter is the form's first
	// submit button, whose formaction may differ from the form's action.
	const actionJS = `() => {
		const f = this.form; if (!f) return [];
		const resolve = (a) => { try { return new URL(a || '', document.baseURI).href; } catch (e) { return 'invalid:' + a; } };
		const out = [resolve((this.getAttribute && this.getAttribute('formaction')) || f.getAttribute('action'))];
		const s = f.querySelector('[type=submit]');
		if (s && s.getAttribute('formaction')) out.push(resolve(s.getAttribute('formaction')));
		return out;
	}`
	for _, el := range targets {
		res, err := el.Eval(actionJS)
		if err != nil {
			return fmt.Errorf("inspect form action: %w", err)
		}
		for _, a := range res.Value.Arr() {
			action := a.Str()
			if action == "" {
				continue
			}
			if d := p.r.pol.CheckScope(action); !d.Allowed {
				p.r.abortedScope.Add(1)
				return fmt.Errorf("refusing to submit login form: its action is out of scope (%s)", d.Reason)
			}
		}
	}
	return nil
}

// capture reads the session: cookies via CDP (includes HttpOnly), local
// storage, and a bearer token inferred from token-like storage keys. The
// second result reports whether a password input is still present; ok is false
// when page state could not be read.
func (p *livePage) capture() (sess Session, stillPassword, ok bool) {
	urls := []string{p.url}
	if info, err := p.page.Info(); err == nil && info.URL != "" && info.URL != "about:blank" && !strings.HasPrefix(info.URL, "chrome-error:") {
		urls = append(urls, info.URL)
	}
	seen := map[string]bool{}
	if cookies, err := p.page.Cookies(urls); err == nil {
		for _, c := range cookies {
			key := c.Domain + "|" + c.Path + "|" + c.Name
			if seen[key] {
				continue
			}
			seen[key] = true
			sess.Cookies = append(sess.Cookies, &http.Cookie{
				Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path,
				Secure: c.Secure, HttpOnly: c.HTTPOnly, SameSite: cdpSameSite(c.SameSite),
			})
		}
	}
	res, err := p.page.Eval(storageJS)
	if err != nil {
		// Unreadable (e.g. mid-navigation): the caller must NOT read this as
		// "no password field, login ok".
		return sess, false, false
	}
	still := res.Value.Get("hasPassword").Bool()
	local := map[string]string{}
	for k, v := range res.Value.Get("local").Map() {
		local[k] = v.Str()
	}
	sessStore := map[string]string{}
	for k, v := range res.Value.Get("session").Map() {
		sessStore[k] = v.Str()
	}
	sess.LocalStorage = local
	sess.BearerToken = inferBearer(local, sessStore)
	return sess, still, true
}

// bearerKeyPriority orders token-like storage keys; the first pattern that
// matches any key wins, so access_token is preferred over id_token.
var bearerKeyPriority = []*regexp.Regexp{
	regexp.MustCompile(`(?i)access[_-]?token`),
	regexp.MustCompile(`(?i)auth[_-]?token|^token$`),
	regexp.MustCompile(`(?i)jwt|bearer`),
	regexp.MustCompile(`(?i)id[_-]?token`),
}

// inferBearer picks a bearer token from storage deterministically: keys are
// scanned in sorted order per priority pattern (local storage before session
// storage), and JSON-blob values (starting with "{") are skipped.
func inferBearer(local, session map[string]string) string {
	for _, re := range bearerKeyPriority {
		for _, store := range []map[string]string{local, session} {
			keys := make([]string, 0, len(store))
			for k := range store {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				v := strings.TrimSpace(store[k])
				if !re.MatchString(k) || v == "" || strings.HasPrefix(v, "{") {
					continue
				}
				return strings.TrimPrefix(v, "Bearer ")
			}
		}
	}
	return ""
}

// SetSession pre-loads session state into the browser. Every cookie MUST carry
// a Domain the policy places in scope (validated here, fail closed); cookies
// are set via CDP so later renders send them. The bearer token is remembered
// and attached only to allowed requests by the interceptor.
func (r *rodBrowser) SetSession(s Session) error {
	var params []*proto.NetworkCookieParam
	for _, c := range s.Cookies {
		// Normalise "host:port" to the bare hostname: a port makes an invalid
		// cookie domain and would silently fail to inject.
		host := ""
		if u, err := neturl.Parse("//" + strings.TrimPrefix(c.Domain, ".")); err == nil {
			host = u.Hostname()
		}
		if host == "" {
			return errors.New("browserrecon: refusing to inject a cookie without a valid domain")
		}
		if d := r.pol.CheckScope("https://" + host + "/"); !d.Allowed {
			return fmt.Errorf("browserrecon: refusing to inject cookie for out-of-scope domain %q", host)
		}
		params = append(params, &proto.NetworkCookieParam{Name: c.Name, Value: c.Value, Domain: host, Path: "/"})
	}
	// Validated; now start from a clean identity so a previous account's
	// cookies/bearer cannot ride along with this one.
	if err := r.resetIdentity(); err != nil {
		return err
	}
	if len(params) > 0 {
		if err := r.browser.SetCookies(params); err != nil {
			return fmt.Errorf("browserrecon: inject cookies: %w", err)
		}
	}
	r.mu.Lock()
	r.bearer = s.BearerToken
	r.mu.Unlock()
	return nil
}

// SecretSource makes rodBrowser a SecretSourced, exposing the source
// passwordless login flows use to obtain an emailed link or OTP code.
func (r *rodBrowser) SecretSource() SecretSource { return r.secretSource }

// CaptureFormFlow fills the given (already selector-resolved) fields, submits the
// form programmatically with the login-capture buffer armed, and returns the
// requests observed around the submit. It makes livePage a formFlowCapturer so
// CaptureFormRequest can drive a generic form (e.g. a password-reset email
// submit) with the same preconnect-safe submit and capture arming SubmitForm
// uses, but WITHOUT the login path's password/session requirements. It never
// reads or returns a Session, so it is safe for a form that creates no session.
//
// The returned bodies may carry a CSRF token or the filled value; callers keep
// them local and never log them. The capture is always disarmed on every path.
func (p *livePage) CaptureFormFlow(ctx context.Context, fields []FormFlowField, submitSelector string) ([]capturedReq, error) {
	pg := p.page.Context(ctx).Timeout(30 * time.Second)
	var anchor *rod.Element
	for _, f := range fields {
		el, err := pg.Element(f.Selector)
		if err != nil {
			return nil, fmt.Errorf("form field %q: %w", f.Selector, err)
		}
		if anchor == nil {
			anchor = el
		}
		if err := el.Input(f.Value); err != nil {
			return nil, fmt.Errorf("fill field %q: %w", f.Selector, err)
		}
	}
	if anchor == nil {
		return nil, errors.New("form flow: no fields to fill")
	}
	// Pre-submit scope check on the form's real target, same preconnect safety as
	// SubmitForm (the Fetch gate aborts an off-scope POST, but Chrome preconnects
	// to a navigation target before the request is interceptable). The anchor is
	// any element inside the form, used only to resolve the form's action.
	if err := p.checkFormAction(pg, anchor, submitSelector); err != nil {
		return nil, err
	}
	wait := pg.WaitRequestIdle(500*time.Millisecond, nil, nil, nil)
	// Arm capture ONLY around the submit->settle window, exactly as SubmitForm.
	p.r.armLoginCapture()
	if submitSelector != "" {
		btn, err := pg.Element(submitSelector)
		if err != nil {
			p.captured = p.r.disarmLoginCapture()
			return nil, fmt.Errorf("submit element %q: %w", submitSelector, err)
		}
		if _, err := btn.Eval(requestSubmitJS); err != nil {
			p.captured = p.r.disarmLoginCapture()
			return nil, fmt.Errorf("submit form: %w", err)
		}
	} else if err := pg.Keyboard.Type(input.Enter); err != nil {
		p.captured = p.r.disarmLoginCapture()
		return nil, fmt.Errorf("press enter: %w", err)
	}
	wait()
	captured := p.r.disarmLoginCapture()
	p.captured = captured
	_ = pg.WaitLoad() // best effort: an SPA reset may not navigate
	return captured, nil
}

// Forms queries the live page's forms (same index space as SubmitFormByIndex).
func (p *livePage) Forms() []Form {
	res, err := p.page.Eval(formsJS)
	if err != nil {
		return nil
	}
	return parseForms(res.Value.Arr())
}

// SubmitFormByIndex submits document.forms[index] only if it is a GET form
// whose resolved action is in scope. The method is re-checked inside the page
// immediately before requestSubmit, so a non-GET form is never submitted even
// if the caller's index or classification were wrong.
func (p *livePage) SubmitFormByIndex(ctx context.Context, index int) error {
	pg := p.page.Context(ctx).Timeout(30 * time.Second)
	res, err := pg.Eval(`(i) => { const f = document.forms[i]; if (!f) return null;
		let a; try { a = new URL(f.getAttribute('action') || '', document.baseURI).href; } catch (e) { a = 'invalid:'; }
		return {method: f.method, action: a}; }`, index)
	if err != nil {
		return fmt.Errorf("inspect form %d: %w", index, err)
	}
	if res.Value.Nil() {
		return fmt.Errorf("form %d not found", index)
	}
	if res.Value.Get("method").Str() != "get" {
		return fmt.Errorf("refusing to submit form %d: method %q is not GET", index, res.Value.Get("method").Str())
	}
	if d := p.r.pol.CheckScope(res.Value.Get("action").Str()); !d.Allowed {
		p.r.abortedScope.Add(1)
		return fmt.Errorf("refusing to submit form %d: action out of scope (%s)", index, d.Reason)
	}
	wait := pg.WaitRequestIdle(500*time.Millisecond, nil, nil, nil)
	// Method re-checked in the page at the submit call itself.
	ok, err := pg.Eval(`(i) => { const f = document.forms[i]; if (!f || f.method !== 'get') return false; f.requestSubmit(); return true; }`, index)
	if err != nil {
		return fmt.Errorf("submit form %d: %w", index, err)
	}
	if !ok.Value.Bool() {
		return fmt.Errorf("refusing to submit form %d: not a GET form at submit time", index)
	}
	wait()
	_ = pg.WaitLoad()
	return nil
}
