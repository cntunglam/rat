package browserrecon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/proto"
)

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

var tokenKeyRe = regexp.MustCompile(`(?i)(access[_-]?token|id[_-]?token|jwt|bearer|auth[_-]?token|^token$)`)

// livePage is an open, gated page that can be driven. It holds the browser's
// render lock until Close so the interceptor attributes traffic to it alone.
type livePage struct {
	r      *rodBrowser
	page   *rod.Page
	url    string
	closed bool
}

// RenderLive opens url in a gated page (same setup as Render, via
// newGatedPage) and keeps it open for driving. The caller MUST Close it; it
// holds the render lock, so Render/RenderLive must not be called on the same
// browser meanwhile.
func (r *rodBrowser) RenderLive(ctx context.Context, url string) (LiveFormPage, error) {
	r.renderMu.Lock()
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
func (p *livePage) Session() Session               { s, _ := p.capture(); return s }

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
func (p *livePage) SubmitForm(ctx context.Context, sub FormSubmission) (Session, error) {
	pg := p.page.Context(ctx).Timeout(30 * time.Second)
	user, err := pg.Element(sub.UserSelector)
	if err != nil {
		return Session{}, fmt.Errorf("username field %q: %w", sub.UserSelector, err)
	}
	pass, err := pg.Element(sub.PassSelector)
	if err != nil {
		return Session{}, fmt.Errorf("password field %q: %w", sub.PassSelector, err)
	}
	if err := user.Input(sub.UserValue); err != nil {
		return Session{}, fmt.Errorf("fill username: %w", err)
	}
	if err := pass.Input(sub.PassValue); err != nil {
		return Session{}, fmt.Errorf("fill password: %w", err)
	}
	// Pre-submit scope check on the form's real target. The Fetch gate aborts
	// an off-scope POST, but Chrome opens a speculative connection to a
	// navigation target BEFORE the request is interceptable (measured: 2
	// connections reach an off-scope listener). Refuse to submit at all instead.
	if err := p.checkFormAction(pg, pass, sub.SubmitSelector); err != nil {
		return Session{}, err
	}
	wait := pg.WaitRequestIdle(500*time.Millisecond, nil, nil, nil)
	if sub.SubmitSelector != "" {
		btn, err := pg.Element(sub.SubmitSelector)
		if err != nil {
			return Session{}, fmt.Errorf("submit element %q: %w", sub.SubmitSelector, err)
		}
		// Submit programmatically rather than with a synthetic mouse click: a
		// real pointer event lets Chrome's navigation predictor open a
		// speculative preconnect to the form action, a connection the Fetch
		// gate cannot pause.
		if _, err := btn.Eval(`() => { if (this.form && this.form.requestSubmit) { this.form.requestSubmit(this.type === 'submit' ? this : undefined); } else { this.click(); } }`); err != nil {
			return Session{}, fmt.Errorf("submit form: %w", err)
		}
	} else if err := pg.Keyboard.Type(input.Enter); err != nil {
		return Session{}, fmt.Errorf("press enter: %w", err)
	}
	wait()
	_ = pg.WaitLoad() // best effort: SPA logins may not navigate

	if info, err := p.page.Info(); err == nil && strings.HasPrefix(info.URL, "chrome-error:") {
		return Session{}, errors.New("login submission did not complete (blocked or failed navigation)")
	}
	sess, still := p.capture()
	if still {
		return Session{}, errors.New("login failed: the login form is still showing a password field")
	}
	return sess, nil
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
	for _, el := range targets {
		res, err := el.Eval(`() => {
			const f = this.form; if (!f) return '';
			const attr = (this.getAttribute && this.getAttribute('formaction')) || f.getAttribute('action');
			try { return new URL(attr || '', document.baseURI).href; } catch (e) { return 'invalid:' + attr; }
		}`)
		if err != nil {
			return fmt.Errorf("inspect form action: %w", err)
		}
		action := res.Value.Str()
		if action == "" {
			continue
		}
		if d := p.r.pol.CheckScope(action); !d.Allowed {
			p.r.abortedScope.Add(1)
			return fmt.Errorf("refusing to submit login form: its action is out of scope (%s)", d.Reason)
		}
	}
	return nil
}

// capture reads the session: cookies via CDP (includes HttpOnly), local
// storage, and a bearer token inferred from token-like storage keys. The
// second result reports whether a password input is still present.
func (p *livePage) capture() (Session, bool) {
	var sess Session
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
				Secure: c.Secure, HttpOnly: c.HTTPOnly,
			})
		}
	}
	still := false
	if res, err := p.page.Eval(storageJS); err == nil {
		still = res.Value.Get("hasPassword").Bool()
		sess.LocalStorage = map[string]string{}
		for k, v := range res.Value.Get("local").Map() {
			sess.LocalStorage[k] = v.Str()
			if sess.BearerToken == "" && tokenKeyRe.MatchString(k) {
				sess.BearerToken = strings.TrimPrefix(v.Str(), "Bearer ")
			}
		}
		for k, v := range res.Value.Get("session").Map() {
			if sess.BearerToken == "" && tokenKeyRe.MatchString(k) {
				sess.BearerToken = strings.TrimPrefix(v.Str(), "Bearer ")
			}
		}
	}
	return sess, still
}

// SetSession pre-loads session state into the browser. Every cookie MUST carry
// a Domain the policy places in scope (validated here, fail closed); cookies
// are set via CDP so later renders send them. The bearer token is remembered
// and attached only to allowed requests by the interceptor.
func (r *rodBrowser) SetSession(s Session) error {
	var params []*proto.NetworkCookieParam
	for _, c := range s.Cookies {
		host := strings.TrimPrefix(c.Domain, ".")
		if host == "" {
			return errors.New("browserrecon: refusing to inject a cookie without a domain")
		}
		if d := r.pol.CheckScope("https://" + host + "/"); !d.Allowed {
			return fmt.Errorf("browserrecon: refusing to inject cookie for out-of-scope domain %q", host)
		}
		params = append(params, &proto.NetworkCookieParam{Name: c.Name, Value: c.Value, Domain: host, Path: "/"})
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
