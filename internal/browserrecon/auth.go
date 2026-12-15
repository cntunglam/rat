package browserrecon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/llm"
)

// FormField describes one input/button on a rendered page.
type FormField struct {
	Selector     string // CSS selector that uniquely addresses the element
	Name         string
	ID           string
	Type         string // input type: text, email, password, submit, hidden, ...
	Placeholder  string
	Autocomplete string // autocomplete attribute (username, current-password, ...)
}

// FormSubmission is what Login asks a FormPage to fill and submit. An empty
// SubmitSelector means "submit the form the password field belongs to".
type FormSubmission struct {
	UserSelector, UserValue string
	PassSelector, PassValue string
	SubmitSelector          string
}

// SubmitResult is the outcome of driving a login form. Session is the
// post-login session (unchanged from what Login historically returned); PreAuth
// carries the cookies/storage present on the login page JUST BEFORE the
// credentials were submitted, so a later check can compare the pre- and
// post-authentication session (e.g. session fixation: did the SID rotate?).
type SubmitResult struct {
	Session Session
	PreAuth Session
}

// FormPage is an optional extension of Page for pages whose forms can be
// driven. Browser implementations that support login return pages
// implementing it; Login fails closed when the page does not.
type FormPage interface {
	Page
	FormFields() []FormField
	// SubmitForm fills and submits the form, waits for the resulting
	// navigation, and returns the post-login session together with the
	// pre-submit baseline (SubmitResult).
	SubmitForm(ctx context.Context, sub FormSubmission) (SubmitResult, error)
}

// LiveFormPage is a FormPage that stays open (and holds the browser's render
// lock) until Close.
type LiveFormPage interface {
	FormPage
	Close() error
}

// LiveRenderer is implemented by browsers that can keep a rendered page open
// for driving (the real rod browser). Browsers without it are driven through
// Render + FormPage (the fake).
type LiveRenderer interface {
	RenderLive(ctx context.Context, url string) (LiveFormPage, error)
}

// SessionInjector is an optional extension of Browser that can pre-load
// session state (cookies/bearer) so later renders are authenticated.
type SessionInjector interface {
	SetSession(Session) error
}

// ScopeGuard is an optional Browser extension that reports whether a URL is in
// engagement scope. Login uses it to refuse an off-scope login URL BEFORE any
// navigation: Chrome opens a speculative connection to a navigation target
// before the CDP Fetch interceptor can pause it (the KnownScopeLimitation
// preconnect residual), so a navigation must never be issued to an out-of-scope
// host. The rod browser implements it; the same guard also exists defense-in-
// depth at the rod Render/RenderLive navigation.
type ScopeGuard interface {
	InScope(rawURL string) bool
}

// ErrUnsupported is returned when the browser/page lacks the capability.
var ErrUnsupported = errors.New("browserrecon: browser does not support this operation")

// Login navigates to spec.URL, locates the username/password/submit elements
// (explicit selectors win; otherwise a name/type/placeholder heuristic), fills
// and submits the form and returns the resulting session. Credentials are
// never included in returned errors. Username and Password may reference
// environment variables as ${VAR}; an unset variable is an error. A login that
// yields no session (or that the page reports as failed) is an ERROR, never an
// empty Session, so callers cannot mistake failure for authentication. Each
// live login starts from a clean identity (the browser cookie jar and any
// injected bearer are cleared first). The form action is scope-checked before
// submit, but a script-driven login (no <form>) cannot be pre-checked: its
// requests are still gated by the interceptor and fall under the
// KnownScopeLimitation preconnect residual.
func Login(ctx context.Context, b Browser, spec config.LoginSpec) (Session, error) {
	res, err := LoginWithBaseline(ctx, b, spec)
	if err != nil {
		return Session{}, err
	}
	return res.Session, nil
}

// LoginWithBaseline runs the same flow as Login but returns both the post-login
// Session and the pre-submit baseline (PreAuth) captured on the login page just
// before the credentials were submitted. Login is a thin wrapper that discards
// PreAuth. The empty-session failure guard applies to Session exactly as before.
func LoginWithBaseline(ctx context.Context, b Browser, spec config.LoginSpec) (SubmitResult, error) {
	res, _, err := loginFlow(ctx, b, spec)
	return res, err
}

// LoginWithCapture runs the same flow as LoginWithBaseline and additionally
// returns the credential-bearing request captured in the browser during the
// submit, so a later check can replay it (e.g. to test for missing login
// rate-limiting). The capture is BEST-EFFORT: *LoginRequest is nil (NOT an
// error) when no credential-bearing request was observed or the browser cannot
// capture (e.g. a page without the CDP interceptor). The post-login SubmitResult
// and the empty-session failure guard behave exactly as in LoginWithBaseline.
func LoginWithCapture(ctx context.Context, b Browser, spec config.LoginSpec) (SubmitResult, *LoginRequest, error) {
	return loginFlow(ctx, b, spec)
}

// loginCapturer is an optional FormPage extension: a page that can return the
// credential-bearing request observed during its most recent SubmitForm. The
// real rod page captures it via the CDP interceptor; the fake returns a canned
// one. A page that does not implement it yields a nil capture (degrade safely).
type loginCapturer interface {
	CapturedLoginRequest(username string) *LoginRequest
}

// loginFlow is the shared login driver behind LoginWithBaseline and
// LoginWithCapture. It additionally returns the captured credential-bearing
// request best-effort (nil when the page cannot capture or none was observed).
// The returned LoginRequest.Body holds the real credentials; callers must keep
// it local and never log it.
func loginFlow(ctx context.Context, b Browser, spec config.LoginSpec) (SubmitResult, *LoginRequest, error) {
	// SAFETY (pre-navigation scope check): refuse an off-scope login URL before
	// ANY navigation. Chrome opens a speculative connection to a navigation
	// target before the Fetch interceptor can pause it (KnownScopeLimitation),
	// so an out-of-scope login URL must never be navigated to. The rod browser
	// implements ScopeGuard; the rod Render/RenderLive path re-checks defense-in-
	// depth. The check lives here (in browserrecon), not only in the caller.
	if sg, ok := b.(ScopeGuard); ok && !sg.InScope(spec.URL) {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: login url out of scope: %s", spec.URL)
	}
	var err error
	if spec.Username, err = ExpandEnv(spec.Username); err != nil {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: login username: %w", err)
	}
	if spec.Password, err = ExpandEnv(spec.Password); err != nil {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: login password: %w", err)
	}
	switch strings.TrimSpace(spec.Method) {
	case "", config.LoginMethodPassword:
		return passwordLogin(ctx, b, spec)
	case config.LoginMethodMagicLink:
		return magicLinkLogin(ctx, b, spec)
	case config.LoginMethodOTP:
		return otpLogin(ctx, b, spec)
	default:
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: unknown login method %q", spec.Method)
	}
}

// passwordLogin drives a classic username/password form: render the login page,
// assert it is drivable, locate the fields (explicit selectors win, else the
// name/type/placeholder heuristic), submit, and best-effort capture the
// credential request. spec.Username/Password are already env-expanded by
// loginFlow; the empty-session result is reported as a failure, never success.
func passwordLogin(ctx context.Context, b Browser, spec config.LoginSpec) (SubmitResult, *LoginRequest, error) {
	var err error
	var page Page
	if lr, ok := b.(LiveRenderer); ok {
		lp, err := lr.RenderLive(ctx, spec.URL)
		if err != nil {
			return SubmitResult{}, nil, fmt.Errorf("browserrecon: load login page: %w", err)
		}
		defer lp.Close()
		page = lp
	} else if page, err = b.Render(ctx, spec.URL); err != nil {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: load login page: %w", err)
	}
	fp, ok := page.(FormPage)
	if !ok {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: login page is not drivable: %w", ErrUnsupported)
	}
	fields := fp.FormFields()
	sub := FormSubmission{
		UserSelector:   spec.UserField,
		UserValue:      spec.Username,
		PassSelector:   spec.PassField,
		PassValue:      spec.Password,
		SubmitSelector: spec.SubmitField,
	}
	if sub.PassSelector == "" {
		f := findPasswordField(fields)
		if f == nil {
			return SubmitResult{}, nil, errors.New("browserrecon: no password field found on login page (set browser_login.pass_field)")
		}
		sub.PassSelector = f.Selector
	}
	if sub.UserSelector == "" {
		f := findUserField(fields)
		if f == nil {
			return SubmitResult{}, nil, errors.New("browserrecon: no username field found on login page (set browser_login.user_field)")
		}
		sub.UserSelector = f.Selector
	}
	if sub.SubmitSelector == "" {
		if f := findSubmit(fields); f != nil {
			sub.SubmitSelector = f.Selector
		}
	}
	res, err := fp.SubmitForm(ctx, sub)
	if err != nil {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: submit login form: %w", err)
	}
	// Best-effort: retrieve the captured credential request while the page is
	// still open. A nil capture is never an error.
	var login *LoginRequest
	if cp, ok := page.(loginCapturer); ok {
		login = cp.CapturedLoginRequest(spec.Username)
	}
	sess := res.Session
	if len(sess.Cookies) == 0 && len(sess.LocalStorage) == 0 && sess.BearerToken == "" {
		return SubmitResult{}, nil, errors.New("browserrecon: login produced no session (cookies, storage or token); treating as failed")
	}
	return res, login, nil
}

// magicLinkLogin drives a passwordless email magic-link flow: submit the email
// request form to trigger the mail (best-effort capture), obtain the operator-
// pasted link or token from the secret source, resolve it to a verify URL,
// scope-check that URL before any navigation (the link arrives by email and is
// attacker-influenceable), then navigate it. Success is gated on a real session
// change between the request-step baseline and the post-verification session, so
// a failed verify that merely inherits the request step's anonymous cookie is
// reported as failure and the pre-auth baseline is carried for the fixation check.
// spec.Username (the email) is already env-expanded by loginFlow. The pasted
// token and resolved verify URL are secrets: they are never logged and never
// appear verbatim in a returned error (a verify URL is shown only as its
// scheme://host origin, since the token may sit in the path, query or fragment).
func magicLinkLogin(ctx context.Context, b Browser, spec config.LoginSpec) (SubmitResult, *LoginRequest, error) {
	src := secretSourceFrom(b)
	if src == nil {
		return SubmitResult{}, nil, errors.New("browserrecon: magic_link login needs an operator secret source and none is configured")
	}
	// Request step: submit the email form to trigger the magic-link email.
	// Best-effort capture: a nil request is not an error; a real driving error
	// (off-scope URL, page not drivable) is propagated. The returned session is
	// the pre-verification baseline for the session-change gate below.
	req, pre, baselineOK, err := captureFormRequestWithSession(ctx, b, FormFlowSpec{
		URL:            spec.URL,
		Fields:         []FormFlowField{{Selector: spec.EmailField, Value: spec.Username}},
		SubmitSelector: spec.RequestSubmitField,
		MarkerValue:    spec.Username,
	})
	if err != nil {
		return SubmitResult{}, nil, err
	}
	// Fail CLOSED on an unreadable baseline: an empty one could make the post-
	// verification session look like a login even on a failed verify.
	if !baselineOK {
		return SubmitResult{}, nil, errors.New("browserrecon: magic_link login could not read a reliable pre-authentication baseline")
	}
	pasted, err := src.Fetch(ctx, spec.Username, "magic link URL or token")
	if err != nil {
		return SubmitResult{}, nil, err
	}
	verifyURL, err := resolveMagicLink(pasted, spec.VerifyURLPattern)
	if err != nil {
		return SubmitResult{}, nil, err
	}
	// SAFETY (pre-navigation scope check): refuse an off-scope verify URL before
	// ANY navigation. The URL may carry a secret token in its query, so the error
	// carries only the redacted form, never the raw value.
	if sg, ok := b.(ScopeGuard); ok && !sg.InScope(verifyURL) {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: magic-link verify url out of scope: %s", magicURLForError(verifyURL))
	}
	page, err := b.Render(ctx, verifyURL)
	if err != nil {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: navigate magic link %s: %s", magicURLForError(verifyURL), redactMagicErr(err, verifyURL, pasted))
	}
	post := page.Session()
	if !sessionChanged(pre, post) {
		return SubmitResult{}, nil, errors.New("browserrecon: magic-link verification produced no new or changed session credential; treating as failed")
	}
	return SubmitResult{Session: post, PreAuth: pre}, req, nil
}

// resolveMagicLink turns the operator-pasted value into a verify URL. A value
// whose scheme is http:// or https:// (matched case-insensitively) is used
// as-is; otherwise it is a bare token substituted into pattern's literal {code}
// placeholder (pattern must be configured and contain {code}). The token is
// substituted verbatim, as magic-link tokens are URL-safe by construction, so no
// URL-encoding is applied. An empty (or whitespace-only) value is refused.
func resolveMagicLink(pasted, pattern string) (string, error) {
	v := strings.TrimSpace(pasted)
	if v == "" {
		return "", errors.New("browserrecon: no magic link or token was provided")
	}
	if lower := strings.ToLower(v); strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return v, nil
	}
	if pattern == "" {
		return "", errors.New("browserrecon: a bare token was pasted but no verify_url_pattern is configured; paste the full magic link instead")
	}
	if !strings.Contains(pattern, "{code}") {
		return "", errors.New("browserrecon: verify_url_pattern must contain the {code} placeholder to substitute a bare token")
	}
	return strings.ReplaceAll(pattern, "{code}", v), nil
}

// magicURLForError reduces a magic-link verify URL to scheme://host for an error
// message. A token may sit in the path, query or fragment, so only the origin is
// ever shown; a URL that will not parse yields a fixed placeholder.
func magicURLForError(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[the magic-link URL]"
	}
	return u.Scheme + "://" + u.Host
}

// redactMagicErr scrubs a navigation error before it is returned: the verify URL
// and the trimmed pasted value are secrets, so both are replaced with their
// redacted forms wherever the underlying error echoes them.
func redactMagicErr(err error, verifyURL, pasted string) string {
	msg := strings.ReplaceAll(err.Error(), verifyURL, magicURLForError(verifyURL))
	if token := strings.TrimSpace(pasted); token != "" {
		msg = strings.ReplaceAll(msg, token, maskedValue)
	}
	return msg
}

// settledSessioner is an optional Page extension whose SettledSession retries a
// transiently-unreadable session read (mid-navigation) before returning, so a
// real login is not mis-reported as "no session change". The returned bool is
// false when the read never settled (storage/bearer may be missing), letting a
// baseline read fail closed. The live rod page implements it; a page that does
// not is read once and treated as reliable.
type settledSessioner interface {
	SettledSession(ctx context.Context) (Session, bool)
}

// settledSession reads p's session through SettledSession when p supports it,
// else a single Session() read treated as reliable (ok=true), matching the plain
// rod/fake page behaviour.
func settledSession(ctx context.Context, p Page) (Session, bool) {
	if ss, ok := p.(settledSessioner); ok {
		return ss.SettledSession(ctx)
	}
	return p.Session(), true
}

// otpLogin drives a one-time-code passwordless flow on ONE live page held open
// across both submits and the operator paste: request the code (the email/
// identifier, plus the password when one is configured), obtain the operator-
// pasted code from the secret source, then type it into the code field on the
// SAME page and submit. The page is kept open (RenderLive + deferred Close) for
// the whole flow so the request-step session, the code submit, and the post-
// verification session all belong to one browser context. Success is gated on a
// real session change between the pre-auth baseline and the post-verification
// session, so a code submit that mints no new credential is reported as failure
// and the baseline is carried for the fixation check. spec.Username (and
// Password, when set) are already env-expanded by loginFlow. The pasted code is
// a secret: it is never logged and never appears verbatim in a returned error.
func otpLogin(ctx context.Context, b Browser, spec config.LoginSpec) (SubmitResult, *LoginRequest, error) {
	src := secretSourceFrom(b)
	if src == nil {
		return SubmitResult{}, nil, errors.New("browserrecon: otp login needs an operator secret source and none is configured")
	}
	lr, ok := b.(LiveRenderer)
	if !ok {
		return SubmitResult{}, nil, errors.New("browserrecon: otp login requires a live browser")
	}
	lp, err := lr.RenderLive(ctx, spec.URL)
	if err != nil {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: load login page: %w", err)
	}
	defer lp.Close()
	cap, ok := lp.(formFlowCapturer)
	if !ok {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: otp login page is not drivable: %w", ErrUnsupported)
	}

	// Step 1 (request the code): fill the email/identifier, and the password when
	// one is configured, then submit to trigger the out-of-band code.
	fields := lp.FormFields()
	emailSel := spec.EmailField
	if emailSel == "" {
		ef := findEmailField(fields)
		if ef == nil {
			return SubmitResult{}, nil, errors.New("browserrecon: no email field found on otp login page (set browser_login.email_field)")
		}
		emailSel = ef.Selector
	}
	step1 := []FormFlowField{{Selector: emailSel, Value: spec.Username}}
	if spec.Password != "" {
		passSel := spec.PassField
		if passSel == "" {
			pf := findPasswordField(fields)
			if pf == nil {
				return SubmitResult{}, nil, errors.New("browserrecon: a password was configured but no password field was found on the otp login page (set browser_login.pass_field)")
			}
			passSel = pf.Selector
		}
		step1 = append(step1, FormFlowField{Selector: passSel, Value: spec.Password})
	}
	// Capture the request-step submit (the identifier POST that triggers the
	// code) so the login/OTP-request rate-limit and login-SQLi checks can replay
	// it, mirroring the magic-link request step. Best-effort: nil when the page
	// cannot capture.
	requested, err := cap.CaptureFormFlow(ctx, step1, spec.RequestSubmitField)
	if err != nil {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: submit otp request: %w", err)
	}
	req := selectLoginRequest(requested, spec.Username)

	// Baseline AFTER the request step: any cookie the request step set (CSRF,
	// otp_pending, an anonymous session) is part of the pre-code baseline, so only
	// a credential the CODE submit mints counts as success. Carried as PreAuth for
	// the fixation check. The baseline fails CLOSED: an unreadable one could be
	// missing storage/bearer and make a wrong code look like a login.
	pre, ok := settledSession(ctx, lp)
	if !ok {
		return SubmitResult{}, nil, errors.New("browserrecon: otp login could not read a reliable pre-authentication baseline")
	}

	// Operator pastes the code delivered out of band. Fetch never leaks the value.
	code, err := src.Fetch(ctx, spec.Username, "OTP code")
	if err != nil {
		return SubmitResult{}, nil, err
	}

	// Step 2 (submit the code): same live page. A wrapped error is scrubbed of the
	// code, which must never reach a returned error even if the underlying error
	// echoed the filled value.
	if _, err := cap.CaptureFormFlow(ctx, []FormFlowField{{Selector: spec.CodeField, Value: code}}, spec.CodeSubmitField); err != nil {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: submit otp code: %s", redactOTPErr(err, code))
	}
	// Post: an unreadable read returns empty, so sessionChanged is false and the
	// gate already fails closed; no explicit error is needed here.
	post, _ := settledSession(ctx, lp)
	if !sessionChanged(pre, post) {
		return SubmitResult{}, nil, errors.New("browserrecon: otp verification produced no new or changed session credential; treating as failed")
	}
	return SubmitResult{Session: post, PreAuth: pre}, req, nil
}

// redactOTPErr scrubs a step-2 error before it is returned: the pasted OTP code
// is a secret, so it is replaced with its masked form wherever the underlying
// error echoes it. An empty code is left untouched (a wholesale replace of the
// empty string would corrupt the message).
func redactOTPErr(err error, code string) string {
	msg := err.Error()
	if code != "" {
		msg = strings.ReplaceAll(msg, code, maskedValue)
	}
	return msg
}

var envRefRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// ExpandEnv replaces ${VAR} references with the environment value. Only the
// braced form is expanded (a bare $ in a password is left alone); an unset
// variable is an error rather than a silent empty credential. The variable
// NAME (never a value) appears in the error.
func ExpandEnv(s string) (string, error) {
	var missing string
	out := envRefRe.ReplaceAllStringFunc(s, func(m string) string {
		name := envRefRe.FindStringSubmatch(m)[1]
		v, ok := os.LookupEnv(name)
		if !ok && missing == "" {
			missing = name
		}
		return v
	})
	if missing != "" {
		return "", fmt.Errorf("environment variable %s is not set", missing)
	}
	return out, nil
}

func findPasswordField(fields []FormField) *FormField {
	for i := range fields {
		if strings.EqualFold(fields[i].Type, "password") {
			return &fields[i]
		}
	}
	return nil
}

// findUserField prefers, in order: autocomplete=username, an exact
// name/id match (username, user, email, login, ...), then a substring match on
// name/id, and only last the placeholder (so "Search users" cannot win over a
// real username input). Only text-like inputs are considered.
func findUserField(fields []FormField) *FormField {
	var cands []*FormField
	for i := range fields {
		switch strings.ToLower(fields[i].Type) {
		case "", "text", "email", "tel":
			cands = append(cands, &fields[i])
		}
	}
	exact := map[string]bool{"username": true, "user": true, "email": true, "login": true, "userid": true, "user_id": true, "user-name": true, "e-mail": true}
	kws := []string{"user", "email", "login"}
	for _, f := range cands {
		if strings.EqualFold(f.Autocomplete, "username") {
			return f
		}
	}
	for _, f := range cands {
		if exact[strings.ToLower(f.Name)] || exact[strings.ToLower(f.ID)] {
			return f
		}
	}
	for _, f := range cands {
		hay := strings.ToLower(f.Name + " " + f.ID)
		for _, kw := range kws {
			if strings.Contains(hay, kw) {
				return f
			}
		}
	}
	for _, f := range cands {
		hay := strings.ToLower(f.Placeholder)
		for _, kw := range kws {
			if strings.Contains(hay, kw) {
				return f
			}
		}
	}
	return nil
}

// findSubmit prefers type=submit; a plain type=button is used only when no
// submit exists (avoids "Sign in with Google" / "Show password" widgets).
func findSubmit(fields []FormField) *FormField {
	for i := range fields {
		if strings.EqualFold(fields[i].Type, "submit") {
			return &fields[i]
		}
	}
	for i := range fields {
		if strings.EqualFold(fields[i].Type, "button") {
			return &fields[i]
		}
	}
	return nil
}

// ToAccount binds the session to base: captured cookies and bearer token are
// layered over base's, and ID/Role are kept (no new identity). base is not
// mutated.
func (s Session) ToAccount(base config.Account) config.Account {
	out := base
	out.Cookies = make(map[string]string, len(base.Cookies)+len(s.Cookies))
	for k, v := range base.Cookies {
		out.Cookies[k] = v
	}
	for _, c := range s.Cookies {
		out.Cookies[c.Name] = c.Value
	}
	if s.BearerToken != "" {
		out.BearerToken = s.BearerToken
	}
	return out
}

// InjectAccount loads acct's cookies/bearer into the browser so recon runs
// authenticated without a login flow. config.Account cookies carry no host, so
// the cookie domain is taken from targetHost, which the CALLER must derive from
// an in-scope engagement target (never from the account); an empty host is
// refused, and the browser re-validates it against scope. The bearer token is
// attached by the browser only to allowed, in-scope requests.
func InjectAccount(b Browser, acct config.Account, targetHost string) error {
	targetHost = strings.TrimSpace(targetHost)
	if targetHost == "" {
		return errors.New("browserrecon: inject account: no in-scope target host to scope cookies to")
	}
	inj, ok := b.(SessionInjector)
	if !ok {
		return fmt.Errorf("browserrecon: inject account %q: %w", acct.ID, ErrUnsupported)
	}
	s := Session{BearerToken: acct.BearerToken}
	for name, v := range acct.Cookies {
		s.Cookies = append(s.Cookies, &http.Cookie{Name: name, Value: v, Domain: targetHost, Path: "/"})
	}
	return inj.SetSession(s)
}

const maskedValue = "[REDACTED]"

// Masked returns a copy of the session that is safe to send to the provider:
// every cookie and localStorage value is replaced wholesale (their values are
// session credentials that llm.Redact's key=value patterns do not recognise),
// and the bearer token is masked via llm.Redact. Names and cookie metadata are
// kept. The receiver is not modified; the raw session stays local.
func (s Session) Masked() Session {
	out := Session{}
	for _, c := range s.Cookies {
		if c == nil {
			continue
		}
		cc := *c
		cc.Value = llm.RedactHeaderValue("set-cookie", c.Value)
		// A cookie parsed from Set-Cookie keeps the raw header (with the
		// secret) in Raw/Unparsed; drop them unconditionally.
		cc.Raw = ""
		cc.Unparsed = nil
		out.Cookies = append(out.Cookies, &cc)
	}
	if s.LocalStorage != nil {
		out.LocalStorage = make(map[string]string, len(s.LocalStorage))
		for k := range s.LocalStorage {
			out.LocalStorage[k] = maskedValue
		}
	}
	if s.BearerToken != "" {
		out.BearerToken = llm.Redact("Bearer " + s.BearerToken)
	}
	return out
}
