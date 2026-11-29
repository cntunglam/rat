package browserrecon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/llm"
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
	if spec.Username, err = expandEnv(spec.Username); err != nil {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: login username: %w", err)
	}
	if spec.Password, err = expandEnv(spec.Password); err != nil {
		return SubmitResult{}, nil, fmt.Errorf("browserrecon: login password: %w", err)
	}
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

var envRefRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expandEnv replaces ${VAR} references with the environment value. Only the
// braced form is expanded (a bare $ in a password is left alone); an unset
// variable is an error rather than a silent empty credential. The variable
// NAME (never a value) appears in the error.
func expandEnv(s string) (string, error) {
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
