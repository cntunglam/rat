package browserrecon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/llm"
)

// FormField describes one input/button on a rendered page.
type FormField struct {
	Selector    string // CSS selector that uniquely addresses the element
	Name        string
	ID          string
	Type        string // input type: text, email, password, submit, hidden, ...
	Placeholder string
}

// FormSubmission is what Login asks a FormPage to fill and submit. An empty
// SubmitSelector means "submit the form the password field belongs to".
type FormSubmission struct {
	UserSelector, UserValue string
	PassSelector, PassValue string
	SubmitSelector          string
}

// FormPage is an optional extension of Page for pages whose forms can be
// driven. Browser implementations that support login return pages
// implementing it; Login fails closed when the page does not.
type FormPage interface {
	Page
	FormFields() []FormField
	// SubmitForm fills and submits the form, waits for the resulting
	// navigation, and returns the post-login session.
	SubmitForm(ctx context.Context, sub FormSubmission) (Session, error)
}

// SessionInjector is an optional extension of Browser that can pre-load
// session state (cookies/bearer) so later renders are authenticated.
type SessionInjector interface {
	SetSession(Session) error
}

// ErrUnsupported is returned when the browser/page lacks the capability.
var ErrUnsupported = errors.New("browserrecon: browser does not support this operation")

// Login navigates to spec.URL, locates the username/password/submit elements
// (explicit selectors win; otherwise a name/type/placeholder heuristic), fills
// and submits the form and returns the resulting session. Credentials are
// never included in returned errors.
func Login(ctx context.Context, b Browser, spec config.LoginSpec) (Session, error) {
	page, err := b.Render(ctx, spec.URL)
	if err != nil {
		return Session{}, fmt.Errorf("browserrecon: load login page: %w", err)
	}
	fp, ok := page.(FormPage)
	if !ok {
		return Session{}, fmt.Errorf("browserrecon: login page is not drivable: %w", ErrUnsupported)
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
			return Session{}, errors.New("browserrecon: no password field found on login page (set browser_login.pass_field)")
		}
		sub.PassSelector = f.Selector
	}
	if sub.UserSelector == "" {
		f := findUserField(fields)
		if f == nil {
			return Session{}, errors.New("browserrecon: no username field found on login page (set browser_login.user_field)")
		}
		sub.UserSelector = f.Selector
	}
	if sub.SubmitSelector == "" {
		if f := findSubmit(fields); f != nil {
			sub.SubmitSelector = f.Selector
		}
	}
	sess, err := fp.SubmitForm(ctx, sub)
	if err != nil {
		return Session{}, fmt.Errorf("browserrecon: submit login form: %w", err)
	}
	return sess, nil
}

func findPasswordField(fields []FormField) *FormField {
	for i := range fields {
		if strings.EqualFold(fields[i].Type, "password") {
			return &fields[i]
		}
	}
	return nil
}

func findUserField(fields []FormField) *FormField {
	for i := range fields {
		f := &fields[i]
		switch strings.ToLower(f.Type) {
		case "", "text", "email", "tel":
		default:
			continue
		}
		hay := strings.ToLower(f.Name + " " + f.ID + " " + f.Placeholder + " " + f.Type)
		for _, kw := range []string{"user", "email", "login"} {
			if strings.Contains(hay, kw) {
				return f
			}
		}
	}
	return nil
}

func findSubmit(fields []FormField) *FormField {
	for i := range fields {
		if t := strings.ToLower(fields[i].Type); t == "submit" || t == "button" {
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
// authenticated without a login flow.
func InjectAccount(b Browser, acct config.Account) error {
	inj, ok := b.(SessionInjector)
	if !ok {
		return fmt.Errorf("browserrecon: inject account %q: %w", acct.ID, ErrUnsupported)
	}
	s := Session{BearerToken: acct.BearerToken}
	for name, v := range acct.Cookies {
		s.Cookies = append(s.Cookies, &http.Cookie{Name: name, Value: v})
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
