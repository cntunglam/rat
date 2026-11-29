package browserrecon

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
)

const loginURL = "https://app.test/login"

func loginBrowser(form []FormField, rec *FormSubmission) *FakeBrowser {
	return NewFakeBrowser(map[string]FakePage{loginURL: {
		Form:      form,
		Submitted: rec,
		LoginSession: Session{
			Cookies:     []*http.Cookie{{Name: "sid", Value: "SECRETCOOKIE123"}},
			BearerToken: "SECRETBEARER456",
		},
	}})
}

func TestLogin_HeuristicFieldsCaptureSession(t *testing.T) {
	var rec FormSubmission
	fb := loginBrowser([]FormField{
		{Selector: "#csrf", Name: "csrf", Type: "hidden"},
		{Selector: "#email", Name: "email", Type: "text", Placeholder: "Email"},
		{Selector: "#pw", Name: "pw", Type: "password"},
		{Selector: "#go", Name: "go", Type: "submit"},
	}, &rec)
	sess, err := Login(context.Background(), fb, config.LoginSpec{URL: loginURL, Username: "alice", Password: "hunter2"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.UserSelector != "#email" || rec.UserValue != "alice" || rec.PassSelector != "#pw" || rec.PassValue != "hunter2" || rec.SubmitSelector != "#go" {
		t.Fatalf("submission: %+v", rec)
	}
	if len(sess.Cookies) != 1 || sess.Cookies[0].Value != "SECRETCOOKIE123" || sess.BearerToken != "SECRETBEARER456" {
		t.Fatalf("session: %+v", sess)
	}
}

func TestLogin_SelectorOverride(t *testing.T) {
	var rec FormSubmission
	fb := loginBrowser([]FormField{{Selector: "#email", Name: "email", Type: "text"}, {Selector: "#pw", Type: "password"}}, &rec)
	_, err := Login(context.Background(), fb, config.LoginSpec{
		URL: loginURL, Username: "bob", Password: "pw",
		UserField: "#custom-user", PassField: "#custom-pass", SubmitField: "#custom-go",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.UserSelector != "#custom-user" || rec.PassSelector != "#custom-pass" || rec.SubmitSelector != "#custom-go" {
		t.Fatalf("overrides not used: %+v", rec)
	}
}

func TestLogin_NoPasswordFieldErrors(t *testing.T) {
	fb := loginBrowser([]FormField{{Selector: "#q", Name: "q", Type: "text"}}, &FormSubmission{})
	if _, err := Login(context.Background(), fb, config.LoginSpec{URL: loginURL, Username: "a", Password: "b"}); err == nil {
		t.Fatal("expected error when no password field is found")
	}
}

func TestSession_MaskedBeforeProvider(t *testing.T) {
	s := Session{
		Cookies:      []*http.Cookie{{Name: "sid", Value: "SECRETCOOKIE123", Domain: "app.test"}},
		LocalStorage: map[string]string{"jwt": "eyJhbGciOi.SECRETLS789.sig", "theme": "dark-SECRETTHEME"},
		BearerToken:  "SECRETBEARER456",
	}
	m := s.Masked()
	var all strings.Builder
	for _, c := range m.Cookies {
		all.WriteString(c.Name + "=" + c.Value + ";" + c.Domain)
	}
	for k, v := range m.LocalStorage {
		all.WriteString(k + "=" + v)
	}
	all.WriteString(m.BearerToken)
	for _, secret := range []string{"SECRETCOOKIE123", "SECRETLS789", "SECRETTHEME", "SECRETBEARER456"} {
		if strings.Contains(all.String(), secret) {
			t.Fatalf("masked session leaks %q: %s", secret, all.String())
		}
	}
	if m.Cookies[0].Name != "sid" || m.Cookies[0].Domain != "app.test" {
		t.Fatalf("cookie metadata should survive: %+v", m.Cookies[0])
	}
	// raw session untouched
	if s.Cookies[0].Value != "SECRETCOOKIE123" || s.BearerToken != "SECRETBEARER456" || s.LocalStorage["jwt"] == "" {
		t.Fatal("Masked mutated the raw session")
	}
}

func TestSession_ToAccountBindsNotNewIdentity(t *testing.T) {
	base := config.Account{ID: "alice", Role: "admin", BearerToken: "old", Cookies: map[string]string{"keep": "1", "sid": "stale"}}
	s := Session{Cookies: []*http.Cookie{{Name: "sid", Value: "fresh"}}, BearerToken: "newtok"}
	got := s.ToAccount(base)
	if got.ID != "alice" || got.Role != "admin" {
		t.Fatalf("identity changed: %+v", got)
	}
	if got.BearerToken != "newtok" || got.Cookies["sid"] != "fresh" || got.Cookies["keep"] != "1" {
		t.Fatalf("creds: %+v", got)
	}
	if base.Cookies["sid"] != "stale" || base.BearerToken != "old" {
		t.Fatal("base mutated")
	}
	if g := (Session{}).ToAccount(base); g.BearerToken != "old" {
		t.Fatalf("empty session clobbered bearer: %+v", g)
	}
}

func TestInjectAccount_SetsSession(t *testing.T) {
	fb := NewFakeBrowser(nil)
	err := InjectAccount(fb, config.Account{ID: "a", BearerToken: "tok", Cookies: map[string]string{"sid": "v"}}, "app.test")
	if err != nil {
		t.Fatal(err)
	}
	if fb.Injected.BearerToken != "tok" || len(fb.Injected.Cookies) != 1 || fb.Injected.Cookies[0].Name != "sid" || fb.Injected.Cookies[0].Value != "v" || fb.Injected.Cookies[0].Domain != "app.test" {
		t.Fatalf("injected: %+v", fb.Injected)
	}
	if err := InjectAccount(fb, config.Account{Cookies: map[string]string{"sid": "v"}}, ""); err == nil {
		t.Fatal("expected refusal without an in-scope host")
	}
}

func TestMasked_DropsRawAndUnparsed(t *testing.T) {
	s := Session{Cookies: []*http.Cookie{{Name: "sid", Value: "SECRETV", Raw: "sid=SECRETV; HttpOnly", Unparsed: []string{"x=SECRETV"}}}}
	m := s.Masked()
	if m.Cookies[0].Raw != "" || m.Cookies[0].Unparsed != nil || strings.Contains(m.Cookies[0].String(), "SECRETV") {
		t.Fatalf("leak: %+v", m.Cookies[0])
	}
}

func TestLogin_HeuristicPrefersExactAndSubmit(t *testing.T) {
	var rec FormSubmission
	fb := loginBrowser([]FormField{
		{Selector: "#search", Name: "q", Type: "text", Placeholder: "Search users"},
		{Selector: "#u", Name: "username", Type: "text"},
		{Selector: "#pw", Type: "password"},
		{Selector: "#show", Type: "button"},
		{Selector: "#go", Type: "submit"},
	}, &rec)
	if _, err := Login(context.Background(), fb, config.LoginSpec{URL: loginURL, Username: "a", Password: "b"}); err != nil {
		t.Fatal(err)
	}
	if rec.UserSelector != "#u" || rec.SubmitSelector != "#go" {
		t.Fatalf("submission: %+v", rec)
	}
	// plain button used only when no submit exists
	rec = FormSubmission{}
	fb = loginBrowser([]FormField{{Selector: "#u", Name: "email", Type: "email"}, {Selector: "#pw", Type: "password"}, {Selector: "#b", Type: "button"}}, &rec)
	if _, err := Login(context.Background(), fb, config.LoginSpec{URL: loginURL, Username: "a", Password: "b"}); err != nil {
		t.Fatal(err)
	}
	if rec.SubmitSelector != "#b" {
		t.Fatalf("submission: %+v", rec)
	}
}

func TestLogin_ExpandsEnvCredentials(t *testing.T) {
	t.Setenv("BR_TEST_PW", "s3cret")
	var rec FormSubmission
	fb := loginBrowser([]FormField{{Selector: "#u", Name: "user"}, {Selector: "#pw", Type: "password"}}, &rec)
	if _, err := Login(context.Background(), fb, config.LoginSpec{URL: loginURL, Username: "a", Password: "${BR_TEST_PW}"}); err != nil {
		t.Fatal(err)
	}
	if rec.PassValue != "s3cret" {
		t.Fatalf("env not expanded: %+v", rec)
	}
	_, err := Login(context.Background(), fb, config.LoginSpec{URL: loginURL, Username: "a", Password: "${BR_TEST_UNSET_X}"})
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("expected unset-var error, got %v", err)
	}
}

func TestLogin_EmptySessionIsError(t *testing.T) {
	fb := NewFakeBrowser(map[string]FakePage{loginURL: {Form: []FormField{{Selector: "#u", Name: "user"}, {Selector: "#pw", Type: "password"}}}})
	if _, err := Login(context.Background(), fb, config.LoginSpec{URL: loginURL, Username: "a", Password: "b"}); err == nil {
		t.Fatal("expected error for empty session")
	}
}

func TestSessionChanged_RequiresNewOrChangedCredential(t *testing.T) {
	anon := Session{Cookies: []*http.Cookie{{Name: "csrf", Value: "1", Domain: "h", Path: "/"}}}
	if sessionChanged(anon, anon) {
		t.Fatal("pre-existing cookie must not count as login")
	}
	if sessionChanged(Session{}, Session{}) {
		t.Fatal("empty is not a login")
	}
	withSid := Session{Cookies: append([]*http.Cookie{{Name: "sid", Value: "x", Domain: "h", Path: "/"}}, anon.Cookies...)}
	if !sessionChanged(anon, withSid) {
		t.Fatal("new cookie should count")
	}
	rotated := Session{Cookies: []*http.Cookie{{Name: "csrf", Value: "2", Domain: "h", Path: "/"}}}
	if !sessionChanged(anon, rotated) {
		t.Fatal("changed cookie should count")
	}
	if !sessionChanged(Session{}, Session{BearerToken: "t"}) {
		t.Fatal("new bearer should count")
	}
	if !sessionChanged(Session{}, Session{LocalStorage: map[string]string{"k": "v"}}) {
		t.Fatal("new storage entry should count")
	}
}

func TestInferBearer_DeterministicPriority(t *testing.T) {
	local := map[string]string{"id_token": "IDT", "access_token": "ACC", "user": `{"a":1}`, "z_jwt": "ZJ"}
	for i := 0; i < 20; i++ {
		if got := inferBearer(local, nil); got != "ACC" {
			t.Fatalf("got %q want ACC", got)
		}
	}
	if got := inferBearer(map[string]string{"token": `{"x":1}`}, map[string]string{"auth_token": "Bearer S"}); got != "S" {
		t.Fatalf("got %q", got)
	}
}

func TestLoginWithBaseline_ReturnsPreAuthAndSession(t *testing.T) {
	fb := NewFakeBrowser(map[string]FakePage{loginURL: {
		Form:           []FormField{{Selector: "#u", Name: "user"}, {Selector: "#pw", Type: "password"}},
		PreAuthSession: Session{Cookies: []*http.Cookie{{Name: "SID", Value: "anon"}}},
		LoginSession:   Session{Cookies: []*http.Cookie{{Name: "SID", Value: "authed"}}},
	}})
	res, err := LoginWithBaseline(context.Background(), fb, config.LoginSpec{URL: loginURL, Username: "a", Password: "b"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.PreAuth.Cookies) != 1 || res.PreAuth.Cookies[0].Value != "anon" {
		t.Fatalf("PreAuth: %+v", res.PreAuth)
	}
	if len(res.Session.Cookies) != 1 || res.Session.Cookies[0].Value != "authed" {
		t.Fatalf("Session: %+v", res.Session)
	}
}

func TestLoginWithBaseline_PreAuthEqualsSessionWhenNoRotation(t *testing.T) {
	anon := Session{Cookies: []*http.Cookie{{Name: "SID", Value: "anon"}}}
	fb := NewFakeBrowser(map[string]FakePage{loginURL: {
		Form:           []FormField{{Selector: "#u", Name: "user"}, {Selector: "#pw", Type: "password"}},
		PreAuthSession: anon,
		LoginSession:   anon,
	}})
	res, err := LoginWithBaseline(context.Background(), fb, config.LoginSpec{URL: loginURL, Username: "a", Password: "b"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.PreAuth.Cookies) != 1 || res.PreAuth.Cookies[0].Value != "anon" {
		t.Fatalf("PreAuth: %+v", res.PreAuth)
	}
	if len(res.Session.Cookies) != 1 || res.Session.Cookies[0].Value != "anon" {
		t.Fatalf("Session: %+v", res.Session)
	}
}

func TestLogin_WrapperStillReturnsSession(t *testing.T) {
	fb := loginBrowser([]FormField{{Selector: "#u", Name: "user"}, {Selector: "#pw", Type: "password"}}, &FormSubmission{})
	sess, err := Login(context.Background(), fb, config.LoginSpec{URL: loginURL, Username: "a", Password: "b"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sess.Cookies) != 1 || sess.Cookies[0].Value != "SECRETCOOKIE123" || sess.BearerToken != "SECRETBEARER456" {
		t.Fatalf("session: %+v", sess)
	}
}

type plainBrowser struct{ Browser }

func TestInjectAccount_UnsupportedBrowserErrors(t *testing.T) {
	if err := InjectAccount(plainBrowser{}, config.Account{}, "app.test"); err == nil {
		t.Fatal("expected error for browser without session injection")
	}
}
