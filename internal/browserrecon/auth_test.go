package browserrecon

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/cntunglam/rat/internal/config"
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

func TestLogin_EmptyAndPasswordMethodRoutePasswordFlow(t *testing.T) {
	for _, method := range []string{"", config.LoginMethodPassword} {
		var rec FormSubmission
		fb := loginBrowser([]FormField{{Selector: "#u", Name: "user"}, {Selector: "#pw", Type: "password"}}, &rec)
		sess, err := Login(context.Background(), fb, config.LoginSpec{URL: loginURL, Username: "a", Password: "b", Method: method})
		if err != nil {
			t.Fatalf("method %q: %v", method, err)
		}
		if rec.UserSelector != "#u" || rec.PassSelector != "#pw" {
			t.Fatalf("method %q routed wrong: %+v", method, rec)
		}
		if len(sess.Cookies) != 1 || sess.Cookies[0].Value != "SECRETCOOKIE123" || sess.BearerToken != "SECRETBEARER456" {
			t.Fatalf("method %q session: %+v", method, sess)
		}
	}
}

// scriptedSecret is a SecretSource returning a canned value/err and counting
// Fetch calls, so a magic-link test can supply the pasted link or token.
type scriptedSecret struct {
	val   string
	err   error
	calls int
}

func (s *scriptedSecret) Fetch(_ context.Context, _, _ string) (string, error) {
	s.calls++
	return s.val, s.err
}

const magicEmail = "user@app.test"

// magicBrowser builds a FakeBrowser serving the request-step login page and the
// given verify pages, with the pasted secret scripted on src.
func magicBrowser(src SecretSource, verify map[string]FakePage) *FakeBrowser {
	pages := map[string]FakePage{loginURL: {Form: []FormField{{Selector: "#email", Type: "email"}, {Selector: "#send", Type: "submit"}}}}
	for u, p := range verify {
		pages[u] = p
	}
	fb := NewFakeBrowser(pages)
	fb.Secrets = src
	return fb
}

func magicSpec(pattern string) config.LoginSpec {
	return config.LoginSpec{URL: loginURL, Username: magicEmail, Method: config.LoginMethodMagicLink, EmailField: "#email", RequestSubmitField: "#send", VerifyURLPattern: pattern}
}

func withCookie(name, val string) FakePage {
	return FakePage{Sess: Session{Cookies: []*http.Cookie{{Name: name, Value: val}}}}
}

// magicBrowserBaseline is magicBrowser with a scripted request-step session, so a
// test can set the pre-verification baseline the session-change gate compares.
func magicBrowserBaseline(src SecretSource, baseline Session, verify map[string]FakePage) *FakeBrowser {
	pages := map[string]FakePage{loginURL: {Form: []FormField{{Selector: "#email", Type: "email"}, {Selector: "#send", Type: "submit"}}, Sess: baseline}}
	for u, p := range verify {
		pages[u] = p
	}
	fb := NewFakeBrowser(pages)
	fb.Secrets = src
	return fb
}

func TestMagicLink_NilSourceErrors(t *testing.T) {
	fb := NewFakeBrowser(map[string]FakePage{loginURL: {}})
	_, err := Login(context.Background(), fb, magicSpec(""))
	if err == nil || !strings.Contains(err.Error(), "operator secret source") {
		t.Fatalf("want nil-source error, got %v", err)
	}
	if len(fb.Rendered) != 0 {
		t.Fatalf("no navigation expected before the source check: %v", fb.Rendered)
	}
}

func TestMagicLink_FullURLPasteNavigatesAndReturnsSession(t *testing.T) {
	verifyURL := "https://app.test/verify?token=FULLTOK123"
	src := &scriptedSecret{val: verifyURL}
	fb := magicBrowser(src, map[string]FakePage{verifyURL: withCookie("sid", "MAGICSESSION")})
	sess, err := Login(context.Background(), fb, magicSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	if len(fb.Rendered) != 2 || fb.Rendered[0] != loginURL || fb.Rendered[1] != verifyURL {
		t.Fatalf("navigation order: %v", fb.Rendered)
	}
	if len(sess.Cookies) != 1 || sess.Cookies[0].Value != "MAGICSESSION" {
		t.Fatalf("session: %+v", sess)
	}
}

func TestMagicLink_BareTokenSubstitutesPattern(t *testing.T) {
	verifyURL := "https://app.test/verify?token=BARETOK456"
	src := &scriptedSecret{val: "BARETOK456"}
	fb := magicBrowser(src, map[string]FakePage{verifyURL: withCookie("sid", "MAGICSESSION")})
	sess, err := Login(context.Background(), fb, magicSpec("https://app.test/verify?token={code}"))
	if err != nil {
		t.Fatal(err)
	}
	if len(fb.Rendered) != 2 || fb.Rendered[1] != verifyURL {
		t.Fatalf("navigation order: %v", fb.Rendered)
	}
	if len(sess.Cookies) != 1 || sess.Cookies[0].Value != "MAGICSESSION" {
		t.Fatalf("session: %+v", sess)
	}
}

func TestMagicLink_BareTokenWithoutPatternErrorsNoNavigation(t *testing.T) {
	src := &scriptedSecret{val: "BARETOK789"}
	fb := magicBrowser(src, nil)
	_, err := Login(context.Background(), fb, magicSpec(""))
	if err == nil || !strings.Contains(err.Error(), "verify_url_pattern") {
		t.Fatalf("want empty-pattern error, got %v", err)
	}
	if len(fb.Rendered) != 1 || fb.Rendered[0] != loginURL {
		t.Fatalf("only the request step should render: %v", fb.Rendered)
	}
	if strings.Contains(err.Error(), "BARETOK789") {
		t.Fatalf("error leaks the pasted token: %v", err)
	}
}

func TestMagicLink_OffScopeVerifyURLRefusedBeforeNavigation(t *testing.T) {
	verifyURL := "https://evil.test/verify?token=OFFSCOPETOK"
	src := &scriptedSecret{val: verifyURL}
	fb := magicBrowser(src, map[string]FakePage{verifyURL: withCookie("sid", "x")})
	fb.InScopeFunc = func(u string) bool { return !strings.Contains(u, "evil.test") }
	_, err := Login(context.Background(), fb, magicSpec(""))
	if err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("want off-scope refusal, got %v", err)
	}
	for _, u := range fb.Rendered {
		if u == verifyURL {
			t.Fatalf("verify URL was navigated despite being off scope: %v", fb.Rendered)
		}
	}
	if len(fb.Rendered) != 1 || fb.Rendered[0] != loginURL {
		t.Fatalf("only the request step should render: %v", fb.Rendered)
	}
	if src.calls != 1 {
		t.Fatalf("secret source Fetch calls = %d, want 1", src.calls)
	}
	if strings.Contains(err.Error(), "OFFSCOPETOK") {
		t.Fatalf("off-scope error leaks the raw token: %v", err)
	}
}

func TestMagicLink_OffScopeErrorDoesNotLeakPathToken(t *testing.T) {
	// A token carried in the URL PATH (not the query) must not survive into the
	// error: the verify URL is shown only as its scheme://host origin.
	verifyURL := "https://evil.test/verify/PATHTOKEN123"
	src := &scriptedSecret{val: verifyURL}
	fb := magicBrowser(src, map[string]FakePage{verifyURL: withCookie("sid", "x")})
	fb.InScopeFunc = func(u string) bool { return !strings.Contains(u, "evil.test") }
	_, err := Login(context.Background(), fb, magicSpec(""))
	if err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("want off-scope refusal, got %v", err)
	}
	if strings.Contains(err.Error(), "PATHTOKEN123") {
		t.Fatalf("off-scope error leaks a path-embedded token: %v", err)
	}
}

func TestMagicLink_EmptySessionIsError(t *testing.T) {
	verifyURL := "https://app.test/verify?token=EMPTYSESS"
	src := &scriptedSecret{val: verifyURL}
	fb := magicBrowser(src, map[string]FakePage{verifyURL: {}})
	_, err := Login(context.Background(), fb, magicSpec(""))
	if err == nil || !strings.Contains(err.Error(), "treating as failed") {
		t.Fatalf("want empty-session failure, got %v", err)
	}
}

func TestMagicLink_NavigationErrorRedactsURLAndToken(t *testing.T) {
	// The verify page is absent from Pages, so the fake Render error echoes the
	// raw verify URL (which embeds the token): the returned error must carry
	// neither the raw URL nor the token.
	src := &scriptedSecret{val: "SECRETTOKENXYZ"}
	fb := magicBrowser(src, nil)
	verifyURL := "https://app.test/verify?token=SECRETTOKENXYZ"
	_, err := Login(context.Background(), fb, magicSpec("https://app.test/verify?token={code}"))
	if err == nil {
		t.Fatal("want navigation error")
	}
	if strings.Contains(err.Error(), "SECRETTOKENXYZ") || strings.Contains(err.Error(), verifyURL) {
		t.Fatalf("navigation error leaks the URL or token: %v", err)
	}
}

func TestMagicLink_FullURLNavigationErrorRedacts(t *testing.T) {
	// A full-URL paste whose verify page is absent exercises redactMagicErr's
	// URL-replacement branch: the pasted value IS the verify URL, so the Render
	// error must carry neither the raw URL nor its embedded token.
	verifyURL := "https://app.test/verify?token=FULLNAVTOK"
	src := &scriptedSecret{val: verifyURL}
	fb := magicBrowser(src, nil)
	_, err := Login(context.Background(), fb, magicSpec(""))
	if err == nil {
		t.Fatal("want navigation error")
	}
	if strings.Contains(err.Error(), "FULLNAVTOK") || strings.Contains(err.Error(), verifyURL) {
		t.Fatalf("navigation error leaks the URL or token: %v", err)
	}
}

func TestMagicLink_PreAuthBaselineReturned(t *testing.T) {
	verifyURL := "https://app.test/verify?token=NEWSESSTOK"
	src := &scriptedSecret{val: verifyURL}
	baseline := Session{Cookies: []*http.Cookie{{Name: "sid", Value: "anon"}}}
	fb := magicBrowserBaseline(src, baseline, map[string]FakePage{verifyURL: withCookie("sid", "authed")})
	res, err := LoginWithBaseline(context.Background(), fb, magicSpec(""))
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

func TestMagicLink_NoSessionChangeIsFailure(t *testing.T) {
	// The verify page serves the same anonymous cookie the request step set, so
	// no new or changed credential appeared: the verify must be reported failed.
	verifyURL := "https://app.test/verify?token=SAMESESSTOK"
	src := &scriptedSecret{val: verifyURL}
	baseline := Session{Cookies: []*http.Cookie{{Name: "sid", Value: "anon"}}}
	fb := magicBrowserBaseline(src, baseline, map[string]FakePage{verifyURL: withCookie("sid", "anon")})
	_, err := LoginWithBaseline(context.Background(), fb, magicSpec(""))
	if err == nil || !strings.Contains(err.Error(), "no new or changed session credential") {
		t.Fatalf("want no-session-change failure, got %v", err)
	}
}

func TestMagicLink_EmptySecretErrors(t *testing.T) {
	src := &scriptedSecret{val: "  "}
	fb := magicBrowser(src, nil)
	_, err := Login(context.Background(), fb, magicSpec("https://app.test/verify?token={code}"))
	if err == nil || !strings.Contains(err.Error(), "no magic link or token") {
		t.Fatalf("want empty-secret error, got %v", err)
	}
	if len(fb.Rendered) != 1 || fb.Rendered[0] != loginURL {
		t.Fatalf("only the request step should render: %v", fb.Rendered)
	}
}

func TestResolveMagicLink(t *testing.T) {
	cases := []struct {
		name, pasted, pattern, want string
		wantErr                     bool
	}{
		{name: "http passthrough", pasted: "http://app.test/v?t=1", want: "http://app.test/v?t=1"},
		{name: "https passthrough trims", pasted: "  https://app.test/v  ", want: "https://app.test/v"},
		{name: "uppercase scheme passthrough", pasted: "HTTPS://app.test/v", want: "HTTPS://app.test/v"},
		{name: "bare token substitutes", pasted: "TOK", pattern: "https://h/verify?token={code}", want: "https://h/verify?token=TOK"},
		{name: "empty value errors", pasted: "   ", pattern: "https://h/verify?token={code}", wantErr: true},
		{name: "empty pattern errors", pasted: "TOK", pattern: "", wantErr: true},
		{name: "missing placeholder errors", pasted: "TOK", pattern: "https://h/verify", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveMagicLink(tc.pasted, tc.pattern)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

// otpSecret is a SecretSource returning a canned OTP code. On Fetch it snapshots
// the live page's state (flow calls driven so far, whether it was closed) so a
// test can prove the page was held open across the operator paste with only the
// request step driven at paste time.
type otpSecret struct {
	code string
	page *FakeLivePage

	calls         int
	flowsAtFetch  int
	closedAtFetch bool
}

func (s *otpSecret) Fetch(_ context.Context, _, _ string) (string, error) {
	s.calls++
	if s.page != nil {
		s.flowsAtFetch = len(s.page.FlowCalls)
		s.closedAtFetch = s.page.Closed
	}
	return s.code, nil
}

func otpSpec() config.LoginSpec {
	return config.LoginSpec{
		URL: loginURL, Username: magicEmail, Method: config.LoginMethodOTP,
		EmailField: "#email", RequestSubmitField: "#send",
		CodeField: "#code", CodeSubmitField: "#verify",
	}
}

func otpLiveBrowser(src SecretSource, page *FakeLivePage) *FakeLiveBrowser {
	fb := NewFakeBrowser(nil)
	fb.Secrets = src
	return &FakeLiveBrowser{FakeBrowser: fb, LivePage: page}
}

func TestOTP_NilSourceErrorsBeforeRenderLive(t *testing.T) {
	page := &FakeLivePage{CodeFieldSelector: "#code"}
	flb := &FakeLiveBrowser{FakeBrowser: NewFakeBrowser(nil), LivePage: page}
	_, err := Login(context.Background(), flb, otpSpec())
	if err == nil || !strings.Contains(err.Error(), "operator secret source") {
		t.Fatalf("want nil-source error, got %v", err)
	}
	if len(flb.LiveRendered) != 0 {
		t.Fatalf("no RenderLive expected before the source check: %v", flb.LiveRendered)
	}
}

func TestOTP_RequiresLiveBrowser(t *testing.T) {
	fb := NewFakeBrowser(nil)
	fb.Secrets = &otpSecret{code: "123456"}
	_, err := Login(context.Background(), fb, otpSpec())
	if err == nil || !strings.Contains(err.Error(), "requires a live browser") {
		t.Fatalf("want live-browser requirement error, got %v", err)
	}
}

func TestOTP_SuccessDrivesCodeAfterFetch(t *testing.T) {
	const code = "OTPCODE4242"
	page := &FakeLivePage{
		Form:              []FormField{{Selector: "#email", Type: "email"}, {Selector: "#code", Type: "text"}},
		Pre:               Session{},
		Post:              Session{Cookies: []*http.Cookie{{Name: "sid", Value: "authed"}}},
		CodeFieldSelector: "#code",
	}
	src := &otpSecret{code: code, page: page}
	flb := otpLiveBrowser(src, page)
	res, err := LoginWithBaseline(context.Background(), flb, otpSpec())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.PreAuth.Cookies) != 0 {
		t.Fatalf("PreAuth should be the empty baseline: %+v", res.PreAuth)
	}
	if len(res.Session.Cookies) != 1 || res.Session.Cookies[0].Value != "authed" {
		t.Fatalf("Session: %+v", res.Session)
	}
	if len(flb.LiveRendered) != 1 || flb.LiveRendered[0] != loginURL {
		t.Fatalf("RenderLive calls: %v", flb.LiveRendered)
	}
	// The code was fetched with only the request step driven and the page still
	// open: the single live page was held across the operator paste.
	if src.calls != 1 {
		t.Fatalf("Fetch calls = %d, want 1", src.calls)
	}
	if src.flowsAtFetch != 1 {
		t.Fatalf("at Fetch time %d flow calls had run, want 1 (request step only)", src.flowsAtFetch)
	}
	if src.closedAtFetch {
		t.Fatal("page was closed before the operator pasted the code")
	}
	if len(page.FlowCalls) != 2 {
		t.Fatalf("flow calls: %+v", page.FlowCalls)
	}
	s1 := page.FlowCalls[0]
	if len(s1.Fields) != 1 || s1.Fields[0].Selector != "#email" || s1.Fields[0].Value != magicEmail || s1.SubmitSelector != "#send" {
		t.Fatalf("step 1 (request): %+v", s1)
	}
	s2 := page.FlowCalls[1]
	if len(s2.Fields) != 1 || s2.Fields[0].Selector != "#code" || s2.Fields[0].Value != code || s2.SubmitSelector != "#verify" {
		t.Fatalf("step 2 (code): %+v", s2)
	}
	if !page.Closed {
		t.Fatal("live page must be closed on return")
	}
}

func TestOTP_ReturnsRequestStepCaptureForRateLimit(t *testing.T) {
	// The request-step submit (the identifier POST that triggers the code) must be
	// returned, so the login/OTP-request rate-limit and login-SQLi checks can
	// replay it. A nil capture silently skips those checks for every otp engagement.
	const code = "OTPCODE4242"
	page := &FakeLivePage{
		Form:              []FormField{{Selector: "#email", Type: "email"}, {Selector: "#code", Type: "text"}},
		Pre:               Session{},
		Post:              Session{Cookies: []*http.Cookie{{Name: "sid", Value: "authed"}}},
		CodeFieldSelector: "#code",
	}
	src := &otpSecret{code: code, page: page}
	flb := otpLiveBrowser(src, page)
	_, req, err := LoginWithCapture(context.Background(), flb, otpSpec())
	if err != nil {
		t.Fatal(err)
	}
	if req == nil {
		t.Fatal("otp login must return the request-step capture; nil skips the rate-limit / login-SQLi checks")
	}
	if req.SubmittedUser != magicEmail {
		t.Fatalf("returned request should be the identifier submit for %q, got SubmittedUser %q", magicEmail, req.SubmittedUser)
	}
}

func TestOTP_PasswordIncludedInRequestStep(t *testing.T) {
	const code = "PWOTP777"
	page := &FakeLivePage{
		Form:              []FormField{{Selector: "#email", Type: "email"}, {Selector: "#pw", Type: "password"}, {Selector: "#code", Type: "text"}},
		Pre:               Session{},
		Post:              Session{Cookies: []*http.Cookie{{Name: "sid", Value: "authed"}}},
		CodeFieldSelector: "#code",
	}
	src := &otpSecret{code: code, page: page}
	flb := otpLiveBrowser(src, page)
	spec := otpSpec()
	spec.Password = "hunter2"
	spec.PassField = "#pw"
	if _, err := Login(context.Background(), flb, spec); err != nil {
		t.Fatal(err)
	}
	s1 := page.FlowCalls[0]
	if len(s1.Fields) != 2 || s1.Fields[0].Selector != "#email" || s1.Fields[0].Value != magicEmail || s1.Fields[1].Selector != "#pw" || s1.Fields[1].Value != "hunter2" {
		t.Fatalf("step 1 should carry email then password: %+v", s1)
	}
}

func TestOTP_NoSessionChangeIsFailure(t *testing.T) {
	anon := Session{Cookies: []*http.Cookie{{Name: "sid", Value: "anon"}}}
	page := &FakeLivePage{
		Form:              []FormField{{Selector: "#email", Type: "email"}, {Selector: "#code", Type: "text"}},
		AfterRequest:      anon, // baseline carries the request-step cookie
		Post:              anon, // wrong code mints nothing new
		CodeFieldSelector: "#code",
	}
	src := &otpSecret{code: "NOCHANGE1", page: page}
	flb := otpLiveBrowser(src, page)
	_, err := LoginWithBaseline(context.Background(), flb, otpSpec())
	if err == nil || !strings.Contains(err.Error(), "no new or changed session credential") {
		t.Fatalf("want no-session-change failure, got %v", err)
	}
}

// TestOTP_BaselineTakenAfterRequestStep guards M1: a cookie the request step
// sets (CSRF / otp_pending / anonymous) must be part of the baseline, so a wrong
// code that mints nothing new is a failure. Under the old baseline-before-step-1
// ordering this scenario was reported as a successful login.
func TestOTP_BaselineTakenAfterRequestStep(t *testing.T) {
	csrf := Session{Cookies: []*http.Cookie{{Name: "csrf", Value: "tok"}}}
	page := &FakeLivePage{
		Form:              []FormField{{Selector: "#email", Type: "email"}, {Selector: "#code", Type: "text"}},
		Pre:               Session{}, // truly anonymous before any submit
		AfterRequest:      csrf,      // the request step sets a cookie
		Post:              csrf,      // wrong code: no new or changed credential
		CodeFieldSelector: "#code",
	}
	// Precondition: comparing the pre-submit session (Pre) to Post WOULD look like
	// a login — exactly the false positive the old ordering produced.
	if !sessionChanged(page.Pre, page.Post) {
		t.Fatal("precondition: Pre vs Post must differ so the old ordering would false-pass")
	}
	src := &otpSecret{code: "WRONGCODE1", page: page}
	flb := otpLiveBrowser(src, page)
	_, err := LoginWithBaseline(context.Background(), flb, otpSpec())
	if err == nil || !strings.Contains(err.Error(), "no new or changed session credential") {
		t.Fatalf("want no-session-change failure with the baseline taken after step 1, got %v", err)
	}
}

// TestOTP_ReadsBaselinesThroughSettledSession guards m2: otpLogin must read both
// pre and post through the retry-hardened SettledSession, so a mid-navigation
// read cannot drop the credential and mis-report a real login as failed.
func TestOTP_ReadsBaselinesThroughSettledSession(t *testing.T) {
	page := &FakeLivePage{
		Form:              []FormField{{Selector: "#email", Type: "email"}, {Selector: "#code", Type: "text"}},
		Pre:               Session{},
		AfterRequest:      Session{},
		Post:              Session{Cookies: []*http.Cookie{{Name: "sid", Value: "authed"}}},
		CodeFieldSelector: "#code",
	}
	src := &otpSecret{code: "SETTLED1", page: page}
	flb := otpLiveBrowser(src, page)
	if _, err := LoginWithBaseline(context.Background(), flb, otpSpec()); err != nil {
		t.Fatal(err)
	}
	if page.SettledCalls != 2 {
		t.Fatalf("want pre and post read through SettledSession (2 calls), got %d", page.SettledCalls)
	}
}

func TestSettledSession_FallsBackToSessionForPlainPage(t *testing.T) {
	p := FakePage{Sess: Session{BearerToken: "tok"}}
	got, ok := settledSession(context.Background(), p)
	if !ok || got.BearerToken != "tok" {
		t.Fatalf("a page without SettledSession should fall back to Session() as reliable: %+v ok=%v", got, ok)
	}
}

// TestOTP_UnreadableBaselineFailsClosed guards Fix A: an otp baseline that never
// settles (storage/bearer may be missing) must be an explicit error, never a
// baseline that lets a wrong code look like a login.
func TestOTP_UnreadableBaselineFailsClosed(t *testing.T) {
	page := &FakeLivePage{
		Form:              []FormField{{Selector: "#email", Type: "email"}, {Selector: "#code", Type: "text"}},
		Post:              Session{Cookies: []*http.Cookie{{Name: "sid", Value: "authed"}}},
		CodeFieldSelector: "#code",
		SettledUnreadable: true,
	}
	src := &otpSecret{code: "UNREAD1", page: page}
	flb := otpLiveBrowser(src, page)
	_, err := LoginWithBaseline(context.Background(), flb, otpSpec())
	if err == nil || !strings.Contains(err.Error(), "reliable pre-authentication baseline") {
		t.Fatalf("want fail-closed baseline error, got %v", err)
	}
	if src.calls != 0 {
		t.Fatalf("the code must not be requested once the baseline is unreadable; Fetch calls=%d", src.calls)
	}
}

// TestMagicLink_UnreadableBaselineFailsClosed guards Fix A for the magic-link
// request-step baseline, driven through a live request page.
func TestMagicLink_UnreadableBaselineFailsClosed(t *testing.T) {
	page := &FakeLivePage{
		Form:              []FormField{{Selector: "#email", Type: "email"}, {Selector: "#send", Type: "submit"}},
		SettledUnreadable: true,
	}
	src := &scriptedSecret{val: "https://app.test/verify?token=X"}
	fb := NewFakeBrowser(nil)
	fb.Secrets = src
	flb := &FakeLiveBrowser{FakeBrowser: fb, LivePage: page}
	_, err := LoginWithBaseline(context.Background(), flb, magicSpec(""))
	if err == nil || !strings.Contains(err.Error(), "reliable pre-authentication baseline") {
		t.Fatalf("want fail-closed baseline error, got %v", err)
	}
	if src.calls != 0 {
		t.Fatalf("the operator must not be prompted once the baseline is unreadable; Fetch calls=%d", src.calls)
	}
}

func TestSettleCapture(t *testing.T) {
	ctx := context.Background()
	authed := Session{Cookies: []*http.Cookie{{Name: "sid", Value: "ok"}}}

	t.Run("first reliable read wins without retrying", func(t *testing.T) {
		n := 0
		got, ok := settleCapture(ctx, func() (Session, bool) { n++; return authed, true })
		if !ok || n != 1 || len(got.Cookies) != 1 {
			t.Fatalf("want one reliable read, got n=%d ok=%v sess=%+v", n, ok, got)
		}
	})

	t.Run("retries then settles", func(t *testing.T) {
		n := 0
		got, ok := settleCapture(ctx, func() (Session, bool) {
			n++
			if n < 3 {
				return Session{}, false
			}
			return authed, true
		})
		if !ok || n != 3 || len(got.Cookies) != 1 {
			t.Fatalf("want settle on the 3rd read, got n=%d ok=%v sess=%+v", n, ok, got)
		}
	})

	t.Run("exhausts 5 tries and returns the last read unreliable", func(t *testing.T) {
		n := 0
		_, ok := settleCapture(ctx, func() (Session, bool) { n++; return Session{}, false })
		if ok || n != 5 {
			t.Fatalf("want 5 bounded tries and ok=false, got n=%d ok=%v", n, ok)
		}
	})

	t.Run("returns early on ctx cancel", func(t *testing.T) {
		cctx, cancel := context.WithCancel(context.Background())
		cancel()
		n := 0
		_, ok := settleCapture(cctx, func() (Session, bool) { n++; return Session{}, false })
		if ok || n != 1 {
			t.Fatalf("a cancelled ctx must stop after the first read, got n=%d ok=%v", n, ok)
		}
	})
}

func TestOTP_CodeNeverAppearsInError(t *testing.T) {
	const code = "OTPSECRET9000"
	page := &FakeLivePage{
		Form:              []FormField{{Selector: "#email", Type: "email"}, {Selector: "#code", Type: "text"}},
		Pre:               Session{},
		Post:              Session{Cookies: []*http.Cookie{{Name: "sid", Value: "authed"}}},
		CodeFieldSelector: "#code",
		CodeSubmitErr:     true,
	}
	src := &otpSecret{code: code, page: page}
	flb := otpLiveBrowser(src, page)
	_, err := Login(context.Background(), flb, otpSpec())
	if err == nil {
		t.Fatal("want code-submit error")
	}
	if strings.Contains(err.Error(), code) {
		t.Fatalf("returned error leaks the OTP code: %v", err)
	}
	if !strings.Contains(err.Error(), "submit otp code") {
		t.Fatalf("want a code-submit error message, got %v", err)
	}
	if !strings.Contains(err.Error(), maskedValue) {
		t.Fatalf("want the code masked in the error, got %v", err)
	}
}

func TestLogin_UnknownMethodErrors(t *testing.T) {
	fb := loginBrowser([]FormField{{Selector: "#u", Name: "user"}, {Selector: "#pw", Type: "password"}}, &FormSubmission{})
	_, err := Login(context.Background(), fb, config.LoginSpec{URL: loginURL, Username: "a", Password: "b", Method: "carrier_pigeon"})
	if err == nil || !strings.Contains(err.Error(), "carrier_pigeon") {
		t.Fatalf("want dispatch error naming the method, got %v", err)
	}
}

type plainBrowser struct{ Browser }

func TestInjectAccount_UnsupportedBrowserErrors(t *testing.T) {
	if err := InjectAccount(plainBrowser{}, config.Account{}, "app.test"); err == nil {
		t.Fatal("expected error for browser without session injection")
	}
}
