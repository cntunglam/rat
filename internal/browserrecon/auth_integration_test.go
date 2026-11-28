//go:build browser_integration

package browserrecon

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
)

type seenReq struct{ cookie, auth string }

// loginFixture serves a login form (action configurable), a POST /login that
// sets an HttpOnly session cookie on correct credentials, and /home which
// records the Cookie/Authorization it receives.
type loginFixture struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen []seenReq
}

func newLoginFixture(t *testing.T, action string) *loginFixture {
	t.Helper()
	f := &loginFixture{}
	form := func(w http.ResponseWriter) {
		fmt.Fprintf(w, `<!doctype html><form method="POST" action=%q>`+
			`<input name="q" placeholder="Search users">`+
			`<input name="username" type="text"><input name="password" type="password">`+
			`<button type="button">Show password</button><button type="submit">Sign in</button></form>`, action)
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodGet:
			form(w)
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			_ = r.ParseForm()
			if r.Form.Get("username") == "alice" && r.Form.Get("password") == "right" {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "HTTPONLYSESSION", Path: "/", HttpOnly: true})
				http.Redirect(w, r, "/home", http.StatusSeeOther)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			form(w)
		case r.URL.Path == "/home":
			c, _ := r.Cookie("sid")
			s := seenReq{auth: r.Header.Get("Authorization")}
			if c != nil {
				s.cookie = c.Value
			}
			f.mu.Lock()
			f.seen = append(f.seen, s)
			f.mu.Unlock()
			_, _ = w.Write([]byte("<h1>home</h1>"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func authBrowser(t *testing.T, host string) Browser {
	t.Helper()
	b, err := NewRodBrowser(liveOptions(t, host))
	if err != nil {
		t.Skipf("no browser: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func TestLoginLive_CapturesHttpOnlyCookie(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	f := newLoginFixture(t, "/login")
	b := authBrowser(t, hostOf(t, f.srv.URL))
	sess, err := Login(context.Background(), b, config.LoginSpec{URL: f.srv.URL + "/login", Username: "alice", Password: "right"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range sess.Cookies {
		if c.Name == "sid" && c.Value == "HTTPONLYSESSION" && c.HttpOnly {
			found = true
		}
	}
	if !found {
		t.Fatalf("HttpOnly cookie not captured: %+v", sess.Cookies)
	}
}

func TestLoginLive_WrongCredentialsIsError(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	f := newLoginFixture(t, "/login")
	b := authBrowser(t, hostOf(t, f.srv.URL))
	sess, err := Login(context.Background(), b, config.LoginSpec{URL: f.srv.URL + "/login", Username: "alice", Password: "wrong"})
	if err == nil {
		t.Fatalf("wrong credentials must error, got session %+v", sess)
	}
}

func TestLoginLive_OffScopeFormActionHoldsGate(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	withOffscopeResolver(t)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	offLn := &countingListener{Listener: rawLn}
	offSrv := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
	go func() { _ = offSrv.Serve(offLn) }()
	t.Cleanup(func() { _ = offSrv.Close() })
	port := rawLn.Addr().(*net.TCPAddr).Port

	f := newLoginFixture(t, fmt.Sprintf("http://offscope.test:%d/login", port))
	b := authBrowser(t, hostOf(t, f.srv.URL))
	if _, err := Login(context.Background(), b, config.LoginSpec{URL: f.srv.URL + "/login", Username: "alice", Password: "right"}); err == nil {
		t.Fatal("login with an off-scope form action must error")
	}
	if n := offLn.n.Load(); n != 0 {
		t.Fatalf("%d connection(s) reached the off-scope listener during login", n)
	}
}

func TestInjectAccountLive_CookieAndBearerReachInScopeServer(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	f := newLoginFixture(t, "/login")
	host := hostOf(t, f.srv.URL)
	b := authBrowser(t, host)
	acct := config.Account{ID: "alice", BearerToken: "INJECTEDTOKEN", Cookies: map[string]string{"sid": "INJECTEDCOOKIE"}}
	if err := InjectAccount(b, acct, host); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Render(context.Background(), f.srv.URL+"/home"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.seen) == 0 {
		t.Fatal("in-scope server saw no /home request")
	}
	got := f.seen[len(f.seen)-1]
	if got.cookie != "INJECTEDCOOKIE" {
		t.Fatalf("cookie not delivered: %+v", got)
	}
	if got.auth != "Bearer INJECTEDTOKEN" {
		t.Fatalf("bearer not delivered on allowed request: %+v", got)
	}
}

// newMultiAccountFixture sets an anonymous cookie on the login page and a
// per-user session cookie on success; it records the Cookie/Authorization
// headers of every POST /login so cross-account bleed is observable. With
// silentFail, a POST returns a page with NO password field and sets nothing new.
func newMultiAccountFixture(t *testing.T, silentFail bool) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var posts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodGet:
			http.SetCookie(w, &http.Cookie{Name: "anon", Value: "1", Path: "/"})
			_, _ = w.Write([]byte(`<!doctype html><form method="POST" action="/login"><input name="username"><input name="password" type="password"><button type="submit">Go</button></form>`))
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			mu.Lock()
			posts = append(posts, r.Header.Get("Cookie")+" | auth="+r.Header.Get("Authorization"))
			mu.Unlock()
			if silentFail {
				_, _ = w.Write([]byte("<!doctype html><p>Something went wrong.</p>"))
				return
			}
			_ = r.ParseForm()
			u := r.Form.Get("username")
			http.SetCookie(w, &http.Cookie{Name: u[:1] + "_sess", Value: "S-" + u, Path: "/", HttpOnly: true})
			_, _ = w.Write([]byte("<!doctype html><p>welcome</p>"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), posts...) }
}

func TestLoginLive_AccountIsolation(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	srv, posts := newMultiAccountFixture(t, false)
	host := hostOf(t, srv.URL)
	b := authBrowser(t, host)
	ctx := context.Background()

	if _, err := Login(ctx, b, config.LoginSpec{URL: srv.URL + "/login", Username: "alice", Password: "x"}); err != nil {
		t.Fatal(err)
	}
	// A's injected credentials are also in the browser when B logs in.
	if err := InjectAccount(b, config.Account{ID: "alice", BearerToken: "A_BEARER", Cookies: map[string]string{"a_inj": "AI"}}, host); err != nil {
		t.Fatal(err)
	}
	sessB, err := Login(ctx, b, config.LoginSpec{URL: srv.URL + "/login", Username: "bob", Password: "x"})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, c := range sessB.Cookies {
		names[c.Name] = true
	}
	if !names["b_sess"] {
		t.Fatalf("B's own cookie missing: %v", names)
	}
	if names["a_sess"] || names["a_inj"] {
		t.Fatalf("A's cookies bled into B's session: %v", names)
	}
	if sessB.BearerToken == "A_BEARER" {
		t.Fatal("A's bearer bled into B's session")
	}
	ps := posts()
	last := ps[len(ps)-1]
	if strings.Contains(last, "a_sess") || strings.Contains(last, "a_inj") || strings.Contains(last, "A_BEARER") {
		t.Fatalf("B's login request carried A's credentials: %q", last)
	}
	rb := b.(*rodBrowser)
	rb.mu.Lock()
	bearer := rb.bearer
	rb.mu.Unlock()
	if bearer != "" {
		t.Fatalf("bearer not reset: %q", bearer)
	}
}

func TestLoginLive_SilentFailureWithoutNewCredentialIsError(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	srv, _ := newMultiAccountFixture(t, true)
	b := authBrowser(t, hostOf(t, srv.URL))
	sess, err := Login(context.Background(), b, config.LoginSpec{URL: srv.URL + "/login", Username: "alice", Password: "wrong"})
	if err == nil {
		t.Fatalf("expected error, got session %+v", sess)
	}
}

func TestInjectAccountLive_RefusesOutOfScopeHost(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	f := newLoginFixture(t, "/login")
	b := authBrowser(t, hostOf(t, f.srv.URL))
	err := InjectAccount(b, config.Account{Cookies: map[string]string{"sid": "x"}}, "offscope.test")
	if err == nil {
		t.Fatal("expected refusal for out-of-scope cookie domain")
	}
}
