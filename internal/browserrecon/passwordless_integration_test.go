//go:build browser_integration

package browserrecon

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cntunglam/rat/internal/config"
)

// passwordlessBrowser builds a real rod browser scoped to host and carrying an
// operator SecretSource that pastes secret, so a passwordless flow reads a
// scripted token/code. The secret is fixed per browser, so a test that needs a
// different pasted value builds its own browser.
func passwordlessBrowser(t *testing.T, host, secret string) Browser {
	t.Helper()
	opts := liveOptions(t, host)
	opts.SecretSource = NewOperatorSecretSource(strings.NewReader(secret+"\n"), io.Discard, 0)
	b, err := NewRodBrowser(opts)
	if err != nil {
		t.Skipf("no browser: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func hasCookie(sess Session, name, value string) bool {
	for _, c := range sess.Cookies {
		if c.Name == name && c.Value == value {
			return true
		}
	}
	return false
}

func hasCookieNamed(sess Session, name string) bool {
	for _, c := range sess.Cookies {
		if c.Name == name {
			return true
		}
	}
	return false
}

// magicLinkFixture serves a three-endpoint passwordless magic-link flow on one
// host. GET /login is the email request form; POST /request records the
// submitted email and sets an anonymous "pending" cookie; GET /verify sets the
// auth cookie only when the token matches canned, and records the Cookie header
// it received so the test can prove the verify navigation reused the request
// step's jar.
type magicLinkFixture struct {
	srv         *httptest.Server
	canned      string
	mu          sync.Mutex
	requestedEm string
	verifyCooks string
}

func newMagicLinkFixture(t *testing.T, canned string) *magicLinkFixture {
	t.Helper()
	f := &magicLinkFixture{canned: canned}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<!doctype html><form method="POST" action="/request">` +
				`<input type="email" name="email"><input type="submit" value="Send"></form>`))
		case r.URL.Path == "/request" && r.Method == http.MethodPost:
			_ = r.ParseForm()
			f.mu.Lock()
			f.requestedEm = r.Form.Get("email")
			f.mu.Unlock()
			// Anonymous pre-auth cookie: it rides in the shared jar and must show
			// up on the later verify navigation, proving jar continuity.
			http.SetCookie(w, &http.Cookie{Name: "pending", Value: "1", Path: "/"})
			_, _ = w.Write([]byte("<!doctype html><p>check your email</p>"))
		case r.URL.Path == "/verify" && r.Method == http.MethodGet:
			f.mu.Lock()
			f.verifyCooks = r.Header.Get("Cookie")
			f.mu.Unlock()
			if r.URL.Query().Get("token") == f.canned {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "authed", Path: "/", HttpOnly: true})
			}
			// A bad token returns 200 with no cookie (not 401), so Render reaches
			// the session-change gate rather than failing on the status alone.
			_, _ = w.Write([]byte("<!doctype html><p>verify</p>"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// A correct magic-link token mints the auth cookie. The flow fills and submits
// the email form on a live page, then navigates the verify URL on the same
// browser; the auth cookie lands in Session and the pre-verify "pending" cookie
// is carried as PreAuth, exercising the real request->verify cookie-jar handoff.
func TestPasswordlessMagicLink_Live(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	const token = "magic-token-123"
	f := newMagicLinkFixture(t, token)
	b := passwordlessBrowser(t, hostOf(t, f.srv.URL), token)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	res, err := LoginWithBaseline(ctx, b, config.LoginSpec{
		URL:              f.srv.URL + "/login",
		Method:           config.LoginMethodMagicLink,
		Username:         "user@test",
		VerifyURLPattern: f.srv.URL + "/verify?token={code}",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasCookie(res.Session, "sid", "authed") {
		t.Fatalf("auth cookie missing from session: %+v", res.Session.Cookies)
	}
	if !hasCookieNamed(res.PreAuth, "pending") {
		t.Fatalf("pre-auth baseline missing pending cookie: %+v", res.PreAuth.Cookies)
	}
	if hasCookieNamed(res.PreAuth, "sid") {
		t.Fatalf("pre-auth baseline must not carry the auth cookie: %+v", res.PreAuth.Cookies)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.requestedEm != "user@test" {
		t.Fatalf("request step email = %q, want user@test", f.requestedEm)
	}
	if !strings.Contains(f.verifyCooks, "pending=1") {
		t.Fatalf("verify navigation did not reuse the request jar; Cookie header = %q", f.verifyCooks)
	}
}

// A wrong/stale token sets no cookie, so no credential changes between baseline
// and post-verify and the flow fails closed with no new session.
func TestPasswordlessMagicLink_WrongTokenFailsClosed(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	f := newMagicLinkFixture(t, "the-real-token")
	b := passwordlessBrowser(t, hostOf(t, f.srv.URL), "a-stale-token")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	res, err := LoginWithBaseline(ctx, b, config.LoginSpec{
		URL:              f.srv.URL + "/login",
		Method:           config.LoginMethodMagicLink,
		Username:         "user@test",
		VerifyURLPattern: f.srv.URL + "/verify?token={code}",
	})
	if err == nil {
		t.Fatalf("stale token must fail, got session %+v", res.Session)
	}
	if !strings.Contains(err.Error(), "no new or changed session credential") {
		t.Fatalf("expected session-change gate to fire, got: %v", err)
	}
}

// otpFixture serves a two-step one-time-code flow on one host, kept on a single
// live page across both submits. GET /login is the email request form; POST
// /send records the email, sets an "otp_pending" cookie, and returns the code
// form; POST /verify sets the auth cookie only when the code matches canned.
type otpFixture struct {
	srv    *httptest.Server
	canned string
	mu     sync.Mutex
	sentEm string
	gotCod string
}

func newOTPFixture(t *testing.T, canned string) *otpFixture {
	t.Helper()
	f := &otpFixture{canned: canned}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<!doctype html><form method="POST" action="/send">` +
				`<input type="email" name="email"><button type="submit" id="send">Send</button></form>`))
		case r.URL.Path == "/send" && r.Method == http.MethodPost:
			_ = r.ParseForm()
			f.mu.Lock()
			f.sentEm = r.Form.Get("email")
			f.mu.Unlock()
			// Pre-code baseline cookie set by the request step; only the code
			// submit must mint a NEW credential for success.
			http.SetCookie(w, &http.Cookie{Name: "otp_pending", Value: "1", Path: "/"})
			w.Header().Set("Content-Type", "text/html")
			// The code field arrives in this response, so the single live page
			// simply waits for the new document before filling it.
			_, _ = w.Write([]byte(`<!doctype html><form method="POST" action="/verify">` +
				`<input name="code"><button type="submit" id="verify">Verify</button></form>`))
		case r.URL.Path == "/verify" && r.Method == http.MethodPost:
			_ = r.ParseForm()
			f.mu.Lock()
			f.gotCod = r.Form.Get("code")
			f.mu.Unlock()
			if r.Form.Get("code") == f.canned {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "authed", Path: "/", HttpOnly: true})
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!doctype html><p>done</p>"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// A correct OTP code authenticates. Step 1 submits the email on a live page;
// the code field returned by /send is filled and submitted on that SAME page,
// so the request-step cookie, the code submit, and the post-verify read all
// share one browser context. Explicit selectors keep the drive deterministic.
func TestPasswordlessOTP_Live(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	const code = "483920"
	f := newOTPFixture(t, code)
	b := passwordlessBrowser(t, hostOf(t, f.srv.URL), code)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	res, err := LoginWithBaseline(ctx, b, config.LoginSpec{
		URL:                f.srv.URL + "/login",
		Method:             config.LoginMethodOTP,
		Username:           "user@test",
		EmailField:         `input[name="email"]`,
		RequestSubmitField: "#send",
		CodeField:          `input[name="code"]`,
		CodeSubmitField:    "#verify",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasCookie(res.Session, "sid", "authed") {
		t.Fatalf("auth cookie missing from session: %+v", res.Session.Cookies)
	}
	if !hasCookieNamed(res.PreAuth, "otp_pending") {
		t.Fatalf("pre-auth baseline missing otp_pending cookie: %+v", res.PreAuth.Cookies)
	}
	if hasCookieNamed(res.PreAuth, "sid") {
		t.Fatalf("pre-auth baseline must not carry the auth cookie: %+v", res.PreAuth.Cookies)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sentEm != "user@test" {
		t.Fatalf("request step email = %q, want user@test", f.sentEm)
	}
	if f.gotCod != code {
		t.Fatalf("code submit value = %q, want %q", f.gotCod, code)
	}
}
