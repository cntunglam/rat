//go:build browser_integration

package browserrecon

import (
	"context"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
)

// TestLoginWithCaptureLive_CapturesLoginRequest drives a real Chrome login
// against the shared login fixture (form-urlencoded POST /login) and asserts the
// credential-bearing request is captured with a populated Body and a
// Content-Type. The captured Body carries the real password, so this test never
// logs or prints it — only the method, URL and Content-Type on failure.
func TestLoginWithCaptureLive_CapturesLoginRequest(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	f := newLoginFixture(t, "/login")
	b := authBrowser(t, hostOf(t, f.srv.URL))

	res, login, err := LoginWithCapture(context.Background(), b, config.LoginSpec{
		URL: f.srv.URL + "/login", Username: "alice", Password: "right",
	})
	if err != nil {
		t.Fatal(err)
	}
	// The post-login session guard still holds, exactly as LoginWithBaseline.
	if len(res.Session.Cookies) == 0 {
		t.Fatalf("post-login session not returned: %+v", res.Session)
	}
	if login == nil {
		t.Fatal("expected a captured login request, got nil")
	}
	if login.Method != "POST" {
		t.Fatalf("captured method = %q, want POST (url %s)", login.Method, login.URL)
	}
	// Assert the username appears in the body WITHOUT printing the body (it holds
	// the password).
	if !strings.Contains(login.Body, "alice") {
		t.Fatalf("captured body did not carry the username (method %s url %s content-type %q)", login.Method, login.URL, login.ContentType)
	}
	if !strings.Contains(strings.ToLower(login.ContentType), "form-urlencoded") {
		t.Fatalf("captured content-type = %q, want form-urlencoded", login.ContentType)
	}
	if login.UserField != "username" {
		t.Fatalf("captured UserField = %q, want username", login.UserField)
	}
	if got := headerValue(login.Headers, "Content-Type"); got == "" {
		t.Fatal("captured request has no Content-Type header")
	}
}
