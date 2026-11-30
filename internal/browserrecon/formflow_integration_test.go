//go:build browser_integration

package browserrecon

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// newResetFixture serves a password-reset form (email + submit, POST /reset)
// that has NO password field, so it exercises the generalized form-flow capture
// without the login path's password/session requirements. POST /reset always
// "succeeds" (a reset endpoint must not reveal whether the email exists).
func newResetFixture(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/forgot" && r.Method == http.MethodGet:
			fmt.Fprint(w, `<!doctype html><form method="POST" action="/reset">`+
				`<input name="email" type="email" placeholder="Email">`+
				`<button type="submit">Send reset link</button></form>`)
		case r.URL.Path == "/reset" && r.Method == http.MethodPost:
			_ = r.ParseForm()
			_, _ = w.Write([]byte("<h1>If that address exists, a link was sent.</h1>"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestCaptureFormRequestLive_CapturesResetPost drives a real Chrome submit of a
// password-reset form (email only, no password) and asserts the reset request is
// captured with the marker email in its body. The captured body may carry a CSRF
// token, so this test never prints it — only method, URL and Content-Type.
func TestCaptureFormRequestLive_CapturesResetPost(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	srv := newResetFixture(t)
	b := authBrowser(t, hostOf(t, srv.URL))

	const marker = "nobody@victim.test"
	got, err := CaptureFormRequest(context.Background(), b, FormFlowSpec{
		URL:         srv.URL + "/forgot",
		Fields:      []FormFlowField{{Value: marker}}, // empty selector => email heuristic
		MarkerValue: marker,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("expected a captured reset request, got nil")
	}
	if got.Method != "POST" {
		t.Fatalf("captured method = %q, want POST (url %s)", got.Method, got.URL)
	}
	if got.SubmittedUser != marker {
		t.Fatalf("SubmittedUser = %q, want the marker", got.SubmittedUser)
	}
	// The marker appears percent-encoded in a form-urlencoded body (@ => %40).
	// Assert WITHOUT printing the body (it may carry a CSRF token).
	if !strings.Contains(got.Body, marker) && !strings.Contains(got.Body, url.QueryEscape(marker)) {
		t.Fatalf("captured body did not carry the marker (method %s url %s content-type %q)", got.Method, got.URL, got.ContentType)
	}
	if got.UserField != "email" {
		t.Fatalf("captured UserField = %q, want email", got.UserField)
	}
}
