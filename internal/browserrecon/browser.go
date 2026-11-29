// Package browserrecon drives a headless browser to discover client-side
// attack surface. The Browser abstraction is injectable so callers and tests
// can use a fake instead of a real Chrome.
package browserrecon

import (
	"context"
	"net/http"
)

// Request is a network request observed while rendering a page.
type Request struct {
	Method, URL  string
	ResourceType string
}

// ScriptBody is a JavaScript resource fetched by the page.
type ScriptBody struct {
	URL, Body string
}

// Session captures client-side session state after rendering.
type Session struct {
	Cookies      []*http.Cookie
	LocalStorage map[string]string
	BearerToken  string
}

// LoginRequest is the real credential-bearing request captured in the browser
// during a login submit, so a later check can replay it (e.g. to test for
// missing login rate-limiting). Body holds the actual submitted credentials
// (username and password) and MUST NOT be logged, printed, or placed in an
// error; keep it local, exactly as auth.go / config.LoginSpec.String() redact.
type LoginRequest struct {
	URL, Method, ContentType, Body string
	Headers                        map[string]string
	UserField                      string
	// SubmittedUser is the username value that was submitted in this login (the
	// same value selectLoginRequest matched inside Body). A username is not a
	// secret like the password — and it already lives inside Body — so a replay
	// check may read it to rewrite the body robustly; it must still never be
	// logged, printed, or placed in an error.
	SubmittedUser string
	HasCSRF       bool
}

// capturedReq is one request the interceptor observed while login-capture was
// armed around a submit. It is in-scope by construction (only allowed requests
// are captured) and its Body may carry the password, so it is kept local and
// never logged. selectLoginRequest reduces a slice of these to a LoginRequest.
type capturedReq struct {
	Method, URL, ContentType, Body string
	Headers                        map[string]string
}

// Page is the result of rendering a URL.
type Page interface {
	InterceptedRequests() []Request
	Links() []string
	Scripts() []ScriptBody
	Forms() []Form
	Session() Session
}

// Browser renders pages. Implementations must be safe to Close once.
type Browser interface {
	Render(ctx context.Context, url string) (Page, error)
	Close() error
}
