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
