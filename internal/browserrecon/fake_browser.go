package browserrecon

import (
	"context"
	"fmt"
	"sync"
)

// FakePage is a canned Page for tests in any package.
type FakePage struct {
	Requests   []Request
	LinkList   []string
	ScriptList []ScriptBody
	Sess       Session
}

func (p FakePage) InterceptedRequests() []Request { return p.Requests }
func (p FakePage) Links() []string                { return p.LinkList }
func (p FakePage) Scripts() []ScriptBody          { return p.ScriptList }
func (p FakePage) Session() Session               { return p.Sess }

// FakeBrowser returns canned pages keyed by URL and records every Render call.
type FakeBrowser struct {
	Pages map[string]FakePage

	mu       sync.Mutex
	Rendered []string // URLs passed to Render, in call order (including misses)
}

// NewFakeBrowser builds a FakeBrowser serving the given pages.
func NewFakeBrowser(pages map[string]FakePage) *FakeBrowser {
	return &FakeBrowser{Pages: pages}
}

func (f *FakeBrowser) Render(_ context.Context, url string) (Page, error) {
	f.mu.Lock()
	f.Rendered = append(f.Rendered, url)
	f.mu.Unlock()
	p, ok := f.Pages[url]
	if !ok {
		return nil, fmt.Errorf("fake browser: no page for %q", url)
	}
	return p, nil
}

func (f *FakeBrowser) Close() error { return nil }
