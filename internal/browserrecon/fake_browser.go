package browserrecon

import (
	"context"
	"fmt"
)

type fakePage struct {
	Requests   []Request
	LinkList   []string
	ScriptList []ScriptBody
	Sess       Session
}

func (p fakePage) InterceptedRequests() []Request { return p.Requests }
func (p fakePage) Links() []string                { return p.LinkList }
func (p fakePage) Scripts() []ScriptBody          { return p.ScriptList }
func (p fakePage) Session() Session               { return p.Sess }

// FakeBrowser returns canned pages keyed by URL. For unit tests.
type FakeBrowser struct {
	Pages map[string]fakePage
}

func (f *FakeBrowser) Render(_ context.Context, url string) (Page, error) {
	p, ok := f.Pages[url]
	if !ok {
		return nil, fmt.Errorf("fake browser: no page for %q", url)
	}
	return p, nil
}

func (f *FakeBrowser) Close() error { return nil }
