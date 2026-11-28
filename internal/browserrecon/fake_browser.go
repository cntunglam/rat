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

	// Login-form support (FormPage).
	Form         []FormField
	LoginSession Session         // returned by SubmitForm
	Submitted    *FormSubmission // if non-nil, receives the submission
	IndexLog     *[]int          // if non-nil, every SubmitFormByIndex index is appended

	FormList []Form // forms on the page (Page.Forms)
}

func (p FakePage) Forms() []Form { return p.FormList }

func (p FakePage) InterceptedRequests() []Request { return p.Requests }
func (p FakePage) Links() []string                { return p.LinkList }
func (p FakePage) Scripts() []ScriptBody          { return p.ScriptList }
func (p FakePage) Session() Session               { return p.Sess }

// FakeBrowser returns canned pages keyed by URL and records every Render call.
type FakeBrowser struct {
	Pages map[string]FakePage

	mu       sync.Mutex
	Rendered []string // URLs passed to Render, in call order (including misses)
	Injected Session  // last Session passed to SetSession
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

// FormFields, SubmitForm make FakePage a FormPage. Form describes the page's
// inputs; a submit returns LoginSession and, when Submitted is non-nil,
// records the submission there.
func (p FakePage) FormFields() []FormField { return p.Form }

func (p FakePage) SubmitForm(_ context.Context, sub FormSubmission) (Session, error) {
	if p.Submitted != nil {
		*p.Submitted = sub
	}
	return p.LoginSession, nil
}

// SetSession makes FakeBrowser a SessionInjector; the value is kept in Injected.
func (f *FakeBrowser) SetSession(s Session) error {
	f.mu.Lock()
	f.Injected = s
	f.mu.Unlock()
	return nil
}

// SubmitFormByIndex makes FakePage an IndexSubmitter, recording the index. Like
// the real driver it refuses a non-GET form.
func (p FakePage) SubmitFormByIndex(_ context.Context, index int) error {
	for _, f := range p.FormList {
		if f.Index == index && formMethod(f) != "GET" {
			return fmt.Errorf("fake: refusing to submit non-GET form %d", index)
		}
	}
	if p.IndexLog != nil {
		*p.IndexLog = append(*p.IndexLog, index)
	}
	return nil
}
