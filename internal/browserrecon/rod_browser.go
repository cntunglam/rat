package browserrecon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

// lookPath locates a pre-installed Chrome/Chromium. It is a variable so tests
// can stub it. It never downloads anything.
var lookPath = launcher.LookPath

// ErrNoChrome is returned when no Chrome/Chromium binary can be found.
var ErrNoChrome = errors.New("browserrecon: no Chrome/Chromium binary found (auto-download is disabled; install Chrome or set the binary path)")

// Options configures NewRodBrowser. Task 2 extends this with scope-gate and
// budget hooks.
type Options struct {
	// BinPath is an explicit Chrome/Chromium path. When empty, the binary is
	// discovered on the local machine.
	BinPath string
}

// ChromeAvailable reports whether a local Chrome/Chromium binary exists.
func ChromeAvailable() bool {
	_, ok := lookPath()
	return ok
}

func resolveBin(opts Options) (string, error) {
	if opts.BinPath != "" {
		if _, err := os.Stat(opts.BinPath); err != nil {
			return "", fmt.Errorf("browserrecon: configured browser binary: %w", err)
		}
		return opts.BinPath, nil
	}
	p, ok := lookPath()
	if !ok || p == "" {
		return "", ErrNoChrome
	}
	return p, nil
}

type rodBrowser struct {
	browser *rod.Browser
}

// NewRodBrowser launches a headless Chrome using an already-installed binary.
// The launcher is always given an explicit Bin path, so go-rod's
// download-on-missing fallback is never reached; when no binary exists an
// error is returned instead.
func NewRodBrowser(opts Options) (Browser, error) {
	bin, err := resolveBin(opts)
	if err != nil {
		return nil, err
	}
	l := launcher.New().Bin(bin).Headless(true)
	u, err := l.Launch()
	if err != nil {
		return nil, fmt.Errorf("browserrecon: launch: %w", err)
	}
	b := rod.New().ControlURL(u)
	if err := b.Connect(); err != nil {
		l.Kill()
		return nil, fmt.Errorf("browserrecon: connect: %w", err)
	}
	return &rodBrowser{browser: b}, nil
}

func (r *rodBrowser) Close() error { return r.browser.Close() }

type rodPage struct {
	links   []string
	scripts []ScriptBody
	reqs    []Request
	sess    Session
}

func (p *rodPage) InterceptedRequests() []Request { return p.reqs }
func (p *rodPage) Links() []string                { return p.links }
func (p *rodPage) Scripts() []ScriptBody          { return p.scripts }
func (p *rodPage) Session() Session               { return p.sess }

// Render navigates to url and extracts links, inline scripts and session
// state. Request interception (scope-gated hijack) is added in Task 2.
func (r *rodBrowser) Render(ctx context.Context, url string) (Page, error) {
	page, err := r.browser.Context(ctx).Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		return nil, err
	}
	defer page.Close()
	if err := page.Navigate(url); err != nil {
		return nil, err
	}
	if err := page.WaitLoad(); err != nil {
		return nil, err
	}
	out := &rodPage{}
	res, err := page.Eval(`() => ({
		links: Array.from(document.querySelectorAll('a[href]')).map(a => a.href),
		scripts: Array.from(document.scripts).map(s => ({url: s.src, body: s.src ? '' : s.textContent})),
		ls: Object.fromEntries(Object.keys(localStorage).map(k => [k, localStorage.getItem(k)]))
	})`)
	if err != nil {
		return nil, err
	}
	for _, l := range res.Value.Get("links").Arr() {
		out.links = append(out.links, l.Str())
	}
	for _, s := range res.Value.Get("scripts").Arr() {
		out.scripts = append(out.scripts, ScriptBody{URL: s.Get("url").Str(), Body: s.Get("body").Str()})
	}
	out.sess.LocalStorage = map[string]string{}
	for k, v := range res.Value.Get("ls").Map() {
		out.sess.LocalStorage[k] = v.Str()
	}
	cookies, err := page.Cookies([]string{url})
	if err == nil {
		for _, c := range cookies {
			out.sess.Cookies = append(out.sess.Cookies, &http.Cookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path})
		}
	}
	return out, nil
}
