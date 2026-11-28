package browserrecon

import (
	"context"
	"net/http"
	"testing"
)

func TestFakeBrowser_RenderReturnsPage(t *testing.T) {
	want := FakePage{
		Requests:   []Request{{Method: "GET", URL: "https://x.test/api", ResourceType: "XHR"}},
		LinkList:   []string{"https://x.test/a"},
		ScriptList: []ScriptBody{{URL: "https://x.test/app.js", Body: "var a=1"}},
		Sess:       Session{BearerToken: "tok"},
	}
	fb := NewFakeBrowser(map[string]FakePage{"https://x.test/": want})
	var b Browser = fb
	p, err := b.Render(context.Background(), "https://x.test/")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.InterceptedRequests()) != 1 || p.InterceptedRequests()[0].URL != "https://x.test/api" {
		t.Fatalf("requests: %+v", p.InterceptedRequests())
	}
	if len(p.Links()) != 1 || p.Links()[0] != "https://x.test/a" {
		t.Fatalf("links: %+v", p.Links())
	}
	if len(p.Scripts()) != 1 || p.Scripts()[0].Body != "var a=1" {
		t.Fatalf("scripts: %+v", p.Scripts())
	}
	if p.Session().BearerToken != "tok" {
		t.Fatalf("session: %+v", p.Session())
	}
	if _, err := b.Render(context.Background(), "https://missing.test/"); err == nil {
		t.Fatal("expected error for unknown page")
	}
	if len(fb.Rendered) != 2 || fb.Rendered[0] != "https://x.test/" || fb.Rendered[1] != "https://missing.test/" {
		t.Fatalf("rendered: %v", fb.Rendered)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestNewRodBrowser_BadExplicitBinPath(t *testing.T) {
	b, err := NewRodBrowser(Options{ChromePath: "/nonexistent/chrome-binary"})
	if err == nil || b != nil {
		t.Fatalf("expected error and nil browser, got %v, %v", b, err)
	}
}

func TestChromeAvailable_FalseSkipsGracefully(t *testing.T) {
	old := lookPath
	lookPath = func() (string, bool) { return "", false }
	defer func() { lookPath = old }()

	if ChromeAvailable() {
		t.Fatal("ChromeAvailable should be false when no binary found")
	}
	b, err := NewRodBrowser(Options{})
	if err == nil || b != nil {
		t.Fatalf("expected error and nil browser, got %v, %v", b, err)
	}
}

func TestSession_Shape(t *testing.T) {
	s := Session{
		Cookies:      []*http.Cookie{{Name: "sid", Value: "abc"}},
		LocalStorage: map[string]string{"k": "v"},
		BearerToken:  "tok",
	}
	if s.Cookies[0].Name != "sid" || s.Cookies[0].Value != "abc" || s.LocalStorage["k"] != "v" || s.BearerToken != "tok" {
		t.Fatalf("round trip failed: %+v", s)
	}
}
