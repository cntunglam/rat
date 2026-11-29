package browserrecon

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
)

const (
	authedURL = "https://app.test/account"
	logoutAbs = "https://app.test/logout"
)

// postLogoutSession is the cookie set the fake serves for the logout URL.
func postLogoutSession() Session {
	return Session{Cookies: []*http.Cookie{{Name: "sid", Value: "", Domain: "app.test", Path: "/"}}}
}

// scopedFakeBrowser wraps FakeBrowser with a ScopeGuard that allows only the
// hosts in Allowed (mirrors the rod browser's InScope).
type scopedFakeBrowser struct {
	*FakeBrowser
	Allowed map[string]bool
}

func (s scopedFakeBrowser) InScope(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return s.Allowed[u.Hostname()]
}

// liveTrackingBrowser wraps FakeBrowser and also implements LiveRenderer so a
// test can assert RenderLive is NEVER called during Logout.
type liveTrackingBrowser struct {
	*FakeBrowser
	liveCalled bool
}

func (b *liveTrackingBrowser) RenderLive(_ context.Context, _ string) (LiveFormPage, error) {
	b.liveCalled = true
	return nil, errors.New("RenderLive must not be called during logout")
}

func TestLogout_FollowsDiscoveredAnchor(t *testing.T) {
	fb := NewFakeBrowser(map[string]FakePage{
		authedURL: {LinkList: []string{"/home", "/logout", "/settings"}},
		logoutAbs: {Sess: postLogoutSession()},
	})
	sess, err := Logout(context.Background(), fb, authedURL, LogoutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(sess.Cookies) != 1 || sess.Cookies[0].Name != "sid" || sess.Cookies[0].Value != "" {
		t.Fatalf("expected post-logout cookies, got %+v", sess)
	}
	// The logout URL must actually have been rendered.
	var rendered bool
	for _, u := range fb.Rendered {
		if u == logoutAbs {
			rendered = true
		}
	}
	if !rendered {
		t.Fatalf("logout url %q was never rendered; rendered=%v", logoutAbs, fb.Rendered)
	}
}

func TestLogout_HonorsConfiguredPath(t *testing.T) {
	const cfg = "/wp-login.php?action=logout&_wpnonce=abc"
	const cfgAbs = "https://app.test/wp-login.php?action=logout&_wpnonce=abc"
	fb := NewFakeBrowser(map[string]FakePage{
		authedURL: {LinkList: []string{"/home", "/settings"}}, // no logout anchor
		cfgAbs:    {Sess: postLogoutSession()},
	})
	sess, err := Logout(context.Background(), fb, authedURL, LogoutOptions{Path: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if len(sess.Cookies) != 1 || sess.Cookies[0].Value != "" {
		t.Fatalf("expected post-logout cookies, got %+v", sess)
	}
	var rendered bool
	for _, u := range fb.Rendered {
		if u == cfgAbs {
			rendered = true
		}
	}
	if !rendered {
		t.Fatalf("configured logout url %q was never rendered; rendered=%v", cfgAbs, fb.Rendered)
	}
}

func TestLogout_NoAnchorNoConfig(t *testing.T) {
	fb := NewFakeBrowser(map[string]FakePage{
		authedURL: {LinkList: []string{"/home", "/settings", "/profile"}},
	})
	_, err := Logout(context.Background(), fb, authedURL, LogoutOptions{})
	if !errors.Is(err, ErrNoLogout) {
		t.Fatalf("expected ErrNoLogout, got %v", err)
	}
}

func TestLogout_OffScopeRefused(t *testing.T) {
	const offPath = "https://evil.test/logout"
	fb := NewFakeBrowser(map[string]FakePage{
		authedURL: {LinkList: []string{"/home"}},
		offPath:   {Sess: postLogoutSession()}, // served, but must be refused before render
	})
	sb := scopedFakeBrowser{FakeBrowser: fb, Allowed: map[string]bool{"app.test": true}}
	_, err := Logout(context.Background(), sb, authedURL, LogoutOptions{Path: offPath})
	if err == nil {
		t.Fatal("expected off-scope logout to be refused")
	}
	if errors.Is(err, ErrNoLogout) {
		t.Fatalf("off-scope refusal should be distinct from ErrNoLogout: %v", err)
	}
	for _, u := range fb.Rendered {
		if u == offPath {
			t.Fatalf("off-scope logout url %q must never be rendered", offPath)
		}
	}
}

func TestLogout_DiscoveredOffScopeAnchorSkipped(t *testing.T) {
	// The only logout anchor resolves off-scope: it must be skipped, leaving no
	// usable logout target (indistinguishable from "no anchor" -> ErrNoLogout),
	// and the off-scope host must never be rendered.
	fb := NewFakeBrowser(map[string]FakePage{
		authedURL: {LinkList: []string{"https://evil.test/logout"}},
	})
	sb := scopedFakeBrowser{FakeBrowser: fb, Allowed: map[string]bool{"app.test": true}}
	_, err := Logout(context.Background(), sb, authedURL, LogoutOptions{})
	if !errors.Is(err, ErrNoLogout) {
		t.Fatalf("expected ErrNoLogout when the only anchor is off-scope, got %v", err)
	}
	for _, u := range fb.Rendered {
		if u == "https://evil.test/logout" {
			t.Fatalf("off-scope anchor %q must never be rendered", u)
		}
	}
}

func TestLogout_DiscoveryPrefersFirstInScopeAnchor(t *testing.T) {
	// An off-scope anchor precedes an in-scope one: the off-scope link is skipped
	// and the in-scope /logout is chosen and rendered.
	fb := NewFakeBrowser(map[string]FakePage{
		authedURL: {LinkList: []string{"https://evil.test/logout", "/logout"}},
		logoutAbs: {Sess: postLogoutSession()},
	})
	sb := scopedFakeBrowser{FakeBrowser: fb, Allowed: map[string]bool{"app.test": true}}
	sess, err := Logout(context.Background(), sb, authedURL, LogoutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(sess.Cookies) != 1 || sess.Cookies[0].Value != "" {
		t.Fatalf("expected post-logout cookies, got %+v", sess)
	}
	var sawLogout bool
	for _, u := range fb.Rendered {
		if u == "https://evil.test/logout" {
			t.Fatalf("off-scope anchor must never be rendered; rendered=%v", fb.Rendered)
		}
		if u == logoutAbs {
			sawLogout = true
		}
	}
	if !sawLogout {
		t.Fatalf("in-scope logout %q was never rendered; rendered=%v", logoutAbs, fb.Rendered)
	}
}

func TestLogout_UsesRenderNotRenderLive(t *testing.T) {
	fb := NewFakeBrowser(map[string]FakePage{
		authedURL: {LinkList: []string{"/logout"}},
		logoutAbs: {Sess: postLogoutSession()},
	})
	b := &liveTrackingBrowser{FakeBrowser: fb}
	if _, err := Logout(context.Background(), b, authedURL, LogoutOptions{}); err != nil {
		t.Fatal(err)
	}
	if b.liveCalled {
		t.Fatal("Logout must use Render only, never RenderLive")
	}
}
