//go:build browser_integration

package browserrecon

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/launcher/flags"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
)

// countingListener counts every accepted TCP connection. A connection reaching
// it means a request actually left the browser for the off-scope host — the
// central anti-goal. Counting connections (not HTTP requests handled) makes the
// escape assertion non-vacuous: even a bare handshake with no completed request
// is caught.
type countingListener struct {
	net.Listener
	n atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

// escapeFixture starts an off-scope counting listener and an in-scope page
// server, and maps the distinct hostname "offscope.test" to loopback via
// Chrome's host-resolver-rules (so no real DNS/network is used; the policy still
// gates on the hostname string, so offscope.test is out of scope even though it
// resolves to 127.0.0.1). The in-scope page references the off-scope host three
// ways — a <script src>, a fetch(), and a fetch() through an in-scope 302 that
// redirects to off-scope (the redirect-hop vector). bodyExtra is injected into
// the page <body> for per-test vectors (e.g. a WebSocket).
type escapeFixture struct {
	offLn   *countingListener
	offPort int
	inSrv   *httptest.Server
}

func newEscapeFixture(t *testing.T, bodyExtra string) *escapeFixture {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	offLn := &countingListener{Listener: rawLn}
	offPort := rawLn.Addr().(*net.TCPAddr).Port
	offSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("/* off-scope beacon */"))
	})}
	go func() { _ = offSrv.Serve(offLn) }()
	t.Cleanup(func() { _ = offSrv.Close() })

	beacon := fmt.Sprintf("http://offscope.test:%d/beacon.js", offPort)
	popup := fmt.Sprintf("http://offscope.test:%d/popup", offPort)
	inSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, beacon, http.StatusFound) // in-scope → off-scope 302
			return
		}
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head>`+
			`<script src=%q></script></head><body>`+
			// A _blank anchor to the off-scope host (new-target/popup vector); the
			// inline script both clicks it and calls window.open directly.
			`<a id=p href=%q target=_blank rel=noopener>p</a>`+
			`<script>`+
			`fetch(%q).catch(()=>{});`+ // direct off-scope fetch
			`fetch('/redirect').catch(()=>{});`+ // off-scope via in-scope redirect
			`try{window.open(%q,'_blank');}catch(e){}`+ // popup/new-target to off-scope
			`try{document.getElementById('p').click();}catch(e){}`+ // _blank anchor navigation
			`</script>%s</body></html>`, beacon, popup, beacon, popup, bodyExtra)
	}))
	t.Cleanup(inSrv.Close)
	return &escapeFixture{offLn: offLn, offPort: offPort, inSrv: inSrv}
}

func withOffscopeResolver(t *testing.T) {
	t.Helper()
	old := launcherHook
	launcherHook = func(l *launcher.Launcher) {
		// Map the hostname to loopback; the explicit port in each URL is kept.
		l.Set(flags.Flag("host-resolver-rules"), "MAP offscope.test 127.0.0.1")
	}
	t.Cleanup(func() { launcherHook = old })
}

func renderOnce(t *testing.T, pol *policy.Engine, url string) *rodBrowser {
	t.Helper()
	b, err := NewRodBrowser(Options{Pol: pol, Budget: httpengine.New(nil, pol, 1000)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if _, err := b.Render(context.Background(), url); err != nil {
		t.Fatal(err)
	}
	return b.(*rodBrowser)
}

// TestHijack_EscapeBlocksOffScopeHost is the escape test: real Chrome renders an
// in-scope page that reaches an off-scope host via <script src>, fetch(), an
// in-scope→off-scope 302, AND a window.open / target=_blank popup (new-target
// vector). It asserts ZERO TCP connections reached the off-scope listener, and a
// positive control proves the resource IS fetched when the host is in scope (so
// the gate, not a broken fixture, is what blocked it). The popup vector is the
// one previously only verified by asserting the block-new-web-contents flag;
// here it is proven to produce zero off-scope connections end-to-end.
//
// Skipped without Chrome; run with:
//
//	go test -tags browser_integration ./internal/browserrecon/
func TestHijack_EscapeBlocksOffScopeHost(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	withOffscopeResolver(t)
	fx := newEscapeFixture(t, "")
	inHost := hostOf(t, fx.inSrv.URL)

	// Escape case: offscope.test out of scope — every vector (script src, fetch,
	// in-scope→off-scope 302, AND window.open/_blank popup) must produce zero
	// off-scope connections. The popup/new-target path is stopped by the
	// block-new-web-contents lockdown flag before it can open a target; the rest
	// are aborted by the hijack.
	escapePol := policy.New(
		config.Scope{InScope: []string{inHost}, OutOfScope: []string{"offscope.test"}},
		config.PolicyConfig{},
	)
	rb := renderOnce(t, escapePol, fx.inSrv.URL)
	time.Sleep(750 * time.Millisecond) // let in-flight (and aborted) requests settle
	if got := fx.offLn.n.Load(); got != 0 {
		t.Fatalf("off-scope host received %d connection(s) via script/fetch/redirect/popup; expected 0 (scope/NDA breach)", got)
	}
	if rb.AbortedOutOfScope() == 0 {
		t.Fatal("expected the interceptor to record out-of-scope aborts")
	}

	// Positive control: with offscope.test IN scope the same page DOES reach the
	// off-scope listener, proving the fixture is non-vacuous.
	okPol := policy.New(config.Scope{InScope: []string{inHost, "offscope.test"}}, config.PolicyConfig{})
	renderOnce(t, okPol, fx.inSrv.URL)
	deadline := time.Now().Add(3 * time.Second)
	for fx.offLn.n.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if fx.offLn.n.Load() == 0 {
		t.Fatal("positive control: off-scope host never reached even in scope; fixture is vacuous")
	}
}

// TestHijack_KnownOpenVectorsLive is a DOCUMENTED known-limitation record, not a
// pass/fail gate. It drives the two request classes the CDP Fetch domain cannot
// pause — a WebSocket handshake and a <link rel=preconnect> — and reports how
// many off-scope connections they opened. These are the accepted residual of the
// opt-in browser-recon decision (see KnownScopeLimitation): there is no proxy and
// no egress lock, so this test never fails. It records the observed behavior so a
// future change (a flag, a proxy, a Chrome/rod update that does pause one of
// these) is visible in the log. Kept separate from the escape test, which DOES
// assert zero off-scope traffic for the HTTP/fetch/redirect classes.
func TestHijack_KnownOpenVectorsLive(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	withOffscopeResolver(t)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	offLn := &countingListener{Listener: rawLn}
	offPort := rawLn.Addr().(*net.TCPAddr).Port
	offSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})}
	go func() { _ = offSrv.Serve(offLn) }()
	defer offSrv.Close()

	inSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head>`+
			`<link rel=preconnect href="http://offscope.test:%d">`+
			`</head><body><script>`+
			`try{new WebSocket("ws://offscope.test:%d/ws")}catch(e){}`+
			`</script></body></html>`, offPort, offPort)
	}))
	defer inSrv.Close()

	pol := policy.New(
		config.Scope{InScope: []string{hostOf(t, inSrv.URL)}, OutOfScope: []string{"offscope.test"}},
		config.PolicyConfig{},
	)
	b, err := NewRodBrowser(Options{Pol: pol, Budget: httpengine.New(nil, pol, 1000)})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := b.Render(context.Background(), inSrv.URL); err != nil {
		t.Fatal(err)
	}
	time.Sleep(750 * time.Millisecond)
	got := offLn.n.Load()
	// Record, never fail: this is the accepted residual, not a regression gate.
	if got > 0 {
		t.Logf("known residual reproduced: off-scope host received %d connection(s) via "+
			"WebSocket/preconnect. CDP Fetch cannot pause these (no interceptable request, "+
			"no disabling Chrome flag). Accepted under the opt-in browser-recon decision; "+
			"operator is warned via KnownScopeLimitation.", got)
	} else {
		t.Logf("known residual did NOT reproduce (0 off-scope connections). The environment " +
			"may have blocked WebSocket/preconnect by other means, or rod/Chrome behavior " +
			"changed — re-review KnownScopeLimitation if so.")
	}
	if KnownScopeLimitation == "" {
		t.Fatal("KnownScopeLimitation must describe this residual for the operator warning")
	}
}
