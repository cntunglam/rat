//go:build browser_integration

package browserrecon

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
)

// reflectInnerHTMLPage reads ?q= and writes it into innerHTML — an UNESCAPED DOM
// sink where the injected `"><img onerror=...>` payload executes.
const reflectInnerHTMLPage = `<!doctype html><html><body><div id=sink></div><script>
var q=new URLSearchParams(location.search).get('q')||'';
document.getElementById('sink').innerHTML=q;
</script></body></html>`

// writeReflect serves the unescaped-innerHTML sink (optionally with an extra body
// snippet, e.g. an off-scope fetch, injected before </body>).
func writeReflect(w http.ResponseWriter, bodyExtra string) {
	w.Header().Set("Content-Type", "text/html")
	page := strings.Replace(reflectInnerHTMLPage, "</body>", bodyExtra+"</body>", 1)
	_, _ = io.WriteString(w, page)
}

// offscopeBeacon starts an off-scope counting listener and maps the distinct
// hostname "offscope.test" to loopback via Chrome's host-resolver-rules (so no
// real DNS/network is used; the policy still gates on the hostname string). It
// returns the listener (for the zero-egress assertion) and the beacon URL.
func offscopeBeacon(t *testing.T) (*countingListener, string) {
	t.Helper()
	withOffscopeResolver(t)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	offLn := &countingListener{Listener: rawLn}
	port := rawLn.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("/* off-scope beacon */"))
	})}
	go func() { _ = srv.Serve(offLn) }()
	t.Cleanup(func() { _ = srv.Close() })
	return offLn, fmt.Sprintf("http://offscope.test:%d/beacon", port)
}

// TestProbeDOMXSS_Live exercises the live DOM-XSS path on real Chrome. It is the
// MUST-FIX automated coverage for ProbeDOMXSS/CheckDOMXSS: a real browser renders
// a reflecting fixture and the check confirms (or safely does not confirm) sink
// execution, while every off-scope/budget/identity invariant holds.
//
// Skipped without Chrome; run with:
//
//	go test -tags browser_integration ./internal/browserrecon/
func TestProbeDOMXSS_Live(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}

	// 1. Hit: a ?q= reflected into innerHTML executes the marked payload.
	t.Run("hit_innerHTML", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeReflect(w, "")
		}))
		defer srv.Close()
		b, err := NewRodBrowser(liveOptions(t, hostOf(t, srv.URL)))
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()

		hit, ev, err := CheckDOMXSS(context.Background(), b, srv.URL+"/reflect", "q")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !hit {
			t.Fatal("expected a DOM-XSS hit on an innerHTML sink")
		}
		if !strings.Contains(ev.Note, "q") || !strings.Contains(ev.Note, domXSSMarkerGlobal) {
			t.Fatalf("evidence note missing param name or marker: %q", ev.Note)
		}
		if !strings.Contains(ev.Note, "domxss") {
			t.Fatalf("evidence note missing the unique marker value: %q", ev.Note)
		}
	})

	// 1b. Hit via the URL FRAGMENT: a hash-routed SPA sink reads q from
	// location.hash (#/search?q=...), the way Angular's DOM-XSS sink does. This is
	// the path the Juice Shop eval documented as unreachable before the fragment-
	// aware injectParam fix; it must now inject into the fragment and fire.
	t.Run("hit_fragment_hashroute", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<!doctype html><html><body><div id=sink></div><script>
var h=location.hash||'';var i=h.indexOf('?');
var q=i<0?'':(new URLSearchParams(h.slice(i+1)).get('q')||'');
document.getElementById('sink').innerHTML=q;
</script></body></html>`)
		}))
		defer srv.Close()
		b, err := NewRodBrowser(liveOptions(t, hostOf(t, srv.URL)))
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()

		// The driver's own seeded target shape: param q lives in the fragment query.
		hit, ev, err := CheckDOMXSS(context.Background(), b, srv.URL+"/#/search?q=", "q")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !hit {
			t.Fatal("expected a DOM-XSS hit on a fragment-fed innerHTML sink")
		}
		if !strings.Contains(ev.Request.URL, "#") || !strings.Contains(ev.Request.URL, "q=") {
			t.Fatalf("the PoC URL must inject into the fragment query: %q", ev.Request.URL)
		}
	})

	// 2. No-hit, safe sink: textContent never executes; absence is not an error.
	t.Run("no_hit_textContent", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<!doctype html><html><body><div id=sink></div><script>
document.getElementById('sink').textContent=new URLSearchParams(location.search).get('q')||'';
</script></body></html>`)
		}))
		defer srv.Close()
		b, err := NewRodBrowser(liveOptions(t, hostOf(t, srv.URL)))
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()

		hit, _, err := CheckDOMXSS(context.Background(), b, srv.URL+"/safe", "q")
		if err != nil {
			t.Fatalf("absence of a sink must not be an error: %v", err)
		}
		if hit {
			t.Fatal("textContent is a safe sink; no hit expected")
		}
	})

	// 3. No-hit, escaped: an HTML-encoded reflection neutralises the payload.
	t.Run("no_hit_escaped", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			// textContent round-trip HTML-encodes q before it reaches innerHTML.
			_, _ = io.WriteString(w, `<!doctype html><html><body><div id=sink></div><script>
var d=document.createElement('div');
d.textContent=new URLSearchParams(location.search).get('q')||'';
document.getElementById('sink').innerHTML=d.innerHTML;
</script></body></html>`)
		}))
		defer srv.Close()
		b, err := NewRodBrowser(liveOptions(t, hostOf(t, srv.URL)))
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()

		hit, _, err := CheckDOMXSS(context.Background(), b, srv.URL+"/escaped", "q")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if hit {
			t.Fatal("an HTML-encoded reflection must not be reported as a hit")
		}
	})

	// 4. Off-scope target refused before navigation: non-nil error, ZERO egress on
	// the off-scope listener, AbortedOutOfScope incremented (the I2 pre-nav guard).
	t.Run("offscope_refused_zero_egress", func(t *testing.T) {
		inSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeReflect(w, "")
		}))
		defer inSrv.Close()
		offLn, beacon := offscopeBeacon(t)
		pol := policy.New(
			config.Scope{InScope: []string{hostOf(t, inSrv.URL)}, OutOfScope: []string{"offscope.test"}},
			config.PolicyConfig{},
		)
		b, err := NewRodBrowser(Options{Pol: pol, Budget: httpengine.New(nil, pol, 1000)})
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()

		// The off-scope beacon host carries the probe target directly.
		offTarget := strings.Replace(beacon, "/beacon", "/reflect", 1)
		hit, _, err := CheckDOMXSS(context.Background(), b, offTarget, "q")
		if err == nil {
			t.Fatal("an off-scope DOM-XSS target must be refused with an error")
		}
		if hit {
			t.Fatal("a refused off-scope probe must never report a hit")
		}
		if got := offLn.n.Load(); got != 0 {
			t.Fatalf("off-scope host received %d connection(s); expected 0 (scope/NDA breach)", got)
		}
		if b.(*rodBrowser).AbortedOutOfScope() == 0 {
			t.Fatal("the off-scope refusal must increment AbortedOutOfScope")
		}
	})

	// 5. Gate holds during a hit: an in-scope vulnerable sink that also references
	// an off-scope host still reports the hit AND leaks zero off-scope connections.
	t.Run("gate_holds_during_hit", func(t *testing.T) {
		offLn, beacon := offscopeBeacon(t)
		inSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeReflect(w, fmt.Sprintf(`<script>fetch(%q).catch(function(){});</script>`, beacon))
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

		hit, _, err := CheckDOMXSS(context.Background(), b, inSrv.URL+"/reflect", "q")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !hit {
			t.Fatal("the in-scope innerHTML sink must still report a hit")
		}
		if got := offLn.n.Load(); got != 0 {
			t.Fatalf("off-scope host received %d connection(s) during a hit; expected 0", got)
		}
	})

	// 6. Identity survives: a cookie injected for the in-scope host via SetSession
	// is sent on the probe's document request (confirms newGatedPage, which does
	// NOT resetIdentity, unlike RenderLive/SetSession).
	t.Run("identity_survives", func(t *testing.T) {
		var sawCookie atomic.Bool
		inSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c, cerr := r.Cookie("sid"); cerr == nil && c.Value == "secret" {
				sawCookie.Store(true)
			}
			writeReflect(w, "")
		}))
		defer inSrv.Close()
		inHost := hostOf(t, inSrv.URL)
		b, err := NewRodBrowser(liveOptions(t, inHost))
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()

		inj, ok := b.(SessionInjector)
		if !ok {
			t.Fatal("rod browser must implement SessionInjector")
		}
		if err := inj.SetSession(Session{Cookies: []*http.Cookie{{Name: "sid", Value: "secret", Domain: inHost, Path: "/"}}}); err != nil {
			t.Fatalf("SetSession: %v", err)
		}
		if _, _, err := CheckDOMXSS(context.Background(), b, inSrv.URL+"/auth", "q"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !sawCookie.Load() {
			t.Fatal("the in-scope server must see the injected cookie on the probe request (identity must survive into the probe page)")
		}
	})

	// 7. Budget enforced: a tiny shared budget, exhausted by a prior render, denies
	// the probe's document request (zero leave), yields no hit, and the shared
	// counter reflects the charged requests (RequestsUsed rose from 0).
	t.Run("budget_enforced", func(t *testing.T) {
		var probeHits atomic.Int64
		inSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/budget-probe" {
				probeHits.Add(1)
			}
			writeReflect(w, "")
		}))
		defer inSrv.Close()
		pol := policy.New(config.Scope{InScope: []string{hostOf(t, inSrv.URL)}}, config.PolicyConfig{})
		budget := httpengine.New(nil, pol, 1) // room for exactly one request
		b, err := NewRodBrowser(Options{Pol: pol, Budget: budget})
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()

		// Charge the single unit with one render so the shared counter rises and the
		// budget is exhausted before the probe.
		if _, err := b.Render(context.Background(), inSrv.URL+"/seed"); err != nil {
			t.Fatalf("seed render: %v", err)
		}
		if budget.RequestsUsed() == 0 {
			t.Fatal("the render must charge the shared request counter")
		}

		hit, _, _ := CheckDOMXSS(context.Background(), b, inSrv.URL+"/budget-probe", "q")
		if hit {
			t.Fatal("a budget-denied document request must not yield a hit")
		}
		if got := probeHits.Load(); got != 0 {
			t.Fatalf("the probe document reached the server %d time(s); the exhausted budget must deny it (zero leave)", got)
		}
		if budget.RequestsUsed() < 1 {
			t.Fatal("probe/render requests must charge the shared counter (RequestsUsed must have risen)")
		}
	})

	// 8. Redirect-token (ties M8): an in-scope sink that 302s to a URL carrying a
	// secret in the fragment still hits, but the recorded evidence must NOT contain
	// the secret (the query/fragment is stripped from the FinalURL).
	t.Run("redirect_token_stripped", func(t *testing.T) {
		const secret = "SECRETVALUE"
		var reflectURL string
		inSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/go" {
				// Preserve the injected payload and append a fragment-borne token.
				q := r.URL.Query().Get("q")
				http.Redirect(w, r, reflectURL+"?q="+url.QueryEscape(q)+"#token="+secret, http.StatusFound)
				return
			}
			writeReflect(w, "")
		}))
		defer inSrv.Close()
		reflectURL = inSrv.URL + "/reflect"
		b, err := NewRodBrowser(liveOptions(t, hostOf(t, inSrv.URL)))
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()

		hit, ev, err := CheckDOMXSS(context.Background(), b, inSrv.URL+"/go", "q")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !hit {
			t.Fatal("the post-redirect innerHTML sink must still report a hit")
		}
		if strings.Contains(ev.Note, secret) {
			t.Fatalf("the fragment-borne token leaked into the evidence note: %q", ev.Note)
		}
	})
}
