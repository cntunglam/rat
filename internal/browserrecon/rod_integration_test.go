//go:build browser_integration

package browserrecon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/policy"
)

func liveOptions(t *testing.T, inScopeHost string) Options {
	t.Helper()
	pol := policy.New(config.Scope{InScope: []string{inScopeHost}}, config.PolicyConfig{})
	budget := httpengine.New(nil, pol, 1000)
	return Options{Pol: pol, Budget: budget}
}

func hostOf(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Hostname()
}

func TestRodBrowser_Live(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<a href="/x">x</a><script>var a=1</script>`))
	}))
	defer srv.Close()
	b, err := NewRodBrowser(liveOptions(t, hostOf(t, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	p, err := b.Render(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Links()) != 1 {
		t.Fatalf("links: %v", p.Links())
	}
}

// TestRodBrowser_RenderWaitsForNetworkIdle is the real-timing proof for Render's
// settle wait: the page keeps the network busy for ~1.2s after the load event and
// appends a link on its third XHR, so the DOM is only complete once the network
// has gone quiet — this is the runtime API surface Harvest exists to capture.
// Requires a local Chrome:
//
//	go test -tags browser_integration ./internal/browserrecon -run RenderWaitsForNetworkIdle
func TestRodBrowser_RenderWaitsForNetworkIdle(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/ping") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		// One XHR every 200ms, six times: the network is never quiet for the
		// 500ms idle window until after the late link is appended (third tick),
		// and the whole sequence stays well inside the 5s cap.
		_, _ = w.Write([]byte(`<html><body><script>
			var n = 0;
			var timer = setInterval(function () {
				n++;
				fetch('/api/ping?n=' + n).catch(function () {});
				if (n === 3) {
					var a = document.createElement('a');
					a.href = '/late-route';
					document.body.appendChild(a);
				}
				if (n >= 6) { clearInterval(timer); }
			}, 200);
		</script></body></html>`))
	}))
	defer srv.Close()

	b, err := NewRodBrowser(liveOptions(t, hostOf(t, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	start := time.Now()
	p, err := b.Render(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)

	var lateLink bool
	for _, l := range p.Links() {
		if strings.Contains(l, "/late-route") {
			lateLink = true
		}
	}
	if !lateLink {
		t.Fatalf("the link appended after the load event was missed (DOM snapshot taken too early): %v", p.Links())
	}
	pings := 0
	for _, req := range p.InterceptedRequests() {
		if strings.Contains(req.URL, "/api/ping") {
			pings++
		}
	}
	if pings == 0 {
		t.Fatalf("post-load bootstrap XHRs were missed: %+v", p.InterceptedRequests())
	}
	if elapsed < renderIdleWindow {
		t.Fatalf("Render returned in %s: it cannot have waited for network idle", elapsed)
	}
	t.Logf("settled in %s; %d post-load XHR(s) and the late link captured", elapsed, pings)
}

// TestRodBrowser_RenderCapturesPreLoadRequests covers the other half of the
// settle wait: a bootstrap request issued while the document is still parsing.
// Such a request is in flight when the load event fires and resolves after it, so
// the idle listener has to be armed before the navigation to count it — rod only
// sees the requests announced after the listener registers. The link the response
// callback appends is the DOM proof that the wait covered it. Requires a local
// Chrome:
//
//	go test -tags browser_integration ./internal/browserrecon -run RenderCapturesPreLoadRequests
func TestRodBrowser_RenderCapturesPreLoadRequests(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/bootstrap" {
			time.Sleep(1500 * time.Millisecond) // in flight across the load event
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"route":"/late-route"}`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><script>
			fetch('/api/bootstrap').then(function (r) { return r.json(); }).then(function (d) {
				var a = document.createElement('a');
				a.href = d.route;
				document.body.appendChild(a);
			}).catch(function () {});
		</script></body></html>`))
	}))
	defer srv.Close()

	b, err := NewRodBrowser(liveOptions(t, hostOf(t, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	p, err := b.Render(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	var bootstrap bool
	for _, req := range p.InterceptedRequests() {
		if strings.Contains(req.URL, "/api/bootstrap") {
			bootstrap = true
		}
	}
	if !bootstrap {
		t.Fatalf("the request issued before the load event was not captured: %+v", p.InterceptedRequests())
	}
	var lateLink bool
	for _, l := range p.Links() {
		if strings.Contains(l, "/late-route") {
			lateLink = true
		}
	}
	if !lateLink {
		t.Fatalf("the link appended by the pre-load request's callback was missed: %v", p.Links())
	}
}
