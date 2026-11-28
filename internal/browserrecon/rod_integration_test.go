//go:build browser_integration

package browserrecon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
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
