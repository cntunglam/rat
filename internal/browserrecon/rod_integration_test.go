//go:build browser_integration

package browserrecon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRodBrowser_Live(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<a href="/x">x</a><script>var a=1</script>`))
	}))
	defer srv.Close()
	b, err := NewRodBrowser(Options{})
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
