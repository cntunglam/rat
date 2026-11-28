//go:build browser_integration

package browserrecon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// A GET and a POST form share action="/search". Discovery must submit only the
// GET form and never produce a POST request.
func TestRodBrowser_FormsDriveGetOnly(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	var mu sync.Mutex
	var gets, posts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/search" {
			mu.Lock()
			if r.Method == http.MethodPost {
				posts++
			} else if r.URL.RawQuery != "" {
				gets++
			}
			mu.Unlock()
			_, _ = w.Write([]byte(`<p>results</p>`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<form method="post" action="/search"><input name="q"><input type="submit"></form>` +
			`<form method="get" action="/search"><input name="q" value="a"><input type="submit"></form>`))
	}))
	defer srv.Close()
	rb, err := NewRodBrowser(liveOptions(t, hostOf(t, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	defer rb.Close()

	snap, err := rb.Render(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	fs := snap.Forms()
	if len(fs) != 2 || fs[0].Index != 0 || fs[0].Method != "post" || fs[0].Action != "/search" ||
		fs[1].Index != 1 || fs[1].Method != "get" || len(fs[1].Fields) != 1 || fs[1].Fields[0] != "q" {
		t.Fatalf("forms = %+v", fs)
	}

	lr, ok := rb.(LiveRenderer)
	if !ok {
		t.Fatal("rod browser is not a LiveRenderer")
	}
	live, err := lr.RenderLive(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	if _, err := DriveForms(context.Background(), live, srv.URL); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if posts != 0 {
		t.Fatalf("POST form was submitted %d time(s) during discovery", posts)
	}
	if gets != 1 {
		t.Fatalf("GET form submissions = %d, want 1", gets)
	}
}
