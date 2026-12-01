//go:build browser_integration

package browserrecon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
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

// ReadFormValues returns the hidden token and typed field and submits nothing.
func TestReadFormValues_Live(t *testing.T) {
	if !ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	var mu sync.Mutex
	var extra int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/save" || r.Method == http.MethodPost {
			mu.Lock()
			extra++
			mu.Unlock()
			_, _ = w.Write([]byte(`submitted`))
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r) // e.g. favicon: not a submission
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<form method="post" action="/save"><input type="hidden" name="_csrf" value="abc">` +
			`<input name="email" value="a@b.test"><input type="submit" name="go" value="Go"></form>`))
	}))
	defer srv.Close()
	rb, err := NewRodBrowser(liveOptions(t, hostOf(t, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	defer rb.Close()
	lr, ok := rb.(LiveRenderer)
	if !ok {
		t.Fatal("rod browser is not a LiveRenderer")
	}
	live, err := lr.RenderLive(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	fr, ok := live.(FormReader)
	if !ok {
		t.Fatal("live page is not a FormReader")
	}
	fv, err := fr.ReadFormValues(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if fv.Fields["_csrf"] != "abc" || fv.Fields["email"] != "a@b.test" || fv.Method != "post" || fv.Action != "/save" {
		t.Fatalf("fv = %+v", fv)
	}
	if _, ok := fv.Fields["go"]; ok {
		t.Fatalf("submit button should be skipped: %+v", fv)
	}
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if extra != 0 {
		t.Fatalf("form was submitted: %d extra request(s)", extra)
	}
}
