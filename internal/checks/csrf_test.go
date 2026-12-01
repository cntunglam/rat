package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/browserrecon"
	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
)

func ck(name string, ss http.SameSite) *http.Cookie {
	return &http.Cookie{Name: name, Value: "SECRETVALUE", SameSite: ss}
}

func TestCSRFConcern(t *testing.T) {
	post := browserrecon.Form{Action: "https://app.test/transfer", Method: "POST", Fields: []string{"to", "amount"}}
	tests := []struct {
		name    string
		form    browserrecon.Form
		cookies []*http.Cookie
		want    bool
	}{
		{"post no token none session", post, []*http.Cookie{ck("sessionid", http.SameSiteNoneMode)}, true},
		{"token present", browserrecon.Form{Action: post.Action, Method: "POST", Fields: []string{"to", "_csrf"}}, []*http.Cookie{ck("sessionid", http.SameSiteNoneMode)}, false},
		{"session lax", post, []*http.Cookie{ck("sessionid", http.SameSiteLaxMode)}, false},
		{"none on non-session cookie", post, []*http.Cookie{ck("theme", http.SameSiteNoneMode)}, false},
		{"no session cookie", post, nil, false},
		{"get form", browserrecon.Form{Action: post.Action, Method: "GET", Fields: []string{"q"}}, []*http.Cookie{ck("sessionid", http.SameSiteNoneMode)}, false},
		{"two session cookies lax and none", post, []*http.Cookie{ck("sid", http.SameSiteLaxMode), ck("sessionid", http.SameSiteNoneMode)}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, ok := CSRFConcern(tc.form, tc.cookies)
			if ok != tc.want {
				t.Fatalf("ok=%v want %v", ok, tc.want)
			}
			if !ok {
				return
			}
			if f.Class != "csrf" || f.Verification != "concern" || !f.Unverified || f.Severity != "medium" {
				t.Fatalf("bad finding: %+v", f)
			}
			if f.Endpoint != post.Action {
				t.Fatalf("endpoint %q", f.Endpoint)
			}
			note := f.Evidence[0].Note
			if !strings.Contains(note, post.Action) || !strings.Contains(note, "sessionid") || strings.Contains(note, "SECRETVALUE") {
				t.Fatalf("bad note: %q", note)
			}
		})
	}
}

func TestHasCSRFToken(t *testing.T) {
	yes := []string{"csrf_token", "Authenticity_Token", "__RequestVerificationToken", "csrfmiddlewaretoken", "_csrf", "xsrf_token", "_token", "my-CSRF-field", "X-XSRF", "authenticity", "requestverificationtoken2"}
	for _, n := range yes {
		if !hasCSRFToken([]string{"email", n}) {
			t.Errorf("%q should count as token", n)
		}
	}
	for _, f := range [][]string{nil, {"email"}, {"token"}, {"email", "password", "amount"}} {
		if hasCSRFToken(f) {
			t.Errorf("%v should not count as token", f)
		}
	}
}

func TestSessionCookieSameSiteNone(t *testing.T) {
	if n, ok := sessionCookieSameSiteNone([]*http.Cookie{ck("SessionID", http.SameSiteNoneMode)}); !ok || n != "SessionID" {
		t.Fatalf("got %q %v", n, ok)
	}
	for _, ss := range []http.SameSite{http.SameSiteDefaultMode, http.SameSiteLaxMode, http.SameSiteStrictMode, 0} {
		if _, ok := sessionCookieSameSiteNone([]*http.Cookie{ck("sessionid", ss)}); ok {
			t.Errorf("SameSite %v must not qualify", ss)
		}
	}
	if _, ok := sessionCookieSameSiteNone([]*http.Cookie{nil}); ok {
		t.Error("nil cookie")
	}
}

func TestCheckCSRF(t *testing.T) {
	const evil = "https://evil.example"
	cases := []struct {
		name    string
		handler func(self string) http.HandlerFunc
		want    bool
	}{
		{"accepts any origin", func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"status":"ok","saved":true}`)) }
		}, true},
		{"403 on foreign origin", func(self string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Origin") != self {
					http.Error(w, "forbidden", 403)
					return
				}
				_, _ = w.Write([]byte(`{"status":"ok"}`))
			}
		}, false},
		{"200 denied body", func(self string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Origin") != self {
					_, _ = w.Write([]byte("CSRF denied: bad origin"))
					return
				}
				_, _ = w.Write([]byte(`{"status":"ok","saved":true}`))
			}
		}, false},
		{"control unauthorized", func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 401) }
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tc.handler(srv.URL)(w, r)
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
			eng := httpengine.New(nil, pol, 1000)
			fv := browserrecon.FormValues{Action: srv.URL + "/save", Method: "POST",
				Fields: map[string]string{"name": "bob", "csrf_token": "TOKENVALUE"}}
			f, err := CheckCSRF(context.Background(), eng, fv, []*http.Cookie{{Name: "sessionid", Value: "SECRETVALUE"}}, evil)
			if err != nil {
				t.Fatal(err)
			}
			if (f.Class == CSRFCheckID) != tc.want {
				t.Fatalf("finding=%+v want proven=%v", f, tc.want)
			}
			if tc.want {
				if f.Severity != "high" || f.Unverified || f.Verification != "" || f.Endpoint != fv.Action {
					t.Errorf("bad finding: %+v", f)
				}
				all := f.Title + f.Consequence
				for _, e := range f.Evidence {
					all += e.Note + e.Request.Body + e.Request.Headers["Cookie"]
				}
				if !strings.Contains(all, evil) || !strings.Contains(all, "csrf_token") {
					t.Errorf("evidence should name origin and token field: %s", all)
				}
				if strings.Contains(all, "SECRETVALUE") || strings.Contains(all, "TOKENVALUE") {
					t.Errorf("secret value leaked: %s", all)
				}
			}
		})
	}
}
