package checks

import (
	"context"
	"io"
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
	type rec struct{ bodies []string }
	cases := []struct {
		name    string
		cookies []*http.Cookie
		handler func(self string) http.HandlerFunc
		want    bool
	}{
		{"accepts any origin", csrfSess, func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"status":"ok","saved":true}`)) }
		}, true},
		{"403 on foreign origin", csrfSess, func(self string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Origin") != self {
					http.Error(w, "forbidden", 403)
					return
				}
				_, _ = w.Write([]byte(`{"status":"ok"}`))
			}
		}, false},
		{"200 denied body", csrfSess, func(self string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Origin") != self {
					_, _ = w.Write([]byte("CSRF denied: bad origin"))
					return
				}
				_, _ = w.Write([]byte(`{"status":"ok","saved":true}`))
			}
		}, false},
		{"control unauthorized", csrfSess, func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 401) }
		}, false},
		{"both return login page (dead session)", csrfSess, func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`<html><body><form action="/login"><input name="password" type="password"></form>Please sign in</body></html>`))
			}
		}, false},
		{"both return json error", csrfSess, func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"error":"x"}`)) }
		}, false},
		{"empty cookies on public form", nil, func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"status":"ok","saved":true}`)) }
		}, false},
		{"token required (200 error body)", csrfSess, func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				if r.PostForm.Get("csrf_token") == "" {
					_, _ = w.Write([]byte(`{"error":"missing token"}`))
					return
				}
				_, _ = w.Write([]byte(`{"status":"ok","saved":true}`))
			}
		}, false},
		{"token required (403)", csrfSess, func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				if r.PostForm.Get("csrf_token") == "" {
					http.Error(w, "forbidden", 403)
					return
				}
				_, _ = w.Write([]byte(`{"status":"ok","saved":true}`))
			}
		}, false},
		{"public form (no cookie needed)", csrfSess, func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"status":"ok","saved":true}`)) }
		}, false},
		{"set-cookie and token echo in headers", csrfSess, func(string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				w.Header().Set("Set-Cookie", "sessionid=SECRETVALUE; Path=/")
				w.Header().Set("X-Echo", "t="+r.PostForm.Get("csrf_token")+" c="+r.Header.Get("Cookie"))
				_, _ = w.Write([]byte(`{"status":"ok","saved":true}`))
			}
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			var got rec
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				if !strings.HasPrefix(tc.name, "public") && !strings.Contains(r.Header.Get("Cookie"), "sessionid=SECRETVALUE") {
					http.Error(w, "login required", 401)
					return
				}
				got.bodies = append(got.bodies, string(b))
				r.Body = io.NopCloser(strings.NewReader(string(b)))
				tc.handler(srv.URL)(w, r)
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
			eng := httpengine.New(nil, pol, 1000)
			fv := browserrecon.FormValues{Action: srv.URL + "/save", Method: "POST",
				Fields: map[string]string{"name": "bob", "csrf_token": "TOKENVALUE"}}
			f, err := CheckCSRF(context.Background(), eng, fv, tc.cookies, evil)
			if err != nil {
				t.Fatal(err)
			}
			if (f.Class == CSRFCheckID) != tc.want {
				t.Fatalf("finding=%+v want proven=%v", f, tc.want)
			}
			if tc.want {
				if len(got.bodies) != 2 {
					t.Fatalf("want 2 requests, got %d", len(got.bodies))
				}
				if !strings.Contains(got.bodies[0], "csrf_token=TOKENVALUE") || !strings.Contains(got.bodies[0], "name=bob") {
					t.Errorf("control body wrong: %q", got.bodies[0])
				}
				if strings.Contains(got.bodies[1], "csrf_token") || !strings.Contains(got.bodies[1], "name=bob") {
					t.Errorf("forged body must drop token and keep other fields: %q", got.bodies[1])
				}
				if f.Severity != "high" || f.Unverified || f.Verification != "" || f.Endpoint != fv.Action {
					t.Errorf("bad finding: %+v", f)
				}
				all := f.Title + f.Consequence
				for _, e := range f.Evidence {
					all += e.Note + e.Request.Body + e.Request.Headers["Cookie"] + e.Response.Body
					for k, v := range e.Response.Headers {
						all += k + v
						if strings.EqualFold(k, "Set-Cookie") {
							t.Errorf("Set-Cookie kept in evidence: %s", v)
						}
					}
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

func TestCheckCSRFRedactsEchoedSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		_, _ = w.Write([]byte(`{"ok":true,"echo":"` + r.Header.Get("Cookie") + `"}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	eng := httpengine.New(nil, policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{}), 1000)
	fv := browserrecon.FormValues{Action: srv.URL + "/s", Method: "POST", Fields: map[string]string{"name": "bob", "csrf_token": "TOKENVALUE"}}
	f, err := CheckCSRF(context.Background(), eng, fv, csrfSess, "https://evil.example")
	if err != nil {
		t.Fatal(err)
	}
	if f.Class != CSRFCheckID {
		t.Fatalf("expected proven finding, got %+v", f)
	}
	for _, e := range f.Evidence {
		if strings.Contains(e.Response.Body, "SECRETVALUE") || strings.Contains(e.Response.Body, "TOKENVALUE") {
			t.Errorf("echoed secret leaked: %s", e.Response.Body)
		}
	}
}

var csrfSess = []*http.Cookie{{Name: "sessionid", Value: "SECRETVALUE"}}
