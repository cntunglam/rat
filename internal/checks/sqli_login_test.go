package checks

import (
	"context"
	"encoding/json"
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

// loginFixture serves a JSON login at POST /rest/user/login. vulnerable=true
// authenticates when the email contains the SQL tautology; alwaysAuth=true
// authenticates every request (a broken/no-op oracle). A valid email+password is
// never sent by these tests, so a normal credential path is unneeded.
func loginFixture(t *testing.T, vulnerable, alwaysAuth bool) *httptest.Server {
	t.Helper()
	tok := makeJWT(map[string]any{"data": map[string]any{"id": float64(1)}})
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest/user/login" {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		email, _ := m["email"].(string)
		authed := alwaysAuth || (vulnerable && strings.Contains(email, "' OR 1=1--"))
		if authed {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"authentication":{"token":"` + tok + `","umail":"admin@x"}}`))
			return
		}
		http.Error(w, `{"error":"Invalid email or password."}`, http.StatusUnauthorized)
	}))
}

func engFor(t *testing.T, srv *httptest.Server) (*httpengine.Engine, browserrecon.LoginRequest) {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 1000)
	cap := browserrecon.LoginRequest{
		URL:           srv.URL + "/rest/user/login",
		Method:        "POST",
		ContentType:   "application/json",
		Body:          `{"email":"real@juice.local","password":"Pw!23456"}`,
		SubmittedUser: "real@juice.local",
	}
	return eng, cap
}

func TestCheckLoginSQLiBypass_Vulnerable(t *testing.T) {
	srv := loginFixture(t, true, false)
	defer srv.Close()
	eng, cap := engFor(t, srv)
	f, err := CheckLoginSQLiBypass(context.Background(), eng, cap)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if f.Class != "sql-injection" {
		t.Fatalf("expected a sql-injection finding, got class %q", f.Class)
	}
	if len(f.Evidence) != 2 {
		t.Errorf("expected baseline+injection evidence, got %d", len(f.Evidence))
	}
}

func TestCheckLoginSQLiBypass_Secure(t *testing.T) {
	srv := loginFixture(t, false, false) // parameterised: injection does not authenticate
	defer srv.Close()
	eng, cap := engFor(t, srv)
	f, err := CheckLoginSQLiBypass(context.Background(), eng, cap)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if f.Class != "" {
		t.Errorf("secure login must yield no finding, got %+v", f)
	}
}

func TestCheckLoginSQLiBypass_UncleanOracle(t *testing.T) {
	srv := loginFixture(t, true, true) // authenticates everyone -> baseline succeeds
	defer srv.Close()
	eng, cap := engFor(t, srv)
	f, err := CheckLoginSQLiBypass(context.Background(), eng, cap)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if f.Class != "" {
		t.Errorf("unclean oracle (bogus creds authenticate) must yield no finding, got %+v", f)
	}
}

func TestCheckLoginSQLiBypass_NoSubmittedUser(t *testing.T) {
	srv := loginFixture(t, true, false)
	defer srv.Close()
	eng, cap := engFor(t, srv)
	cap.SubmittedUser = "" // cannot build a safe replay
	f, err := CheckLoginSQLiBypass(context.Background(), eng, cap)
	if err != nil || f.Class != "" {
		t.Errorf("missing submitted user must yield no finding/no error, got f=%+v err=%v", f, err)
	}
}
