package browserrecon

import (
	"context"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
)

// LoginWithCapture against the fake browser returns the fake's deterministic
// canned *LoginRequest, so downstream tasks have input without a real browser.
func TestLoginWithCapture_FakeReturnsCannedRequest(t *testing.T) {
	url := "https://app.example.test/login"
	b := NewFakeBrowser(map[string]FakePage{
		url: {
			Form: []FormField{
				{Selector: "#u", Name: "username", Type: "text"},
				{Selector: "#p", Name: "password", Type: "password"},
			},
			LoginSession: Session{BearerToken: "SESSIONTOKEN"},
		},
	})
	res, login, err := LoginWithCapture(context.Background(), b, config.LoginSpec{URL: url, Username: "alice", Password: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Session.BearerToken != "SESSIONTOKEN" {
		t.Fatalf("SubmitResult not threaded through: %+v", res.Session)
	}
	if login == nil {
		t.Fatal("expected a canned *LoginRequest from the fake, got nil")
	}
	if login.Method != "POST" || login.UserField != "username" {
		t.Fatalf("unexpected canned login request: method=%q userField=%q", login.Method, login.UserField)
	}
	// The downstream selector must accept the fake's body as credential-bearing.
	if login.Body == "" {
		t.Fatal("canned login request has an empty body")
	}
}

// picks the POST whose body carries the submitted username; ignores GETs/other POSTs.
func TestSelectLoginRequest_PicksCredentialBearingPost(t *testing.T) {
	cands := []capturedReq{
		{Method: "GET", URL: "https://app.example.test/login", Body: ""},
		{Method: "POST", URL: "https://app.example.test/track", ContentType: "application/json", Body: `{"event":"page_view"}`},
		{Method: "POST", URL: "https://app.example.test/api/login", ContentType: "application/x-www-form-urlencoded", Body: "username=alice&password=secret"},
	}
	got := selectLoginRequest(cands, "alice")
	if got == nil {
		t.Fatal("expected the credential-bearing POST, got nil")
	}
	if got.URL != "https://app.example.test/api/login" {
		t.Fatalf("picked the wrong request: %s", got.URL)
	}
	if got.Method != "POST" {
		t.Fatalf("method = %q, want POST", got.Method)
	}
}

// Content-Type form-urlencoded vs application/json => ContentType set accordingly.
func TestSelectLoginRequest_FormVsJSONContentType(t *testing.T) {
	form := selectLoginRequest([]capturedReq{
		{Method: "POST", URL: "https://app.example.test/login", ContentType: "application/x-www-form-urlencoded; charset=UTF-8", Body: "username=alice&password=secret"},
	}, "alice")
	if form == nil || form.ContentType != "application/x-www-form-urlencoded; charset=UTF-8" {
		t.Fatalf("form ContentType not carried through: %+v", form)
	}

	// Content-Type taken from the captured header when the struct field is empty.
	json := selectLoginRequest([]capturedReq{
		{Method: "POST", URL: "https://app.example.test/login", Headers: map[string]string{"Content-Type": "application/json"}, Body: `{"username":"alice","password":"secret"}`},
	}, "alice")
	if json == nil || json.ContentType != "application/json" {
		t.Fatalf("json ContentType not derived from header: %+v", json)
	}
}

// no POST carries the username => nil.
func TestSelectLoginRequest_NilWhenNoMatch(t *testing.T) {
	cands := []capturedReq{
		{Method: "GET", URL: "https://app.example.test/login", Body: "username=alice"},
		{Method: "POST", URL: "https://app.example.test/track", Body: "username=bob&password=x"},
	}
	if got := selectLoginRequest(cands, "alice"); got != nil {
		t.Fatalf("expected nil (GET match and non-matching POST must not win), got %+v", got)
	}
	if got := selectLoginRequest(nil, "alice"); got != nil {
		t.Fatalf("expected nil for no candidates, got %+v", got)
	}
}

// body has authenticity_token=... => HasCSRF true.
func TestSelectLoginRequest_DetectsCSRF(t *testing.T) {
	with := selectLoginRequest([]capturedReq{
		{Method: "POST", URL: "https://app.example.test/login", ContentType: "application/x-www-form-urlencoded", Body: "username=alice&password=secret&authenticity_token=abc123"},
	}, "alice")
	if with == nil || !with.HasCSRF {
		t.Fatalf("expected HasCSRF true for a body carrying authenticity_token: %+v", with)
	}

	without := selectLoginRequest([]capturedReq{
		{Method: "POST", URL: "https://app.example.test/login", ContentType: "application/x-www-form-urlencoded", Body: "username=alice&password=secret"},
	}, "alice")
	if without == nil || without.HasCSRF {
		t.Fatalf("expected HasCSRF false when no CSRF field is present: %+v", without)
	}
}

// UserField is filled best-effort from the field whose value equals the username.
func TestSelectLoginRequest_UserFieldBestEffort(t *testing.T) {
	got := selectLoginRequest([]capturedReq{
		{Method: "POST", URL: "https://app.example.test/login", ContentType: "application/x-www-form-urlencoded", Body: "email=alice&password=secret"},
	}, "alice")
	if got == nil || got.UserField != "email" {
		t.Fatalf("UserField best-effort failed: %+v", got)
	}
}
