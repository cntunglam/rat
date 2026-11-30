package browserrecon

import (
	"context"
	"testing"
)

const resetURL = "https://app.example.test/forgot"

// CaptureFormRequest against the fake browser fills a configured field set and
// returns the fake's deterministic canned *LoginRequest carrying the marker, so
// a downstream rate-limit replay has input without a real browser.
func TestCaptureFormRequest_FakeReturnsCapturedPost(t *testing.T) {
	const marker = "nobody@victim.test"
	b := NewFakeBrowser(map[string]FakePage{resetURL: {
		Form: []FormField{
			{Selector: "#email", Name: "email", Type: "email"},
			{Selector: "#go", Type: "submit"},
		},
	}})
	got, err := CaptureFormRequest(context.Background(), b, FormFlowSpec{
		URL:            resetURL,
		Fields:         []FormFlowField{{Selector: "#email", Value: marker}},
		SubmitSelector: "#go",
		MarkerValue:    marker,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("expected a captured reset request from the fake, got nil")
	}
	if got.Method != "POST" {
		t.Fatalf("captured method = %q, want POST", got.Method)
	}
	if got.SubmittedUser != marker {
		t.Fatalf("SubmittedUser = %q, want the marker %q", got.SubmittedUser, marker)
	}
	if got.Body == "" {
		t.Fatal("captured request has an empty body")
	}
}

// When the fake yields only a non-matching request (a GET, or no body carrying
// the marker), CaptureFormRequest returns nil and NOT an error.
func TestCaptureFormRequest_NilWhenNoMatch(t *testing.T) {
	const marker = "nobody@victim.test"
	b := NewFakeBrowser(map[string]FakePage{resetURL: {
		Form:        []FormField{{Selector: "#email", Type: "email"}, {Selector: "#go", Type: "submit"}},
		FlowCapture: []capturedReq{{Method: "GET", URL: resetURL, Body: ""}},
	}})
	got, err := CaptureFormRequest(context.Background(), b, FormFlowSpec{
		URL:            resetURL,
		Fields:         []FormFlowField{{Selector: "#email", Value: marker}},
		SubmitSelector: "#go",
		MarkerValue:    marker,
	})
	if err != nil {
		t.Fatalf("expected no error for a no-match capture, got %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil when no request carried the marker, got %+v", got)
	}
}

// An empty field selector is resolved by the email heuristic (type=email), and
// the submit selector is resolved by findSubmit when left empty.
func TestCaptureFormRequest_ResolvesEmailHeuristic(t *testing.T) {
	const marker = "nobody@victim.test"
	var filled []FormFlowField
	var submitSel string
	b := NewFakeBrowser(map[string]FakePage{resetURL: {
		Form: []FormField{
			{Selector: "#other", Name: "q", Type: "text"},
			{Selector: "#mail", Name: "email", Type: "email"},
			{Selector: "#send", Type: "submit"},
		},
		FlowFields:    &filled,
		FlowSubmitSel: &submitSel,
	}})
	got, err := CaptureFormRequest(context.Background(), b, FormFlowSpec{
		URL:         resetURL,
		Fields:      []FormFlowField{{Selector: "", Value: marker}},
		MarkerValue: marker,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.SubmittedUser != marker {
		t.Fatalf("expected a capture carrying the marker, got %+v", got)
	}
	if len(filled) != 1 || filled[0].Selector != "#mail" || filled[0].Value != marker {
		t.Fatalf("email heuristic did not resolve to #mail: %+v", filled)
	}
	if submitSel != "#send" {
		t.Fatalf("submit heuristic resolved to %q, want #send", submitSel)
	}
}

// An explicit field selector always wins over the heuristic.
func TestCaptureFormRequest_ExplicitSelectorWins(t *testing.T) {
	const marker = "nobody@victim.test"
	var filled []FormFlowField
	b := NewFakeBrowser(map[string]FakePage{resetURL: {
		Form:       []FormField{{Selector: "#mail", Name: "email", Type: "email"}, {Selector: "#go", Type: "submit"}},
		FlowFields: &filled,
	}})
	_, err := CaptureFormRequest(context.Background(), b, FormFlowSpec{
		URL:            resetURL,
		Fields:         []FormFlowField{{Selector: "#custom-email", Value: marker}},
		SubmitSelector: "#go",
		MarkerValue:    marker,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(filled) != 1 || filled[0].Selector != "#custom-email" {
		t.Fatalf("explicit selector was not used: %+v", filled)
	}
}

// A reset flow has only an email + submit: CaptureFormRequest must NOT require a
// password field (unlike the login path).
func TestCaptureFormRequest_NoPasswordFieldRequired(t *testing.T) {
	const marker = "nobody@victim.test"
	b := NewFakeBrowser(map[string]FakePage{resetURL: {
		Form: []FormField{{Selector: "#mail", Name: "email", Type: "email"}, {Selector: "#go", Type: "submit"}},
	}})
	got, err := CaptureFormRequest(context.Background(), b, FormFlowSpec{
		URL:         resetURL,
		Fields:      []FormFlowField{{Value: marker}},
		MarkerValue: marker,
	})
	if err != nil {
		t.Fatalf("a password-less reset form must not error: %v", err)
	}
	if got == nil || got.SubmittedUser != marker {
		t.Fatalf("expected a capture for a password-less form, got %+v", got)
	}
}

// A reset email is percent-encoded in a form-urlencoded body (@ => %40), so
// selectLoginRequest must still identify the POST by the escaped marker and
// decode UserField best-effort.
func TestSelectLoginRequest_MatchesFormEncodedEmail(t *testing.T) {
	const marker = "nobody@victim.test"
	got := selectLoginRequest([]capturedReq{
		{Method: "GET", URL: "https://app.test/forgot", Body: ""},
		{Method: "POST", URL: "https://app.test/reset", ContentType: "application/x-www-form-urlencoded", Body: "email=nobody%40victim.test"},
	}, marker)
	if got == nil {
		t.Fatal("expected the escaped email POST to match, got nil")
	}
	if got.SubmittedUser != marker {
		t.Fatalf("SubmittedUser = %q, want %q", got.SubmittedUser, marker)
	}
	if got.UserField != "email" {
		t.Fatalf("UserField = %q, want email (ParseQuery decodes the value)", got.UserField)
	}
}

// findEmailField locates an email input by type=email first, then by a
// name/id containing "email"; it ignores unrelated text inputs and never
// requires a password field.
func TestFindEmailField(t *testing.T) {
	if f := findEmailField([]FormField{{Selector: "#q", Name: "q", Type: "text"}, {Selector: "#e", Type: "email"}}); f == nil || f.Selector != "#e" {
		t.Fatalf("type=email not found: %+v", f)
	}
	if f := findEmailField([]FormField{{Selector: "#e", Name: "email", Type: "text"}}); f == nil || f.Selector != "#e" {
		t.Fatalf("name=email not found: %+v", f)
	}
	if f := findEmailField([]FormField{{Selector: "#q", Name: "q", Type: "text"}}); f != nil {
		t.Fatalf("a plain text input must not match: %+v", f)
	}
}
