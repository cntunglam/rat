package browserrecon

import (
	"context"
	"testing"

	"github.com/lamcao/aipentest/internal/plan"
)

func TestFormItems_MutatingMethodProposed(t *testing.T) {
	items := FormItems([]Form{{Action: "/comment", Method: "POST", Fields: []string{"body", "csrf"}}}, "https://x.test/a/b")
	if len(items) != 1 {
		t.Fatalf("items = %d", len(items))
	}
	it := items[0]
	if !it.Mutating || it.Status != plan.StatusProposed {
		t.Fatalf("want mutating+proposed, got %+v", it)
	}
	if it.Target != "https://x.test/comment" || it.Param != "body" {
		t.Fatalf("target/param = %q/%q", it.Target, it.Param)
	}
}

func TestFormItems_GetFormNonMutating(t *testing.T) {
	items := FormItems([]Form{{Action: "", Method: "get", Fields: []string{"q"}}, {Action: "/s"}}, "https://x.test/p")
	if len(items) != 2 {
		t.Fatalf("items = %d", len(items))
	}
	if items[0].Mutating || items[1].Mutating {
		t.Fatalf("GET/blank forms must be non-mutating: %+v", items)
	}
	if items[0].Target != "https://x.test/p" {
		t.Fatalf("empty action should resolve to page URL, got %q", items[0].Target)
	}
}

func TestForms_MutatingAreProposedNotDriven(t *testing.T) {
	var subs []FormSubmission
	page := FakePage{
		FormList: []Form{
			{Action: "/delete", Method: "POST", Fields: []string{"id"}},
			{Action: "/search", Method: "GET", Fields: []string{"q"}},
		},
		SubmitLog: &subs,
	}
	items, err := DriveForms(context.Background(), page, "https://x.test/")
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 1 {
		t.Fatalf("submits = %d, want exactly 1 (GET only)", len(subs))
	}
	if want := `form[action="/search"] [type=submit]`; subs[0].SubmitSelector != want {
		t.Fatalf("submitted %q", subs[0].SubmitSelector)
	}
	if len(items) != 2 || !items[0].Mutating || items[0].Status != plan.StatusProposed {
		t.Fatalf("items = %+v", items)
	}
}
