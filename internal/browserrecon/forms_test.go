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
	var idx []int
	page := FakePage{
		FormList: []Form{
			{Index: 0, Action: "/delete", Method: "POST", Fields: []string{"id"}},
			{Index: 1, Action: "/search", Method: "GET", Fields: []string{"q"}},
		},
		IndexLog: &idx,
	}
	items, err := DriveForms(context.Background(), page, "https://x.test/")
	if err != nil {
		t.Fatal(err)
	}
	if len(idx) != 1 || idx[0] != 1 {
		t.Fatalf("submitted indices = %v, want [1] (GET only)", idx)
	}
	if len(items) != 2 || !items[0].Mutating || items[0].Status != plan.StatusProposed || items[1].Mutating {
		t.Fatalf("items = %+v", items)
	}
}

func TestForms_SameActionDifferentMethod(t *testing.T) {
	var idx []int
	page := FakePage{
		FormList: []Form{
			{Index: 0, Action: "/search", Method: "POST", Fields: []string{"q"}},
			{Index: 1, Action: "/search", Method: "GET", Fields: []string{"q"}},
			{Index: 2, Action: "", Method: "post"},
			{Index: 3, Action: "", Method: ""},
		},
		IndexLog: &idx,
	}
	if _, err := DriveForms(context.Background(), page, "https://x.test/"); err != nil {
		t.Fatal(err)
	}
	if len(idx) != 2 || idx[0] != 1 || idx[1] != 3 {
		t.Fatalf("submitted indices = %v, want [1 3]", idx)
	}
}

func TestReadFormValues_Fake(t *testing.T) {
	fb := &FakeBrowser{FormValuesByIndex: map[int]FormValues{
		0: {Action: "/save", Method: "post", Fields: map[string]string{"_csrf": "abc", "email": "a@b.test"}},
	}}
	var fr FormReader = fb
	got, err := fr.ReadFormValues(context.Background(), "https://x.test/p", 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "/save" || got.Method != "post" || got.Fields["_csrf"] != "abc" || got.Fields["email"] != "a@b.test" {
		t.Fatalf("got %+v", got)
	}
	if _, err := fr.ReadFormValues(context.Background(), "https://x.test/p", 1); err == nil {
		t.Fatal("unscripted index should error")
	}
}
