package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
)

func TestAccountOwnerMarker(t *testing.T) {
	// JWT whose body identifies the user by data.id (Juice Shop shape).
	jwtWithUID := makeJWT(map[string]any{"bid": float64(6), "data": map[string]any{"id": float64(26)}})
	if got := AccountOwnerMarker(config.Account{ID: "eval-a", BearerToken: jwtWithUID}); got != "26" {
		t.Errorf("owner marker = %q, want 26 (data.id)", got)
	}
	// No JWT -> falls back to the account id.
	if got := AccountOwnerMarker(config.Account{ID: "eval-a", BearerToken: "x"}); got != "eval-a" {
		t.Errorf("fallback marker = %q, want eval-a", got)
	}
}

// TestCompareAccessMarked_NumericOwner proves the fix for the numeric-owner case:
// Juice Shop's basket identifies its owner by "UserId": 26, never by the account
// label, so the owner-marker gate must match the user id, not "eval-a".
func TestCompareAccessMarked_NumericOwner(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/rest/basket/6":
			// IDOR: every authenticated caller gets owner 26's basket.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"id":6,"UserId":26,"Products":[]}}`))
		case "/rest/basket/9":
			// Properly scoped: only the owner's token gets it, others are denied.
			if r.Header.Get("Authorization") == "Bearer TA" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"success","data":{"id":9,"UserId":26}}`))
			} else {
				http.Error(w, `{"error":"forbidden"}`, http.StatusUnauthorized)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	accounts := []config.Account{{ID: "a", BearerToken: "TA"}, {ID: "b", BearerToken: "TB"}}
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(accounts, pol, 1000)
	ctx := context.Background()

	// IDOR present: b reads a's basket; owner marked by UserId 26.
	f, err := CompareAccessMarked(ctx, eng, "a", "b", srv.URL+"/rest/basket/6", "26")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if f == nil || f.Class != "broken-access-control" {
		t.Fatalf("expected broken-access-control finding, got %+v", f)
	}

	// Control: the SAME setup with the account label as marker misses it — the bug
	// this fix addresses (label "a" is not in the basket body).
	if f2, _ := CompareAccessMarked(ctx, eng, "a", "b", srv.URL+"/rest/basket/6", "a"); f2 != nil {
		t.Errorf("label marker should not match the numeric-owner body, got %+v", f2)
	}

	// Properly scoped resource: b is denied -> no finding.
	if f3, err := CompareAccessMarked(ctx, eng, "a", "b", srv.URL+"/rest/basket/9", "26"); err != nil || f3 != nil {
		t.Errorf("scoped resource must yield no finding, got f=%+v err=%v", f3, err)
	}
}
