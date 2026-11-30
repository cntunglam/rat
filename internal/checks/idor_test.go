package checks

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
)

// makeJWT builds a syntactically valid (unsigned-shape) JWT carrying payload, for
// claim-extraction tests. The signature segment is a dummy; parseJWT only decodes
// header + payload.
func makeJWT(payload map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]any{"alg": "RS256", "typ": "JWT"}) + "." + enc(payload) + ".sig"
}

func TestClaimValue(t *testing.T) {
	payload := map[string]any{
		"bid":  float64(6),
		"data": map[string]any{"id": float64(26), "email": "a@x"},
	}
	cases := []struct {
		path, want string
		ok         bool
	}{
		{"bid", "6", true},          // integral float rendered without decimals
		{"data.id", "26", true},     // dotted path
		{"data.email", "a@x", true}, // string claim
		{"missing", "", false},
		{"data.missing", "", false},
		{"bid.x", "", false}, // descending into a non-object
	}
	for _, c := range cases {
		got, ok := claimValue(payload, c.path)
		if ok != c.ok || got != c.want {
			t.Errorf("claimValue(%q) = (%q,%v), want (%q,%v)", c.path, got, ok, c.want, c.ok)
		}
	}
}

func TestIDORTargets(t *testing.T) {
	accounts := []config.Account{
		{ID: "eval-a", BearerToken: makeJWT(map[string]any{"bid": float64(6)})},
		{ID: "eval-b", BearerToken: makeJWT(map[string]any{"bid": float64(9)})},
		{ID: "no-jwt", BearerToken: "not-a-jwt"},
	}
	got := IDORTargets(accounts, []string{"http://localhost:3000"})

	want := map[string]string{ // ownerID -> URL
		"eval-a": "http://localhost:3000/rest/basket/6",
		"eval-b": "http://localhost:3000/rest/basket/9",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d targets, want %d: %+v", len(got), len(want), got)
	}
	for _, r := range got {
		if want[r.OwnerID] != r.URL {
			t.Errorf("owner %q: got URL %q, want %q", r.OwnerID, r.URL, want[r.OwnerID])
		}
	}
	// The account with no JWT yields nothing (no claim to build a URL from).
	for _, r := range got {
		if r.OwnerID == "no-jwt" {
			t.Errorf("account without a JWT must not produce an IDOR target: %+v", r)
		}
	}
}

func TestIDORTargets_NoAccountsOrBase(t *testing.T) {
	if got := IDORTargets(nil, []string{"http://x"}); len(got) != 0 {
		t.Errorf("no accounts: want empty, got %+v", got)
	}
	acc := []config.Account{{ID: "a", BearerToken: makeJWT(map[string]any{"bid": float64(1)})}}
	if got := IDORTargets(acc, nil); len(got) != 0 {
		t.Errorf("no base: want empty, got %+v", got)
	}
}
