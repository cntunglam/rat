//go:build browser_integration

package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/lamcao/aipentest/internal/browserrecon"
	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// regEmailAny reads the "email" field from a registration POST, handling both a
// flat JSON object and a form-urlencoded body — a real native-form submit is
// urlencoded (resetEmail in the unit tests is JSON-only), and a real SPA submit
// is JSON, so the fixture accepts either.
func regEmailAny(r *http.Request) string {
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	if json.Unmarshal(b, &m) == nil {
		if e, ok := m["email"].(string); ok {
			return e
		}
	}
	if vals, err := url.ParseQuery(string(b)); err == nil {
		return vals.Get("email")
	}
	return ""
}

// newRegistrationFixture serves a native HTML sign-up form (GET /signup) whose
// POST /register endpoint models a CORRECT, un-throttled registration endpoint:
// a missing-identity request fails input validation with 400 (the malformed
// guard probe), and a well-formed DUPLICATE identity reaches the uniqueness
// check (counted) and is bounced with 409. The 409 ECHOES the submitted email,
// so the test also exercises the registration-local evidence scrub. The distinct
// 400/409 shapes let the reach-the-auth-check guard pass; nothing ever throttles,
// so a correct app here still yields the Medium "no rate limit" finding.
func newRegistrationFixture(t *testing.T, counter *int, mu *sync.Mutex) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/signup" && r.Method == http.MethodGet {
			fmt.Fprint(w, `<!doctype html><html><body>`+
				`<form method="POST" action="/register">`+
				`<input id="email" name="email" type="email">`+
				`<input id="password" name="password" type="password">`+
				`<input id="passwordRepeat" name="passwordRepeat" type="password">`+
				`<button type="submit">Sign up</button>`+
				`</form></body></html>`)
			return
		}
		if r.URL.Path == "/register" && r.Method == http.MethodPost {
			email := regEmailAny(r)
			if email == "" {
				writeJSON(w, http.StatusBadRequest, `{"error":"email is required"}`)
				return
			}
			mu.Lock()
			*counter++
			mu.Unlock()
			// Echo the email so the evidence scrub has something to remove.
			writeJSON(w, http.StatusConflict, `{"error":"`+email+` already registered"}`)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestCheckRegistrationRateLimitLive_CapturesAndFinds is the end-to-end proof for
// the A07 v1.1c registration rate-limit check against a REAL browser and a REAL
// HTTP engine: a real Chrome drives and submits a native sign-up form carrying
// the operator's own (duplicate) identity; browserrecon captures that POST; and
// CheckRegistrationRateLimit replays it over the engine and produces the Medium
// finding. This exercises the whole capture -> replay -> finding pipeline that
// the unit tests fake with a hand-built LoginRequest, and that the Juice Shop
// eval cannot reach (its Angular mat-select sign-up form is not browser-drivable).
func TestCheckRegistrationRateLimitLive_CapturesAndFinds(t *testing.T) {
	if !browserrecon.ChromeAvailable() {
		t.Skip("no local Chrome")
	}
	const identity = "operator@shop.test" // the operator's OWN login identity (a duplicate)

	var mu sync.Mutex
	var reached int
	srv := newRegistrationFixture(t, &reached, &mu)

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 1000)

	b, err := browserrecon.NewRodBrowser(browserrecon.Options{Pol: pol, Budget: eng})
	if err != nil {
		t.Skipf("no browser: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	// Real capture: fill the sign-up form with the duplicate identity + passwords
	// and submit. The email field uses the empty-selector email heuristic; the
	// password fields are addressed explicitly.
	cap, err := browserrecon.CaptureFormRequest(context.Background(), b, browserrecon.FormFlowSpec{
		URL: srv.URL + "/signup",
		Fields: []browserrecon.FormFlowField{
			{Value: identity}, // empty selector => email heuristic
			{Selector: "#password", Value: "Pw!23456"},
			{Selector: "#passwordRepeat", Value: "Pw!23456"},
		},
		MarkerValue: identity,
	})
	require.NoError(t, err)
	require.NotNil(t, cap)
	require.Equal(t, "POST", cap.Method)
	require.Equal(t, identity, cap.SubmittedUser)
	require.Equal(t, srv.URL+"/register", cap.URL)

	// The browser's own submit is one real (409-bounced) attempt against the live
	// form — this is the single self-duplicate submission the <=2 creation bound
	// permits on a uniqueness-enforcing app.
	mu.Lock()
	afterCapture := reached
	mu.Unlock()
	assert.Equal(t, 1, afterCapture, "the real form submit should reach /register exactly once")

	// A flat clock isolates this test from the latency-climb heuristic (which has
	// its own unit tests); here we prove the duplicate-identity capture/replay/
	// finding path, deterministically free of the sub-ms-baseline flake.
	opts := RateLimitOptions{N: 5, LatencyFactor: 3.0, now: flatClock()}
	f, err := CheckRegistrationRateLimit(context.Background(), eng, *cap, opts)
	require.NoError(t, err)

	assert.Equal(t, "missing-rate-limit-registration", f.Class)
	assert.Equal(t, "medium", f.Severity)
	assert.False(t, f.Unverified)
	assert.Equal(t, srv.URL+"/register", f.Endpoint)
	assert.Len(t, f.Evidence, opts.N)
	for i, ev := range f.Evidence {
		assert.Equal(t, "POST", ev.Request.Method, "proof %d must show the real replay method", i)
		assert.Empty(t, ev.Request.Body, "proof %d must drop the request body (it carries the identity)", i)
	}

	// Total reach = 1 real form submit (capture) + 1 guard bad probe + N replays.
	// The malformed guard probe (email dropped => 400) does NOT reach the check.
	mu.Lock()
	assert.Equal(t, opts.N+2, reached)
	mu.Unlock()

	// The duplicate is the operator's REAL identity and the endpoint echoes it;
	// the registration-local scrub must keep it out of the evidence entirely.
	assertNoSecrets(t, f, identity)
}
