package checks

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lamcao/aipentest/internal/browserrecon"
	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- test helpers ------------------------------------------------------------

// rlEngine serves h on an httptest server and returns an engine with the given
// budget and policy config whose scope permits that host.
func rlEngine(t *testing.T, budget int, pc config.PolicyConfig, h http.HandlerFunc) (*httpengine.Engine, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, pc)
	return httpengine.New(nil, pol, budget), srv.URL
}

// loginBody reads email-or-username and password from a JSON login body.
func loginBody(r *http.Request) (user, pass string, parsed bool) {
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return "", "", false
	}
	if v, ok := m["email"].(string); ok {
		user = v
	} else if v, ok := m["username"].(string); ok {
		user = v
	}
	pass, _ = m["password"].(string)
	return user, pass, true
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// rejectValidates returns a handler that returns a 400 for a structurally
// incomplete body (malformed probe) and a 401 for a well-formed but wrong
// credential (bad-creds probe) — so the two are distinguishable (guard passes).
// It records every attempt it fully processed (the auth-check path) via counter.
func rejectValidates(counter *int, mu *sync.Mutex) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := loginBody(r)
		if !ok || user == "" || pass == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"email and password are required"}`)
			return
		}
		mu.Lock()
		*counter++
		mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, `{"error":"invalid email or password"}`)
	}
}

func jsonLogin(url, user, pass, csrf string) browserrecon.LoginRequest {
	body := `{"email":"` + user + `","password":"` + pass + `","_csrf":"` + csrf + `"}`
	return browserrecon.LoginRequest{
		URL:           url,
		Method:        "POST",
		ContentType:   "application/json",
		Body:          body,
		Headers:       map[string]string{"Content-Type": "application/json", "X-CSRF-Token": csrf, "Cookie": "sid=abc123"},
		UserField:     "email",
		SubmittedUser: user,
		HasCSRF:       true,
	}
}

// assertNoSecrets fails if any of the secret values leak into a finding.
func assertNoSecrets(t *testing.T, f finding.Finding, secrets ...string) {
	t.Helper()
	blob := f.Title + " " + f.Consequence + " " + f.Remediation + " " + f.Endpoint
	for _, ev := range f.Evidence {
		blob += " " + ev.Note + " " + ev.Request.URL + " " + ev.Request.Body + " " + ev.Response.Body
		for _, v := range ev.Request.Headers {
			blob += " " + v
		}
		for _, v := range ev.Response.Headers {
			blob += " " + v
		}
	}
	for _, s := range secrets {
		if s == "" {
			continue
		}
		assert.NotContains(t, blob, s)
	}
}

// --- tests -------------------------------------------------------------------

func TestCheckRateLimit_NoThrottle_Finding(t *testing.T) {
	var mu sync.Mutex
	var reached int
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, rejectValidates(&reached, &mu))
	cap := jsonLogin(base+"/login", "alice@shop.test", "realpass", "tok-xyz")

	f, err := CheckRateLimit(context.Background(), eng, cap, findingOpts())
	require.NoError(t, err)
	assert.Equal(t, "missing-rate-limit", f.Class)
	assert.Equal(t, "medium", f.Severity)
	assert.False(t, f.Unverified)
	assert.Empty(t, f.Verification)
	assert.Equal(t, base+"/login", f.Endpoint)
	assert.Len(t, f.Evidence, DefaultRateLimitOptions().N)
	// Each proof item shows the ACTUAL replayed method (POST, not a hardcoded GET)
	// and records its per-attempt elapsed time; the redacted request keeps no body
	// or headers (which would carry the password / CSRF token).
	for i, ev := range f.Evidence {
		assert.Equal(t, "POST", ev.Request.Method, "proof %d must show the real replay method (POST), not GET", i)
		assert.Empty(t, ev.Request.Body, "proof %d must drop the request body", i)
		assert.Empty(t, ev.Request.Headers, "proof %d must keep no request headers", i)
		assert.Regexp(t, `elapsed [0-9]+\.[0-9]+ms`, ev.Note, "proof %d must record its per-attempt timing", i)
	}
	// guard (bad + malformed) + N loop attempts; only bad-creds reach the auth check.
	mu.Lock()
	assert.Equal(t, DefaultRateLimitOptions().N+1, reached) // 1 guard bad-creds + N loop
	mu.Unlock()
	assertNoSecrets(t, f, "realpass", "tok-xyz")
}

func TestCheckRateLimit_429_NoFinding(t *testing.T) {
	var mu sync.Mutex
	var reached int
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := loginBody(r)
		if !ok || user == "" || pass == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"required"}`)
			return
		}
		mu.Lock()
		*(&reached)++
		n := reached
		mu.Unlock()
		if n >= 3 { // 3rd bad-creds attempt gets throttled
			writeJSON(w, http.StatusTooManyRequests, `{"error":"too many requests"}`)
			return
		}
		writeJSON(w, http.StatusUnauthorized, `{"error":"invalid email or password"}`)
	})
	cap := jsonLogin(base+"/login", "alice@shop.test", "realpass", "tok-xyz")

	f, err := CheckRateLimit(context.Background(), eng, cap, DefaultRateLimitOptions())
	require.NoError(t, err)
	assert.Empty(t, f.Class) // zero Finding: rate limit present, stop early
	assert.Empty(t, f.Verification)
	mu.Lock()
	assert.Less(t, reached, DefaultRateLimitOptions().N+1) // stopped before N
	mu.Unlock()
}

func TestCheckRateLimit_RetryAfter_NoFinding(t *testing.T) {
	var mu sync.Mutex
	var reached int
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := loginBody(r)
		if !ok || user == "" || pass == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"required"}`)
			return
		}
		mu.Lock()
		*(&reached)++
		n := reached
		mu.Unlock()
		if n >= 2 {
			w.Header().Set("Retry-After", "30")
			writeJSON(w, http.StatusForbidden, `{"error":"slow down"}`)
			return
		}
		writeJSON(w, http.StatusUnauthorized, `{"error":"invalid email or password"}`)
	})
	cap := jsonLogin(base+"/login", "alice@shop.test", "realpass", "tok-xyz")

	f, err := CheckRateLimit(context.Background(), eng, cap, DefaultRateLimitOptions())
	require.NoError(t, err)
	assert.Empty(t, f.Class)
}

func TestCheckRateLimit_LatencyClimb_NoFinding(t *testing.T) {
	var mu sync.Mutex
	var reached int
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := loginBody(r)
		if !ok || user == "" || pass == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"required"}`)
			return
		}
		mu.Lock()
		*(&reached)++
		n := reached
		mu.Unlock()
		// n==1 is the guard bad-creds probe, n==2 is the first (baseline) loop
		// attempt; slow down drastically from the second loop attempt onward.
		if n >= 3 {
			time.Sleep(500 * time.Millisecond)
		}
		writeJSON(w, http.StatusUnauthorized, `{"error":"invalid email or password"}`)
	})
	cap := jsonLogin(base+"/login", "alice@shop.test", "realpass", "tok-xyz")

	f, err := CheckRateLimit(context.Background(), eng, cap, DefaultRateLimitOptions())
	require.NoError(t, err)
	assert.Empty(t, f.Class) // latency climb past factor => rate limit present, no finding
}

func TestCheckRateLimit_GuardFails_Concern(t *testing.T) {
	// Server returns an identical generic error for every request (e.g. a stale
	// CSRF bounce): malformed and bad-creds are indistinguishable, so the probe
	// never provably reaches the auth check.
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusBadRequest, `{"error":"invalid request"}`)
	})
	cap := jsonLogin(base+"/login", "alice@shop.test", "realpass", "tok-xyz")

	f, err := CheckRateLimit(context.Background(), eng, cap, DefaultRateLimitOptions())
	require.NoError(t, err)
	assert.Equal(t, "missing-rate-limit", f.Class)
	assert.True(t, f.Unverified)
	assert.Equal(t, "concern", f.Verification)
}

func TestCheckRateLimit_ReadOnlyBlocked_Concern(t *testing.T) {
	// Read-only policy blocks the POST replay: a concern, never a finding (a
	// finding with zero requests actually sent is the forbidden outcome).
	eng, base := rlEngine(t, 100, config.PolicyConfig{ReadOnly: true}, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusUnauthorized, `{"error":"invalid email or password"}`)
	})
	cap := jsonLogin(base+"/login", "alice@shop.test", "realpass", "tok-xyz")

	f, err := CheckRateLimit(context.Background(), eng, cap, DefaultRateLimitOptions())
	require.NoError(t, err)
	assert.Equal(t, "missing-rate-limit", f.Class)
	assert.True(t, f.Unverified)
	assert.Equal(t, "concern", f.Verification)
}

func TestCheckRateLimit_InsufficientBudget_Concern(t *testing.T) {
	var mu sync.Mutex
	var reached int
	// Budget below N+2: must bail to a concern without a replay burst.
	eng, base := rlEngine(t, 5, config.PolicyConfig{}, rejectValidates(&reached, &mu))
	cap := jsonLogin(base+"/login", "alice@shop.test", "realpass", "tok-xyz")

	f, err := CheckRateLimit(context.Background(), eng, cap, DefaultRateLimitOptions())
	require.NoError(t, err)
	assert.Equal(t, "missing-rate-limit", f.Class)
	assert.True(t, f.Unverified)
	assert.Equal(t, "concern", f.Verification)
	mu.Lock()
	assert.Zero(t, reached) // no requests sent at all
	mu.Unlock()
}

func TestCheckRateLimit_NonEmailUsername_ShapePreserved(t *testing.T) {
	var mu sync.Mutex
	var reached int
	var sawAt bool
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := loginBody(r)
		if !ok || user == "" || pass == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"required"}`)
			return
		}
		mu.Lock()
		*(&reached)++
		if strings.Contains(user, "@") {
			sawAt = true
		}
		mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, `{"error":"invalid credentials"}`)
	})
	body := `{"username":"alice","password":"realpass"}`
	cap := browserrecon.LoginRequest{
		URL: base + "/login", Method: "POST", ContentType: "application/json",
		Body: body, Headers: map[string]string{"Content-Type": "application/json"},
		UserField: "username", SubmittedUser: "alice",
	}

	f, err := CheckRateLimit(context.Background(), eng, cap, findingOpts())
	require.NoError(t, err)
	assert.Equal(t, "missing-rate-limit", f.Class)
	assert.False(t, f.Unverified)
	mu.Lock()
	assert.False(t, sawAt, "non-email username must stay plain (no @ introduced)")
	mu.Unlock()
}

func TestCheckRateLimit_EvidenceRedacted(t *testing.T) {
	var mu sync.Mutex
	var reached int
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, rejectValidates(&reached, &mu))
	cap := jsonLogin(base+"/login", "alice@shop.test", "sup3r-s3cret-pw", "csrf-TOKEN-9f3a")

	f, err := CheckRateLimit(context.Background(), eng, cap, findingOpts())
	require.NoError(t, err)
	require.Equal(t, "missing-rate-limit", f.Class)
	require.False(t, f.Unverified)
	assertNoSecrets(t, f, "sup3r-s3cret-pw", "csrf-TOKEN-9f3a")
}

func TestNonexistentUsername_PreservesShape(t *testing.T) {
	email := nonexistentUsername("a@b.com")
	assert.Contains(t, email, "@", "email input must yield an email")
	assert.True(t, strings.HasSuffix(email, "@b.com"), "nonexistent email must stay on the same domain")
	assert.NotEqual(t, "a@b.com", email)

	plain := nonexistentUsername("alice")
	assert.NotContains(t, plain, "@", "plain input must stay plain")
	assert.NotEqual(t, "alice", plain)
}

func TestRewriteBody_RawAndEscaped(t *testing.T) {
	// JSON (raw) form.
	j := rewriteBody(`{"email":"a@b.com","password":"x"}`, "a@b.com", "z@b.com")
	assert.Contains(t, j, `"z@b.com"`)
	assert.NotContains(t, j, "a@b.com")

	// form-urlencoded (percent-encoded) form.
	form := rewriteBody("email=a%40b.com&password=x", "a@b.com", "z@b.com")
	assert.Contains(t, form, "z%40b.com")
	assert.NotContains(t, form, "a%40b.com")
}

// assertResetWording fails if a reset finding/concern reads with login language.
// The whole blob (Title, Consequence, Remediation, every Evidence Note),
// lowercased, must carry neither "login" nor "brute-force" — a reset finding is
// about reset flooding / enumeration amplification, not password brute-force.
// "password" is allowed because the reset endpoint noun contains it.
func assertResetWording(t *testing.T, f finding.Finding) {
	t.Helper()
	blob := strings.ToLower(f.Title + " " + f.Consequence + " " + f.Remediation)
	for _, ev := range f.Evidence {
		blob += " " + strings.ToLower(ev.Note)
	}
	assert.NotContains(t, blob, "login", "reset wording must not read as login language")
	assert.NotContains(t, blob, "brute-force", "reset wording must not claim password brute-force")
}

// --- password-reset rate-limit tests -----------------------------------------

// jsonReset builds a captured JSON password-reset request (email + CSRF, no
// password — a reset form has none).
func jsonReset(url, email, csrf string) browserrecon.LoginRequest {
	body := `{"email":"` + email + `","_csrf":"` + csrf + `"}`
	return browserrecon.LoginRequest{
		URL:           url,
		Method:        "POST",
		ContentType:   "application/json",
		Body:          body,
		Headers:       map[string]string{"Content-Type": "application/json", "X-CSRF-Token": csrf, "Cookie": "sid=abc123"},
		UserField:     "email",
		SubmittedUser: email,
		HasCSRF:       true,
	}
}

// resetEmail reads the email from a JSON reset body and returns the raw wire body
// so a test can assert what was actually sent.
func resetEmail(r *http.Request) (email string, parsed bool, raw string) {
	b, _ := io.ReadAll(r.Body)
	raw = string(b)
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return "", false, raw
	}
	email, _ = m["email"].(string)
	return email, true, raw
}

// resetEnumerates models a reset endpoint that leaks account existence: a
// well-formed request for an unknown email returns 404, a missing email returns
// 400 (distinct shapes ⇒ the guard provably reaches the account lookup), and
// neither is a 2xx success. It records every raw request body for wire assertions.
func resetEnumerates(bodies *[]string, mu *sync.Mutex) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		email, ok, raw := resetEmail(r)
		mu.Lock()
		*bodies = append(*bodies, raw)
		mu.Unlock()
		if !ok || email == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"email is required"}`)
			return
		}
		writeJSON(w, http.StatusNotFound, `{"error":"no account with that email"}`)
	}
}

func TestCheckResetRateLimit_NoThrottle_Finding(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, resetEnumerates(&bodies, &mu))
	cap := jsonReset(base+"/account/reset", "alice@shop.test", "tok-xyz")

	f, err := CheckResetRateLimit(context.Background(), eng, cap, findingOpts())
	require.NoError(t, err)
	assert.Equal(t, "missing-rate-limit-reset", f.Class, "the reset finding carries its OWN class, distinct from login")
	assert.Equal(t, "medium", f.Severity)
	assert.False(t, f.Unverified)
	assert.Empty(t, f.Verification)
	assert.Equal(t, base+"/account/reset", f.Endpoint)
	// The Title/Consequence name the password-reset endpoint, with no login wording.
	assert.Equal(t, "Missing rate-limiting on the password-reset endpoint", f.Title)
	assert.Contains(t, f.Consequence, "password-reset endpoint")
	assertResetWording(t, f)
	assert.Len(t, f.Evidence, DefaultRateLimitOptions().N)
	for i, ev := range f.Evidence {
		assert.Equal(t, "POST", ev.Request.Method, "proof %d must show the real replay method", i)
		assert.Empty(t, ev.Request.Body, "proof %d must drop the request body", i)
		assert.Empty(t, ev.Request.Headers, "proof %d must keep no request headers", i)
	}
	// Non-destructive on the WIRE: no request ever carried the captured real email
	// (raw or percent-encoded) — only a nonexistent same-domain address was sent.
	mu.Lock()
	defer mu.Unlock()
	for _, b := range bodies {
		assert.NotContains(t, b, "alice@shop.test", "the real email must never be sent")
		assert.NotContains(t, b, url.QueryEscape("alice@shop.test"), "the real email must never be sent (encoded)")
	}
	assertNoSecrets(t, f, "alice@shop.test", "tok-xyz")
}

func TestCheckResetRateLimit_429_NoFinding(t *testing.T) {
	var mu sync.Mutex
	var wellFormed int
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		email, ok, _ := resetEmail(r)
		if !ok || email == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"email is required"}`)
			return
		}
		mu.Lock()
		wellFormed++
		n := wellFormed
		mu.Unlock()
		if n >= 3 { // throttle mid-run
			writeJSON(w, http.StatusTooManyRequests, `{"error":"too many requests"}`)
			return
		}
		writeJSON(w, http.StatusNotFound, `{"error":"no account with that email"}`)
	})
	cap := jsonReset(base+"/account/reset", "alice@shop.test", "tok-xyz")

	f, err := CheckResetRateLimit(context.Background(), eng, cap, DefaultRateLimitOptions())
	require.NoError(t, err)
	assert.Empty(t, f.Class) // zero Finding: a brake is present
	assert.Empty(t, f.Verification)
	mu.Lock()
	assert.Less(t, wellFormed, DefaultRateLimitOptions().N+1) // stopped before N
	mu.Unlock()
}

func TestCheckResetRateLimit_AntiEnumeration_Concern(t *testing.T) {
	cases := []struct {
		name     string
		handler  func(reqs *int, mu *sync.Mutex) http.HandlerFunc
		wantReqs int // the N-burst must never run
	}{
		{
			// Generic 2xx for everything: the bad probe looks like a success, so the
			// core bails at the isSuccess guard after a single request.
			name: "generic-2xx-for-all",
			handler: func(reqs *int, mu *sync.Mutex) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					*reqs++
					mu.Unlock()
					writeJSON(w, http.StatusOK, `{"message":"if that account exists, a reset link was sent"}`)
				}
			},
			wantReqs: 1,
		},
		{
			// Uniform non-success (422) for bad AND malformed: the two probe shapes
			// are equivalent, so the guard cannot prove it reached the lookup. The
			// core bails after exactly the two guard probes.
			name: "uniform-422-bad-and-malformed",
			handler: func(reqs *int, mu *sync.Mutex) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					*reqs++
					mu.Unlock()
					writeJSON(w, http.StatusUnprocessableEntity, `{"error":"unprocessable"}`)
				}
			},
			wantReqs: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var reqs int
			eng, base := rlEngine(t, 100, config.PolicyConfig{}, tc.handler(&reqs, &mu))
			cap := jsonReset(base+"/account/reset", "alice@shop.test", "tok-xyz")

			f, err := CheckResetRateLimit(context.Background(), eng, cap, DefaultRateLimitOptions())
			require.NoError(t, err)
			assert.Equal(t, "missing-rate-limit-reset", f.Class)
			assert.True(t, f.Unverified)
			assert.Equal(t, "concern", f.Verification)
			assert.Equal(t, "Password-reset rate-limiting could not be verified", f.Title)
			assertResetWording(t, f) // exercises the reset guard-reason strings (lines ~164/171)
			mu.Lock()
			assert.Equal(t, tc.wantReqs, reqs, "the N-replay burst must not run on an ambiguous endpoint")
			mu.Unlock()
		})
	}
}

func TestCheckResetRateLimit_EmptyCapture_Concern(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, resetEnumerates(&bodies, &mu))

	t.Run("submitted-email-absent", func(t *testing.T) {
		cap := jsonReset(base+"/account/reset", "alice@shop.test", "tok")
		cap.SubmittedUser = ""
		f, err := CheckResetRateLimit(context.Background(), eng, cap, DefaultRateLimitOptions())
		require.NoError(t, err)
		assert.Equal(t, "missing-rate-limit-reset", f.Class)
		assert.True(t, f.Unverified)
		assert.Equal(t, "concern", f.Verification)
	})
	t.Run("submitted-email-not-in-body", func(t *testing.T) {
		cap := jsonReset(base+"/account/reset", "alice@shop.test", "tok")
		cap.SubmittedUser = "someone-else@shop.test" // not present in Body
		f, err := CheckResetRateLimit(context.Background(), eng, cap, DefaultRateLimitOptions())
		require.NoError(t, err)
		assert.True(t, f.Unverified)
		assert.Equal(t, "concern", f.Verification)
	})
	mu.Lock()
	assert.Empty(t, bodies, "no request may be sent when the capture cannot be safely rewritten")
	mu.Unlock()
}

func TestCheckResetRateLimit_EvidenceNoEmail(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, resetEnumerates(&bodies, &mu))
	cap := jsonReset(base+"/account/reset", "alice@shop.test", "csrf-TOKEN-9f3a")

	f, err := CheckResetRateLimit(context.Background(), eng, cap, findingOpts())
	require.NoError(t, err)
	require.Equal(t, "missing-rate-limit-reset", f.Class)
	require.False(t, f.Unverified)

	// The evidence must carry no email address at all: not the captured real one,
	// not the generated nonexistent one, and not even its domain.
	blob := f.Title + " " + f.Consequence + " " + f.Remediation + " " + f.Endpoint
	for _, ev := range f.Evidence {
		blob += " " + ev.Note + " " + ev.Request.URL + " " + ev.Request.Body + " " + ev.Response.Body
	}
	assert.NotContains(t, blob, "@shop.test", "evidence must carry no email on the captured domain")
	assert.NotContains(t, blob, "zz-nonexistent-", "evidence must not leak the generated nonexistent local-part")
	assertNoSecrets(t, f, "alice@shop.test", "csrf-TOKEN-9f3a")
}

// TestCheckResetRateLimit_EmptyBody2xx_Hole documents a known boundary: a reset
// endpoint that returns an EMPTY 2xx (204) for a well-formed request is not caught
// by the isSuccess guard (which requires a non-empty body), so with a distinct
// malformed shape the guard passes and a Medium finding fires. This is a true
// missing-rate-limit on such an endpoint, but it is also the widest the reset
// check reaches into 2xx territory; captured here so the behaviour is explicit.
func TestCheckResetRateLimit_EmptyBody2xx_Hole(t *testing.T) {
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		email, ok, _ := resetEmail(r)
		if !ok || email == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"email is required"}`)
			return
		}
		w.WriteHeader(http.StatusNoContent) // 204, empty body
	})
	cap := jsonReset(base+"/account/reset", "alice@shop.test", "tok-xyz")

	f, err := CheckResetRateLimit(context.Background(), eng, cap, findingOpts())
	require.NoError(t, err)
	assert.Equal(t, "missing-rate-limit-reset", f.Class)
	assert.False(t, f.Unverified, "204 body is not a success-shape, so the guard passes and the finding fires")
}

func TestDropIdentityField(t *testing.T) {
	// JSON, identified by field name.
	got := dropIdentityField(`{"email":"a@b.com","_csrf":"t"}`, "email", "a@b.com")
	assert.NotContains(t, got, "a@b.com")
	assert.Contains(t, got, "_csrf")

	// JSON, identified by value when the field name is unknown/stale.
	got = dropIdentityField(`{"login":"a@b.com","_csrf":"t"}`, "email", "a@b.com")
	assert.NotContains(t, got, "a@b.com")
	assert.Contains(t, got, "_csrf")

	// Form-urlencoded, value carried as a%40b.com (ParseQuery decodes it).
	got = dropIdentityField("email=a%40b.com&_csrf=t", "", "a@b.com")
	assert.NotContains(t, got, "a%40b.com")
	assert.Contains(t, got, "_csrf=t")

	// Unidentifiable ⇒ empty body (reliably pre-processing-rejected).
	assert.Equal(t, "", dropIdentityField(`{"foo":"bar"}`, "email", "a@b.com"))
}

// --- registration rate-limit tests -------------------------------------------

// regCapture builds a captured sign-up POST carrying the operator's own
// (duplicate) identity. Unlike login/reset, the registration bad body is the
// captured body as-is — the identity already EXISTS, so a correct app bounces the
// duplicate with a uniqueness error.
func regCapture(url, identity string) browserrecon.LoginRequest {
	body := `{"email":"` + identity + `","password":"Pw!23456","passwordRepeat":"Pw!23456"}`
	return browserrecon.LoginRequest{
		URL: url, Method: "POST", ContentType: "application/json", Body: body,
		Headers:   map[string]string{"Content-Type": "application/json", "Cookie": "sid=abc"},
		UserField: "email", SubmittedUser: identity,
	}
}

// regUniqueness models a correct registration endpoint: a missing-identity
// (malformed) request fails input validation with 400; a well-formed duplicate
// reaches the uniqueness check (counted) and is bounced with 409. The distinct
// response shapes let the guard prove it reached the uniqueness check.
func regUniqueness(counter *int, mu *sync.Mutex) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		email, _, _ := resetEmail(r)
		if email == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"email is required"}`)
			return
		}
		mu.Lock()
		*counter++
		mu.Unlock()
		writeJSON(w, http.StatusConflict, `{"error":"email already registered"}`)
	}
}

func TestCheckRegistrationRateLimit_NoThrottle_Finding(t *testing.T) {
	var mu sync.Mutex
	var reached int
	opts := RateLimitOptions{N: 5, LatencyFactor: 3.0, now: flatClock()}
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, regUniqueness(&reached, &mu))
	cap := regCapture(base+"/register", "alice@shop.test")

	f, err := CheckRegistrationRateLimit(context.Background(), eng, cap, opts)
	require.NoError(t, err)
	assert.Equal(t, "missing-rate-limit-registration", f.Class)
	assert.Equal(t, "medium", f.Severity)
	assert.False(t, f.Unverified)
	assert.Empty(t, f.Verification)
	assert.Equal(t, base+"/register", f.Endpoint)
	assert.Len(t, f.Evidence, opts.N)
	// The bad guard probe is a counted 409; the N replays are counted; the malformed
	// probe is a 400 and is NOT counted.
	mu.Lock()
	assert.Equal(t, opts.N+1, reached)
	mu.Unlock()
	assertNoSecrets(t, f, "alice@shop.test")
}

func TestCheckRegistrationRateLimit_429_NoFinding(t *testing.T) {
	var mu sync.Mutex
	var reached int
	opts := RateLimitOptions{N: 5, LatencyFactor: 3.0}
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		email, _, _ := resetEmail(r)
		if email == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"email is required"}`)
			return
		}
		mu.Lock()
		*(&reached)++
		n := reached
		mu.Unlock()
		if n >= 2 { // the guard duplicate is n==1; the first counted replay (n==2) is throttled
			writeJSON(w, http.StatusTooManyRequests, `{"error":"too many requests"}`)
			return
		}
		writeJSON(w, http.StatusConflict, `{"error":"email already registered"}`)
	})
	cap := regCapture(base+"/register", "alice@shop.test")

	f, err := CheckRegistrationRateLimit(context.Background(), eng, cap, opts)
	require.NoError(t, err)
	assert.Equal(t, finding.Finding{}, f) // zero Finding: a brake is present
	mu.Lock()
	assert.Less(t, reached, opts.N+1) // stopped before N
	mu.Unlock()
}

func TestCheckRegistrationRateLimit_Created2xx_ConcernNotFinding(t *testing.T) {
	var mu sync.Mutex
	var reached int
	opts := RateLimitOptions{N: 5, LatencyFactor: 3.0}
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		email, _, _ := resetEmail(r)
		if email == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"email is required"}`)
			return
		}
		mu.Lock()
		*(&reached)++
		mu.Unlock()
		writeJSON(w, http.StatusCreated, `{"id":42,"status":"created"}`) // account "created"
	})
	cap := regCapture(base+"/register", "alice@shop.test")

	f, err := CheckRegistrationRateLimit(context.Background(), eng, cap, opts)
	require.NoError(t, err)
	assert.Equal(t, "concern", f.Verification)
	assert.Equal(t, "missing-rate-limit-registration", f.Class)
	// Exactly ONE counted POST — the bad guard probe; the N-replay burst never ran,
	// proving ≤1 self-duplicate submission on an app that does not enforce uniqueness.
	mu.Lock()
	assert.Equal(t, 1, reached)
	mu.Unlock()
}

// TestCheckRegistrationRateLimit_EmptyCreated2xx_ConcernMax1Creation proves the
// binding registration rule: a 2xx means an account may have been created, so even
// an EMPTY-bodied 2xx (201/204) — which isSuccess's non-empty-body check would miss
// — must abort to a concern BEFORE the N-replay burst, so at most ONE self-duplicate
// is ever submitted. This is the empty-2xx boundary that abortOnAnySuccess closes.
func TestCheckRegistrationRateLimit_EmptyCreated2xx_ConcernMax1Creation(t *testing.T) {
	for _, status := range []int{http.StatusCreated, http.StatusNoContent} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var mu sync.Mutex
			var reached int
			opts := RateLimitOptions{N: 5, LatencyFactor: 3.0, now: flatClock()}
			eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
				email, _, _ := resetEmail(r)
				if email == "" {
					writeJSON(w, http.StatusBadRequest, `{"error":"email is required"}`)
					return
				}
				mu.Lock()
				*(&reached)++
				mu.Unlock()
				w.WriteHeader(status) // EMPTY body (no writeJSON): account "created"
			})
			cap := regCapture(base+"/register", "alice@shop.test")

			f, err := CheckRegistrationRateLimit(context.Background(), eng, cap, opts)
			require.NoError(t, err)
			assert.Equal(t, "concern", f.Verification)
			assert.Equal(t, "missing-rate-limit-registration", f.Class)
			// Exactly ONE counted POST (the bad guard probe); the N-replay burst never
			// ran — the ≤1-creation proof even for an empty-bodied 2xx.
			mu.Lock()
			assert.Equal(t, 1, reached)
			mu.Unlock()
		})
	}
}

func TestCheckRegistrationRateLimit_GuardIndistinct_Concern(t *testing.T) {
	// The endpoint returns the SAME 400 body for both the duplicate and the malformed
	// request, so the two probe shapes are equivalent and the guard cannot prove it
	// reached the uniqueness check.
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusBadRequest, `{"error":"invalid request"}`)
	})
	cap := regCapture(base+"/register", "alice@shop.test")

	f, err := CheckRegistrationRateLimit(context.Background(), eng, cap, RateLimitOptions{N: 5, LatencyFactor: 3.0})
	require.NoError(t, err)
	assert.Equal(t, "concern", f.Verification)
	assert.Equal(t, "missing-rate-limit-registration", f.Class)
}

func TestCheckRegistrationRateLimit_EmptyCapture_Concern(t *testing.T) {
	var mu sync.Mutex
	var reached int
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, regUniqueness(&reached, &mu))
	cap := regCapture(base+"/register", "alice@shop.test")
	cap.SubmittedUser = ""

	f, err := CheckRegistrationRateLimit(context.Background(), eng, cap, RateLimitOptions{N: 5, LatencyFactor: 3.0})
	require.NoError(t, err)
	assert.Equal(t, "concern", f.Verification)
	assert.Equal(t, "missing-rate-limit-registration", f.Class)
	mu.Lock()
	assert.Zero(t, reached) // no request sent at all
	mu.Unlock()
}

// TestAbortOnAnySuccess_OnlyRegistration is the guard-rail for the core change:
// only registration opts into aborting on ANY 2xx. Login and reset keep the default
// (false), so their empty-2xx behavior is untouched — the existing
// TestCheckResetRateLimit_EmptyBody2xx_Hole still proves reset runs all N attempts
// on an empty 2xx.
func TestAbortOnAnySuccess_OnlyRegistration(t *testing.T) {
	assert.True(t, registrationRateLimitKind.abortOnAnySuccess, "registration must abort on any 2xx (account-creation side effect)")
	assert.False(t, loginRateLimitKind.abortOnAnySuccess, "login must keep the default (non-empty-2xx) success check")
	assert.False(t, resetRateLimitKind.abortOnAnySuccess, "reset must keep the default (non-empty-2xx) success check")
}

func TestCheckRegistrationRateLimit_EvidenceNoIdentity(t *testing.T) {
	var mu sync.Mutex
	var reached int
	opts := RateLimitOptions{N: 5, LatencyFactor: 3.0, now: flatClock()}
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, regUniqueness(&reached, &mu))
	cap := regCapture(base+"/register", "alice@shop.test")

	f, err := CheckRegistrationRateLimit(context.Background(), eng, cap, opts)
	require.NoError(t, err)
	require.Equal(t, "missing-rate-limit-registration", f.Class)
	require.False(t, f.Unverified)
	// The identity is dropped from every evidence request body.
	for _, ev := range f.Evidence {
		assert.NotContains(t, ev.Request.Body, "alice@shop.test")
	}
	assertNoSecrets(t, f, "alice@shop.test")
}

// TestCheckRegistrationRateLimit_TerminalRedirect_ConcernMax2Creation proves the
// I1 rule: a sign-up "success" can be a terminal, UNFOLLOWED 3xx (the engine
// returns a bare 302 when the redirect target is out of scope or the hop budget
// is exhausted, and looksLikeAuthFailure only flags a 3xx whose Location is a
// LOGIN path). Such a 302 may have created an account, so it must abort to a
// concern BEFORE the N-replay burst — exactly like an empty-bodied 2xx. Uses the
// real engine's terminal-3xx behaviour: the Location host is out of scope (not
// followed) and is not a login path (not auth-flagged), so the engine yields a
// bare 302.
func TestCheckRegistrationRateLimit_TerminalRedirect_ConcernMax2Creation(t *testing.T) {
	var mu sync.Mutex
	var reached int
	opts := RateLimitOptions{N: 5, LatencyFactor: 3.0}
	eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		email, _, _ := resetEmail(r)
		if email == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"email is required"}`)
			return
		}
		mu.Lock()
		*(&reached)++
		mu.Unlock()
		// Terminal, unfollowed 302: out-of-scope Location (engine won't follow) that
		// is NOT a login path (looksLikeAuthFailure won't flag it) ⇒ bare 302.
		w.Header().Set("Location", "http://out-of-scope.invalid/welcome")
		w.WriteHeader(http.StatusFound)
	})
	cap := regCapture(base+"/register", "alice@shop.test")

	f, err := CheckRegistrationRateLimit(context.Background(), eng, cap, opts)
	require.NoError(t, err)
	assert.Equal(t, "concern", f.Verification)
	assert.Equal(t, "missing-rate-limit-registration", f.Class)
	// Exactly ONE counted POST from the check (the bad guard probe); the N-replay
	// burst never ran, so the terminal 3xx cannot escape into a false finding.
	mu.Lock()
	assert.Equal(t, 1, reached)
	mu.Unlock()
}

// TestReplayAbortsOnSuccess_TerminalStatusMatrix pins the I1 contract directly:
// for the registration kind ANY 2xx OR terminal 3xx aborts, while a 4xx throttle/
// reject does not; and login AND reset (abortOnAnySuccess=false) are unchanged —
// a 3xx never aborts for them.
func TestReplayAbortsOnSuccess_TerminalStatusMatrix(t *testing.T) {
	ev := func(status int, body string) finding.Evidence {
		return finding.Evidence{Response: finding.CapturedResponse{Status: status, Body: body}}
	}
	// Registration: 2xx (empty or not) and terminal 3xx abort.
	for _, s := range []int{200, 201, 204, 299, 300, 301, 302, 303, 307, 308, 399} {
		assert.True(t, replayAbortsOnSuccess(registrationRateLimitKind, ev(s, "")),
			"registration must abort on terminal status %d", s)
	}
	// Registration: 4xx (throttle/reject) and below 200 do NOT abort here — a 429/
	// 423 is caught by throttleSignal, a 409/400 is a clean bounce.
	for _, s := range []int{199, 400, 401, 403, 409, 423, 429, 500} {
		assert.False(t, replayAbortsOnSuccess(registrationRateLimitKind, ev(s, `{"error":"x"}`)),
			"registration must NOT abort on status %d", s)
	}
	// Login and reset keep the default: only a NON-EMPTY 2xx (isSuccess) aborts; a
	// 3xx never does.
	for _, kind := range []rateLimitKind{loginRateLimitKind, resetRateLimitKind} {
		assert.False(t, replayAbortsOnSuccess(kind, ev(302, "")), "%s must not abort on 302", kind.class)
		assert.False(t, replayAbortsOnSuccess(kind, ev(301, "body")), "%s must not abort on 301", kind.class)
		assert.False(t, replayAbortsOnSuccess(kind, ev(204, "")), "%s must not abort on empty 2xx", kind.class)
		assert.True(t, replayAbortsOnSuccess(kind, ev(200, "data")), "%s still aborts on non-empty 2xx", kind.class)
	}
}

// TestCheckRegistrationRateLimit_EvidenceScrubsIdentity proves the M2 redaction
// invariant: when the duplicate-rejection body ECHOES the operator's own identity
// (the registration duplicate is the operator's REAL login identity, unlike the
// random login/reset identities), that identity must be scrubbed from the
// finding's evidence response bodies and replaced with a fixed placeholder.
func TestCheckRegistrationRateLimit_EvidenceScrubsIdentity(t *testing.T) {
	const identity = "alice@shop.test"
	cases := map[string]string{
		"raw":            `{"error":"` + identity + ` already registered"}`,
		"percentEncoded": `{"error":"alice%40shop.test already registered"}`, // url.QueryEscape form
	}
	for name, echoBody := range cases {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var reached int
			opts := RateLimitOptions{N: 5, LatencyFactor: 3.0, now: flatClock()}
			eng, base := rlEngine(t, 100, config.PolicyConfig{}, func(w http.ResponseWriter, r *http.Request) {
				email, _, _ := resetEmail(r)
				if email == "" {
					writeJSON(w, http.StatusBadRequest, `{"error":"email is required"}`)
					return
				}
				mu.Lock()
				*(&reached)++
				mu.Unlock()
				writeJSON(w, http.StatusConflict, echoBody) // 409 echoing the identity
			})
			cap := regCapture(base+"/register", identity)

			f, err := CheckRegistrationRateLimit(context.Background(), eng, cap, opts)
			require.NoError(t, err)
			require.False(t, f.Unverified, "a clean N-bounce run is a finding, not a concern")
			require.Len(t, f.Evidence, opts.N)
			for _, ev := range f.Evidence {
				assert.Contains(t, ev.Response.Body, "[identity]", "the placeholder must replace the identity")
			}
			assertNoSecrets(t, f, identity, url.QueryEscape(identity))
		})
	}
}

func TestThrottleSignal(t *testing.T) {
	ev429 := finding.Evidence{Response: finding.CapturedResponse{Status: 429}}
	ok, _ := throttleSignal(ev429, time.Millisecond, time.Millisecond, 3.0)
	assert.True(t, ok)

	evLocked := finding.Evidence{Response: finding.CapturedResponse{Status: 423}}
	ok, _ = throttleSignal(evLocked, time.Millisecond, time.Millisecond, 3.0)
	assert.True(t, ok)

	evRetry := finding.Evidence{Response: finding.CapturedResponse{Status: 403, Headers: map[string]string{"Retry-After": "30"}}}
	ok, _ = throttleSignal(evRetry, time.Millisecond, time.Millisecond, 3.0)
	assert.True(t, ok)

	evPhrase := finding.Evidence{Response: finding.CapturedResponse{Status: 200, Body: "Account temporarily LOCKED, try again later"}}
	ok, _ = throttleSignal(evPhrase, time.Millisecond, time.Millisecond, 3.0)
	assert.True(t, ok)

	evSlow := finding.Evidence{Response: finding.CapturedResponse{Status: 401}}
	ok, _ = throttleSignal(evSlow, 40*time.Millisecond, 10*time.Millisecond, 3.0)
	assert.True(t, ok) // 40ms >= 10ms*3

	evClean := finding.Evidence{Response: finding.CapturedResponse{Status: 401, Body: "invalid email or password"}}
	ok, _ = throttleSignal(evClean, 11*time.Millisecond, 10*time.Millisecond, 3.0)
	assert.False(t, ok)
}

// --- clock seam (deterministic latency heuristic) ----------------------------

// flatClock returns a clock that never advances, so the latency-climb throttle
// heuristic sees zero elapsed on every attempt and can never fire. The
// finding-expecting tests inject it so sub-millisecond httptest baselines under
// parallel load are not misread as a server-side brake — the pre-v1.1c flake.
func flatClock() func() time.Time {
	t := time.Unix(1700000000, 0)
	return func() time.Time { return t }
}

// steppedClock yields base+stamps[i] on the i-th call (last value repeats once
// exhausted). The replay loop calls the clock twice per attempt: start, then the
// instant used for elapsed.
func steppedClock(stamps ...time.Duration) func() time.Time {
	base := time.Unix(1700000000, 0)
	i := 0
	return func() time.Time {
		d := stamps[len(stamps)-1]
		if i < len(stamps) {
			d = stamps[i]
		}
		i++
		return base.Add(d)
	}
}

// findingOpts returns the default options with a flat clock injected, for tests
// that must deterministically reach the "no brake → finding" outcome.
func findingOpts() RateLimitOptions {
	o := DefaultRateLimitOptions()
	o.now = flatClock()
	return o
}

// TestRateLimit_ClockSeam pins the latency-heuristic contract deterministically:
// a flat clock (zero elapsed) never trips the brake, so a no-throttle server
// yields the finding; a genuine 3x latency climb DOES trip it, suppressing the
// finding (brake suspected — the conservative, under-report direction). Production
// leaves opts.now nil and uses the real clock, so neither path changes.
func TestRateLimit_ClockSeam(t *testing.T) {
	t.Run("flat clock never trips the brake", func(t *testing.T) {
		var mu sync.Mutex
		var reached int
		eng, base := rlEngine(t, 100, config.PolicyConfig{}, rejectValidates(&reached, &mu))
		cap := jsonLogin(base+"/login", "alice@shop.test", "realpass", "tok-xyz")

		o := RateLimitOptions{N: 4, LatencyFactor: 3.0, now: flatClock()}
		f, err := CheckRateLimit(context.Background(), eng, cap, o)
		require.NoError(t, err)
		assert.Equal(t, "missing-rate-limit", f.Class)
		assert.False(t, f.Unverified)
		assert.Len(t, f.Evidence, o.N)
	})

	t.Run("real latency climb suppresses the finding", func(t *testing.T) {
		var mu sync.Mutex
		var reached int
		eng, base := rlEngine(t, 100, config.PolicyConfig{}, rejectValidates(&reached, &mu))
		cap := jsonLogin(base+"/login", "alice@shop.test", "realpass", "tok-xyz")

		// Per attempt the clock is read twice (start, elapsed-end). Attempt 0:
		// 0→10ms (baseline 10ms). Attempt 1: 10→11ms. Attempt 2: 11→41ms = 30ms
		// elapsed ≥ 3×baseline → the latency signal fires on attempt 2.
		ms := time.Millisecond
		o := RateLimitOptions{N: 6, LatencyFactor: 3.0,
			now: steppedClock(0, 10*ms, 10*ms, 11*ms, 11*ms, 41*ms)}
		f, err := CheckRateLimit(context.Background(), eng, cap, o)
		require.NoError(t, err)
		assert.Equal(t, finding.Finding{}, f, "a latency climb must suppress the finding (brake suspected)")
	})
}
