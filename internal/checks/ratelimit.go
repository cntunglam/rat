package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	cryptorand "crypto/rand"

	"github.com/lamcao/aipentest/internal/browserrecon"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/llm"
)

// RateLimitOptions tunes the login rate-limit check. N is how many failed-login
// attempts to replay before concluding there is no brake; LatencyFactor is the
// multiple of the first attempt's latency past which a slowdown is treated as a
// throttle signal.
type RateLimitOptions struct {
	N             int
	LatencyFactor float64
}

// DefaultRateLimitOptions returns the standard settings: 12 attempts, and a 3x
// latency climb counts as throttling.
func DefaultRateLimitOptions() RateLimitOptions {
	return RateLimitOptions{N: 12, LatencyFactor: 3.0}
}

// lockoutPhrases are case-insensitive substrings in a response body that signal
// the server throttled or locked the account rather than merely rejecting the
// credentials.
var lockoutPhrases = []string{"too many", "rate limit", "locked", "try again later", "captcha"}

// CheckRateLimit probes whether a login endpoint enforces rate-limiting on
// failed authentication, by replaying the captured login request N times with a
// deliberately NON-EXISTENT (same-shape) username so no real account is touched
// and every attempt is a guaranteed rejection.
//
// It is deliberately conservative — it NEVER raises a false finding. A Medium
// "missing-rate-limit" finding fires ONLY when a reach-the-auth-check guard
// passes AND all N attempts complete with no throttle signal. Any other outcome
// (insufficient budget, an unknown submitted username, a blocked/budget/
// transport error on any probe, a guard that cannot prove the probe reaches the
// auth check, or an unexpected success) degrades to an Unverified "concern",
// never a finding and never a Go error for an expected condition. The FIRST
// throttle signal returns a zero Finding{} (a brake is present).
//
// Evidence carries no credentials and no CSRF token: only the real replay
// method, redacted URL, and response status/body plus per-attempt timing (via
// rateLimitEvidence). The captured Body
// holds the real password and is used only to build the replay bodies locally;
// it is never logged nor placed in a finding or error.
func CheckRateLimit(ctx context.Context, eng *httpengine.Engine, cap browserrecon.LoginRequest, opts RateLimitOptions) (finding.Finding, error) {
	red := llm.RedactURL(cap.URL)

	// 1. Budget pre-reserve: guard (2) + N attempts must fit, or we must not
	//    start a replay burst we cannot finish.
	if eng.RequestsRemaining() < opts.N+2 {
		return rateLimitConcern(red, "insufficient request budget to run the login rate-limit replay without exhausting the engagement budget"), nil
	}

	// 2. Build the same-shape nonexistent-user bodies. Without the submitted
	//    username value we cannot rewrite the body robustly, so we degrade.
	realUser := cap.SubmittedUser
	if realUser == "" || !bodyContainsUser(cap.Body, realUser) {
		return rateLimitConcern(red, "the submitted username is unknown or not present in the captured login body, so a safe non-destructive replay cannot be built"), nil
	}
	newUser := nonexistentUsername(realUser)
	badBody := rewriteBody(cap.Body, realUser, newUser)
	malformedBody := dropPasswordField(badBody)

	headers := replayHeaders(cap.Headers)
	if cap.ContentType != "" && mapValueCI(headers, "Content-Type") == "" {
		headers["Content-Type"] = cap.ContentType
	}
	method := cap.Method
	if method == "" {
		method = "POST"
	}

	// 3. Reach-the-auth-check guard. A bad-credentials probe (well-formed,
	//    nonexistent user) and a malformed probe (same body, password field
	//    dropped) must produce DIFFERENT response shapes — proof the server
	//    distinguishes wrong-password from malformed, i.e. the probe reaches the
	//    auth check. If it cannot (stale CSRF bounce, WAF, generic validation
	//    wall), we fail safe to a concern.
	bad, err := replayLogin(ctx, eng, method, cap.URL, headers, badBody)
	if err != nil {
		return rateLimitConcern(red, "the bad-credentials guard probe could not be sent ("+concernReason(err)+")"), nil
	}
	if isSuccess(bad) {
		return rateLimitConcern(red, "the bad-credentials guard probe unexpectedly succeeded, so failed-login rate-limiting cannot be assessed here"), nil
	}
	mal, err := replayLogin(ctx, eng, method, cap.URL, headers, malformedBody)
	if err != nil {
		return rateLimitConcern(red, "the malformed guard probe could not be sent ("+concernReason(err)+")"), nil
	}
	if bodyShapeEquivalent(bad.Response, mal.Response) {
		return rateLimitConcern(red, "the probe did not provably reach the auth check: the bad-credentials and malformed requests returned the same response shape"), nil
	}

	// 4. Replay N failed logins, watching for the first throttle signal.
	var baseline time.Duration
	proof := make([]finding.Evidence, 0, opts.N)
	for i := 0; i < opts.N; i++ {
		start := time.Now()
		ev, err := replayLogin(ctx, eng, method, cap.URL, headers, badBody)
		elapsed := time.Since(start)
		if err != nil {
			return rateLimitConcern(red, "the replay was aborted before completing all attempts ("+concernReason(err)+"), so the absence of rate-limiting is unproven"), nil
		}
		if isSuccess(ev) {
			return rateLimitConcern(red, "a replayed failed-login attempt unexpectedly succeeded, so the replay outcome is inconsistent and cannot prove missing rate-limiting"), nil
		}
		if i == 0 {
			baseline = elapsed
		}
		if signaled, why := throttleSignal(ev, elapsed, baseline, opts.LatencyFactor); signaled {
			_ = why
			return finding.Finding{}, nil // a brake is present; stop early, no finding
		}
		proof = append(proof, rateLimitEvidence(fmt.Sprintf("attempt %d/%d: failed login rejected with no throttle signal (status %d)", i+1, opts.N, ev.Response.Status), method, red, elapsed, ev))
	}

	// 5. N clean attempts, guard passed: the login endpoint has no brake.
	return rateLimitFinding(red, opts.N, proof), nil
}

// replayLogin sends one login replay. Like jwtforgery's probe, an authentication
// rejection (httpengine.ErrAuthFailed) is NOT an error — a login endpoint rejects
// every bad-credentials attempt, and the evidence (status, body, headers) is what
// we inspect. Policy/budget/transport errors propagate so the caller can degrade
// to a concern.
func replayLogin(ctx context.Context, eng *httpengine.Engine, method, rawURL string, headers map[string]string, body string) (finding.Evidence, error) {
	ev, err := eng.DoAnonymous(ctx, httpengine.Request{Method: method, URL: rawURL, Headers: headers, Body: body})
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return ev, nil
		}
		return ev, err
	}
	return ev, nil
}

// concernReason maps an engine error to a short, non-leaking category string. A
// raw transport error may embed the full URL (with a token-bearing query), so the
// error text is NEVER interpolated into evidence.
func concernReason(err error) string {
	switch {
	case errors.Is(err, httpengine.ErrBlocked):
		return "blocked by policy, e.g. a read-only engagement"
	case errors.Is(err, httpengine.ErrBudget):
		return "request budget exhausted"
	default:
		return "transport error"
	}
}

// nonexistentUsername derives a same-shape username that is overwhelmingly
// unlikely to exist, so replaying it attacks no real account. An email input
// yields a random local-part on the SAME domain (preserving any tenant/domain
// routing); a plain input yields a random plain string. It never uses a fixed
// literal domain.
func nonexistentUsername(real string) string {
	suffix := randToken()
	if at := strings.LastIndexByte(real, '@'); at >= 0 {
		domain := real[at+1:]
		return "zz-nonexistent-" + suffix + "@" + domain
	}
	return "zz_nonexistent_" + suffix
}

// randToken returns a short random hex token for building a nonexistent username.
func randToken() string {
	var b [8]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		// crypto/rand failure is practically impossible; fall back to a
		// time-based value so the username is still unique enough.
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return fmt.Sprintf("%x", b[:])
}

// rewriteBody replaces realUser with newUser in body, in BOTH its raw form (a
// JSON body carries a@b.com verbatim) and its percent-encoded form (a
// form-urlencoded body carries a%40b.com). It leaves the rest of the body — the
// password and any CSRF token — untouched.
func rewriteBody(body, realUser, newUser string) string {
	out := strings.ReplaceAll(body, realUser, newUser)
	if esc := url.QueryEscape(realUser); esc != realUser {
		out = strings.ReplaceAll(out, esc, url.QueryEscape(newUser))
	}
	return out
}

// bodyContainsUser reports whether realUser appears in body in either its raw or
// its percent-encoded form.
func bodyContainsUser(body, realUser string) bool {
	if strings.Contains(body, realUser) {
		return true
	}
	if esc := url.QueryEscape(realUser); esc != realUser && strings.Contains(body, esc) {
		return true
	}
	return false
}

// dropPasswordField builds the malformed guard probe by removing the password
// field from body, yielding a request that is well-formed enough to be parsed
// but fails input validation BEFORE the auth check. It handles a flat JSON object
// and a form-urlencoded body; when no password field can be identified it falls
// back to an empty body (a reliably pre-auth-rejected login request).
func dropPasswordField(body string) string {
	var m map[string]any
	if json.Unmarshal([]byte(body), &m) == nil {
		changed := false
		for k := range m {
			if isPasswordField(k) {
				delete(m, k)
				changed = true
			}
		}
		if changed {
			if b, err := json.Marshal(m); err == nil {
				return string(b)
			}
		}
		return ""
	}
	if vals, err := url.ParseQuery(body); err == nil && len(vals) > 0 {
		changed := false
		for k := range vals {
			if isPasswordField(k) {
				vals.Del(k)
				changed = true
			}
		}
		if changed {
			return vals.Encode()
		}
	}
	return ""
}

func isPasswordField(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "pass") || strings.Contains(n, "pwd")
}

// replayHeaders returns a new header map safe to replay: it keeps the full
// captured set (including the pre-auth Cookie, any CSRF token, and Content-Type —
// dropping the cookie would make the check dead on cookie-CSRF stacks) and strips
// only client-managed headers and any Authorization. Matching is
// case-insensitive.
func replayHeaders(h map[string]string) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		switch strings.ToLower(k) {
		case "host", "content-length", "connection", "authorization":
			continue
		}
		out[k] = v
	}
	return out
}

// mapValueCI looks a key up case-insensitively, returning "" when absent.
func mapValueCI(m map[string]string, key string) string {
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

// throttleSignal reports whether this response is a throttle/lockout signal, with
// a short reason. Signals: HTTP 429; HTTP 423 (Locked); any Retry-After header; a
// lockout phrase in the body; or a latency climb to at least baseline*factor.
func throttleSignal(ev finding.Evidence, elapsed, baseline time.Duration, factor float64) (bool, string) {
	switch ev.Response.Status {
	case 429:
		return true, "HTTP 429 Too Many Requests"
	case 423:
		return true, "HTTP 423 Locked"
	}
	if mapValueCI(ev.Response.Headers, "Retry-After") != "" {
		return true, "Retry-After header present"
	}
	low := strings.ToLower(ev.Response.Body)
	for _, p := range lockoutPhrases {
		if strings.Contains(low, p) {
			return true, "lockout phrase in response body: " + p
		}
	}
	if factor > 0 && baseline > 0 && elapsed >= time.Duration(float64(baseline)*factor) {
		return true, "latency climbed past the throttle factor"
	}
	return false, ""
}

// rateLimitConcern builds an Unverified concern: an inconclusive outcome that must
// never be reported as a proven weakness. The reason is a static, non-leaking
// string joined to the already-redacted URL.
func rateLimitConcern(redactedURL, reason string) finding.Finding {
	return finding.Finding{
		Title:        "Login rate-limiting could not be verified",
		Class:        "missing-rate-limit",
		Severity:     "medium",
		Endpoint:     redactedURL,
		Unverified:   true,
		Verification: "concern",
		Consequence:  "Whether the login endpoint throttles repeated failed authentication attempts could not be proven, so a brute-force / credential-stuffing exposure cannot be ruled out.",
		Remediation:  "Manually confirm that repeated failed logins are rate-limited per account and per source IP (e.g. backoff, temporary lockout, or CAPTCHA), returning a throttling response such as 429 once a small threshold is exceeded.",
		Evidence:     []finding.Evidence{{Note: reason + " at " + redactedURL}},
	}
}

// rateLimitFinding builds the proven Medium finding: N failed logins completed
// with no throttle signal and the reach-the-auth-check guard passed.
func rateLimitFinding(redactedURL string, n int, proof []finding.Evidence) finding.Finding {
	return finding.Finding{
		Title:       "Missing rate-limiting on the login endpoint",
		Class:       "missing-rate-limit",
		Severity:    "medium",
		Endpoint:    redactedURL,
		Consequence: fmt.Sprintf("The login endpoint accepted %d consecutive failed authentication attempts with no throttling, lockout, or slowdown, so an attacker can brute-force passwords or stuff leaked credentials at full speed.", n),
		Remediation: "Rate-limit failed login attempts per account and per source IP (e.g. exponential backoff, a temporary lockout, or a CAPTCHA after a few failures) and return a throttling response (429 with Retry-After) once the threshold is exceeded.",
		Evidence:    proof,
	}
}

// rateLimitEvidence captures one replay attempt's outcome for the proof. Unlike
// jwtforgery.redactedEvidence (which records a hardcoded GET for its token
// probes), it records the ACTUAL replay method — the captured login method, i.e.
// POST — so the proof's evidence matches the finding's thesis that the login
// POST was replayed unthrottled, and it records the per-attempt elapsed time (in
// the Note) behind the no-throttle brake decision. Redaction is identical: the
// request is reduced to method + redacted URL (the Body carries the password and
// any CSRF token, so it is dropped; no headers are kept), and only the response
// status and body are retained.
func rateLimitEvidence(note, method, redactedURL string, elapsed time.Duration, ev finding.Evidence) finding.Evidence {
	return finding.Evidence{
		Request:  finding.CapturedRequest{Method: method, URL: redactedURL},
		Response: finding.CapturedResponse{Status: ev.Response.Status, Body: ev.Response.Body},
		Note:     fmt.Sprintf("%s (elapsed %.2fms)", note, float64(elapsed.Microseconds())/1000.0),
	}
}
