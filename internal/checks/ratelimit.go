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
	// now is a clock seam for tests; nil means time.Now. Production always leaves
	// it nil (DefaultRateLimitOptions). It lets a test feed deterministic
	// per-attempt timing so the latency-climb heuristic cannot flake on
	// sub-millisecond httptest baselines under parallel load.
	now func() time.Time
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

// rateLimitKind parameterizes the shared rate-limit replay core by endpoint
// variety: the plan/finding class plus every piece of report wording, so a login
// replay and a password-reset replay produce endpoint-appropriate findings and
// concerns from one code path. loginRateLimitKind reproduces the historical login
// wording and the "missing-rate-limit" class byte-for-byte (the v1.1a login
// output must never change); resetRateLimitKind carries password-reset wording and
// the distinct "missing-rate-limit-reset" class.
type rateLimitKind struct {
	class string
	// rateLimitConcern (an inconclusive outcome).
	concernTitle       string
	concernConsequence string
	concernRemediation string
	// rateLimitFinding (a proven Medium finding).
	findingTitle       string
	findingConsequence func(n int) string
	findingRemediation string
	// Per-situation reason/evidence strings woven through rateLimitReplay.
	budgetReason    string                              // insufficient-budget concern reason
	badProbeSendErr string                              // bad guard probe could not be sent (prefix before " (reason)")
	badProbeSuccess string                              // bad guard probe unexpectedly succeeded
	guardIndistinct string                              // bad vs malformed shapes equivalent: guard could not prove it reached the check
	replaySuccess   string                              // a replayed attempt unexpectedly succeeded
	evidenceNote    func(attempt, n, status int) string // per-attempt proof note
	// abortOnAnySuccess, when true, makes ANY 2xx response — even an empty-bodied
	// one — OR a terminal 3xx abort the replay to a concern; used by endpoints where
	// such a response means a persistent side effect such as account creation, so the
	// bounded-creation guarantee holds even when isSuccess's non-empty-body check
	// would miss an empty 2xx or a bare 3xx. It defaults false, so login and reset
	// are unaffected.
	abortOnAnySuccess bool
}

// loginRateLimitKind reproduces the v1.1a login wording and class EXACTLY; every
// string here must stay byte-identical so the login check's report output never
// changes.
var loginRateLimitKind = rateLimitKind{
	class:              "missing-rate-limit",
	concernTitle:       "Login rate-limiting could not be verified",
	concernConsequence: "Whether the login endpoint throttles repeated failed authentication attempts could not be proven, so a brute-force / credential-stuffing exposure cannot be ruled out.",
	concernRemediation: "Manually confirm that repeated failed logins are rate-limited per account and per source IP (e.g. backoff, temporary lockout, or CAPTCHA), returning a throttling response such as 429 once a small threshold is exceeded.",
	findingTitle:       "Missing rate-limiting on the login endpoint",
	findingConsequence: func(n int) string {
		return fmt.Sprintf("The login endpoint accepted %d consecutive failed authentication attempts with no throttling, lockout, or slowdown, so an attacker can brute-force passwords or stuff leaked credentials at full speed.", n)
	},
	findingRemediation: "Rate-limit failed login attempts per account and per source IP (e.g. exponential backoff, a temporary lockout, or a CAPTCHA after a few failures) and return a throttling response (429 with Retry-After) once the threshold is exceeded.",
	budgetReason:       "insufficient request budget to run the login rate-limit replay without exhausting the engagement budget",
	badProbeSendErr:    "the bad-credentials guard probe could not be sent",
	badProbeSuccess:    "the bad-credentials guard probe unexpectedly succeeded, so failed-login rate-limiting cannot be assessed here",
	guardIndistinct:    "the probe did not provably reach the auth check: the bad-credentials and malformed requests returned the same response shape",
	replaySuccess:      "a replayed failed-login attempt unexpectedly succeeded, so the replay outcome is inconsistent and cannot prove missing rate-limiting",
	evidenceNote: func(attempt, n, status int) string {
		return fmt.Sprintf("attempt %d/%d: failed login rejected with no throttle signal (status %d)", attempt, n, status)
	},
}

// resetRateLimitKind carries the password-reset wording (reset flooding /
// account-enumeration amplification, NOT password brute-force) and the distinct
// "missing-rate-limit-reset" class, so a reset finding never reads with login
// language nor collides with the login class in the plan.
var resetRateLimitKind = rateLimitKind{
	class:              "missing-rate-limit-reset",
	concernTitle:       "Password-reset rate-limiting could not be verified",
	concernConsequence: "Whether the password-reset endpoint throttles repeated reset requests could not be proven, so a reset-flooding / account-enumeration-amplification exposure cannot be ruled out.",
	concernRemediation: "Manually confirm that repeated password-reset requests are rate-limited per account and per source IP (e.g. backoff, temporary lockout, or CAPTCHA), returning a throttling response such as 429 once a small threshold is exceeded.",
	findingTitle:       "Missing rate-limiting on the password-reset endpoint",
	findingConsequence: func(n int) string {
		return fmt.Sprintf("The password-reset endpoint accepted %d consecutive reset requests with no throttling, lockout, or slowdown, so an attacker can flood password-reset emails and amplify account enumeration at full speed.", n)
	},
	findingRemediation: "Rate-limit password-reset requests per account and per source IP (e.g. exponential backoff, a temporary lockout, or a CAPTCHA after a few requests) and return a throttling response (429 with Retry-After) once the threshold is exceeded.",
	budgetReason:       "insufficient request budget to run the password-reset rate-limit replay without exhausting the engagement budget",
	badProbeSendErr:    "the bad-email guard probe could not be sent",
	badProbeSuccess:    "the bad-email guard probe unexpectedly succeeded, so password-reset rate-limiting cannot be assessed here",
	guardIndistinct:    "the probe did not provably reach the account lookup: the bad-email and malformed requests returned the same response shape",
	replaySuccess:      "a replayed password-reset request unexpectedly succeeded, so the replay outcome is inconsistent and cannot prove missing rate-limiting",
	evidenceNote: func(attempt, n, status int) string {
		return fmt.Sprintf("attempt %d/%d: password-reset request rejected with no throttle signal (status %d)", attempt, n, status)
	},
}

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

	// Build the same-shape nonexistent-user bodies. Without the submitted
	// username value we cannot rewrite the body robustly, so we degrade.
	realUser := cap.SubmittedUser
	if realUser == "" || !bodyContainsUser(cap.Body, realUser) {
		return rateLimitConcern(loginRateLimitKind, red, "the submitted username is unknown or not present in the captured login body, so a safe non-destructive replay cannot be built"), nil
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

	return rateLimitReplay(ctx, eng, method, cap.URL, headers, badBody, malformedBody, loginRateLimitKind, opts)
}

// CheckResetRateLimit probes whether a password-reset endpoint enforces
// rate-limiting, by replaying the captured reset request N times. It is the reset
// sibling of CheckRateLimit, delegating to the same rateLimitReplay core but
// passing resetRateLimitKind — the distinct "missing-rate-limit-reset" class and
// password-reset-specific wording — so a reset finding never collides with the
// login class in the plan nor reads with login language.
//
// It is FULLY non-destructive: the replayed ("bad") body carries a NON-EXISTENT
// email (nonexistentUsername preserves the captured address's domain), so no real
// account is touched and no reset email is sent to any real user. The malformed
// guard probe drops the email-bearing field entirely, so it too carries no real
// address. The captured Body (the real submitted email) is used only to build the
// replay bodies locally; it is never logged nor placed in a finding or error.
//
// It is deliberately conservative — like CheckRateLimit it NEVER raises a false
// finding. In particular, anti-enumeration reset endpoints that return an
// identical generic 2xx ("if that account exists, a link was sent") for existent
// and nonexistent emails make the bad probe look like a success (or make the
// bad-vs-malformed probes look equivalent), so the shared core degrades to a
// concern rather than claiming a finding. A reset endpoint that returns a 2xx body
// for a well-formed request can therefore only ever yield a concern here.
func CheckResetRateLimit(ctx context.Context, eng *httpengine.Engine, cap browserrecon.LoginRequest, opts RateLimitOptions) (finding.Finding, error) {
	red := llm.RedactURL(cap.URL)

	// Without the submitted email value we cannot rewrite the body robustly, so
	// we degrade — mirrors CheckRateLimit.
	realUser := cap.SubmittedUser
	if realUser == "" || !bodyContainsUser(cap.Body, realUser) {
		return rateLimitConcern(resetRateLimitKind, red, "the submitted email is unknown or not present in the captured password-reset body, so a safe non-destructive replay cannot be built"), nil
	}
	newUser := nonexistentUsername(realUser)
	badBody := rewriteBody(cap.Body, realUser, newUser)
	// Drop the email field from the already-rewritten badBody (not the captured
	// body): if the real address also sits in a second field, this guarantees the
	// malformed probe carries no real email either, and it mirrors
	// dropPasswordField(badBody) in CheckRateLimit.
	malformedBody := dropIdentityField(badBody, cap.UserField, newUser)

	headers := replayHeaders(cap.Headers)
	if cap.ContentType != "" && mapValueCI(headers, "Content-Type") == "" {
		headers["Content-Type"] = cap.ContentType
	}
	method := cap.Method
	if method == "" {
		method = "POST"
	}

	return rateLimitReplay(ctx, eng, method, cap.URL, headers, badBody, malformedBody, resetRateLimitKind, opts)
}

// registrationRateLimitKind carries the registration (account sign-up) wording —
// automated-sign-up abuse / mass account-creation flooding, NOT password
// brute-force or reset flooding — and the distinct "missing-rate-limit-registration"
// class, so a registration finding never collides with the login or reset class in
// the plan nor reads with their language.
var registrationRateLimitKind = rateLimitKind{
	class:              "missing-rate-limit-registration",
	concernTitle:       "Registration rate-limiting could not be verified",
	concernConsequence: "Whether the registration endpoint throttles repeated sign-up requests could not be proven, so an automated-sign-up / mass-account-creation exposure cannot be ruled out.",
	concernRemediation: "Manually confirm that repeated registration requests are rate-limited per source IP (e.g. backoff, temporary lockout, or CAPTCHA), returning a throttling response such as 429 once a small threshold is exceeded.",
	findingTitle:       "Missing rate-limiting on the registration endpoint",
	findingConsequence: func(n int) string {
		return fmt.Sprintf("The registration endpoint accepted %d consecutive sign-up requests with no throttling, lockout, or slowdown, so an attacker can mass-create accounts and flood automated sign-ups at full speed.", n)
	},
	findingRemediation: "Rate-limit registration requests per source IP (e.g. exponential backoff, a temporary lockout, or a CAPTCHA after a few requests) and return a throttling response (429 with Retry-After) once the threshold is exceeded.",
	budgetReason:       "insufficient request budget to run the registration rate-limit replay without exhausting the engagement budget",
	badProbeSendErr:    "the duplicate-identity guard probe could not be sent",
	badProbeSuccess:    "a sign-up attempt unexpectedly created an account (the app does not enforce identity uniqueness), so registration rate-limiting cannot be assessed non-destructively here",
	guardIndistinct:    "the probe did not provably reach the registration uniqueness check: the duplicate-identity and malformed requests returned the same response shape",
	replaySuccess:      "a replayed sign-up attempt unexpectedly created an account (the app does not enforce identity uniqueness), so the replay cannot continue non-destructively and missing rate-limiting cannot be proven",
	evidenceNote: func(attempt, n, status int) string {
		return fmt.Sprintf("attempt %d/%d: duplicate sign-up rejected with no throttle signal (status %d)", attempt, n, status)
	},
	// A 2xx (or a terminal 3xx) on a sign-up means an account may have been created
	// (a persistent side effect), so ANY 2xx — even an empty-bodied 201/204 — or a
	// bare terminal 3xx aborts the replay to a concern before the N-replay burst. At
	// most a small bounded number of duplicates of the operator's OWN identity are
	// created on a no-uniqueness app — the browser capture submit plus the guard
	// probe (≤2) — before the first success aborts the check.
	abortOnAnySuccess: true,
}

// CheckRegistrationRateLimit probes whether a registration (account sign-up)
// endpoint enforces rate-limiting, by replaying the captured sign-up request N
// times. It is the registration sibling of CheckRateLimit / CheckResetRateLimit,
// delegating to the same rateLimitReplay core but passing registrationRateLimitKind
// — the distinct "missing-rate-limit-registration" class and sign-up-specific
// wording — so a registration finding never collides with the login or reset class
// in the plan nor reads with their language.
//
// It is non-destructive to THIRD parties: unlike login/reset it does NO body
// rewrite — the replayed ("bad") body is the captured body as-is, carrying the
// operator's OWN (duplicate) identity. The whole point is that the identity already
// EXISTS, so a correct app bounces every replay with a uniqueness error and no new
// account is created. Should the app instead return ANY 2xx or a terminal 3xx (it
// does not enforce uniqueness, so a sign-up may have created an account), the shared
// core aborts at that FIRST success to a concern — so at most a small bounded number
// of duplicates of the operator's OWN identity are created (the browser capture
// submit plus the guard probe, ≤2) before the N-replay burst, which never starts,
// and never a third party's account. On a correct app that enforces uniqueness the
// count is 0. This kind sets abortOnAnySuccess, so even an EMPTY-bodied 201/204
// (which isSuccess's non-empty-body check would miss) or a bare, unfollowed 3xx
// aborts — closing the empty-2xx and terminal-3xx boundaries and holding that
// bounded-creation guarantee. The malformed guard probe drops the
// identity-bearing field entirely. The captured
// Body (the operator's own identity and password) is used only to build the replay
// bodies locally; it is never logged nor placed in a finding or error.
//
// It is deliberately conservative — like its siblings it NEVER raises a false
// finding. Any ambiguity (insufficient budget, a blocked/budget/transport error, a
// guard that cannot prove the probe reached the uniqueness check, or an unexpected
// account-creation success) degrades to an Unverified concern. The FIRST throttle
// signal returns a zero Finding{} (a brake is present).
func CheckRegistrationRateLimit(ctx context.Context, eng *httpengine.Engine, cap browserrecon.LoginRequest, opts RateLimitOptions) (finding.Finding, error) {
	red := llm.RedactURL(cap.URL)

	// The identity marker must be present in the captured body to build a safe
	// malformed probe (and to confirm the body really carries the duplicate
	// identity); without it we degrade — mirrors CheckRateLimit / CheckResetRateLimit.
	realUser := cap.SubmittedUser
	if realUser == "" || !bodyContainsUser(cap.Body, realUser) {
		return rateLimitConcern(registrationRateLimitKind, red, "the submitted identity is unknown or not present in the captured registration body, so a safe non-destructive replay cannot be built"), nil
	}

	// No body rewrite: the captured body already carries the operator's OWN
	// (duplicate) identity, which is exactly what a correct app rejects for
	// uniqueness. The malformed probe drops that identity field so it fails input
	// validation BEFORE the uniqueness check.
	badBody := cap.Body
	malformedBody := dropIdentityField(cap.Body, cap.UserField, cap.SubmittedUser)

	headers := replayHeaders(cap.Headers)
	if cap.ContentType != "" && mapValueCI(headers, "Content-Type") == "" {
		headers["Content-Type"] = cap.ContentType
	}
	method := cap.Method
	if method == "" {
		method = "POST"
	}

	f, err := rateLimitReplay(ctx, eng, method, cap.URL, headers, badBody, malformedBody, registrationRateLimitKind, opts)

	// Registration-local redaction: unlike login/reset (whose submitted identity is a
	// random/nonexistent value), the registration duplicate is the operator's REAL
	// identity, so a server that echoes it (e.g. "<identity> already registered")
	// would place that identity into the finding's evidence. Scrub it — in both its
	// raw and percent-encoded forms — from every evidence response body before
	// returning. Only the finding path carries bodies; the concern path's Note is a
	// static string, so this is a no-op there. strings.Replace is allocation-free when
	// the identity is absent.
	placeholder := "[identity]"
	// Defense in depth: an empty identity is already rejected above (concern, no
	// finding), but guard the scrub too — strings.ReplaceAll with an empty old
	// string would insert the placeholder between every character and corrupt the
	// body.
	if cap.SubmittedUser == "" {
		return f, err
	}
	esc := url.QueryEscape(cap.SubmittedUser)
	for i := range f.Evidence {
		b := f.Evidence[i].Response.Body
		if b == "" {
			continue
		}
		b = strings.ReplaceAll(b, cap.SubmittedUser, placeholder)
		if esc != cap.SubmittedUser {
			b = strings.ReplaceAll(b, esc, placeholder)
		}
		f.Evidence[i].Response.Body = b
	}
	return f, err
}

// replayAbortsOnSuccess reports whether a probe/replay response must abort the
// replay to a concern because it looks like a success. It is isSuccess (a non-empty
// 2xx) OR, when kind.abortOnAnySuccess is set, ANY 2xx OR terminal 3xx — even an
// empty-bodied 201/204, and even a bare, unfollowed 3xx (the httpengine returns a
// terminal 3xx when the redirect target is out of scope or the hop budget is
// exhausted, and looksLikeAuthFailure flags only a 3xx whose Location is a LOGIN
// path). The broadening is opt-in per kind so login and reset keep their exact
// behavior; registration opts in so a response that may have persisted an account
// — a 2xx with any body, or a terminal 3xx redirect away from a created account —
// stops the burst, holding the bounded-creation guarantee. A 429/423 throttle is
// 4xx, so it is unaffected here and remains caught by throttleSignal.
func replayAbortsOnSuccess(kind rateLimitKind, ev finding.Evidence) bool {
	if isSuccess(ev) {
		return true
	}
	s := ev.Response.Status
	return kind.abortOnAnySuccess && s >= 200 && s < 400
}

// rateLimitReplay is the endpoint-agnostic rate-limit replay core: given a method,
// URL, headers, and the two guard bodies (a well-formed bad-credentials body and a
// malformed body), it reserves budget, runs the reach-the-auth-check guard, and
// replays badBody N times watching for a throttle signal. It returns a zero
// Finding{} on the first throttle signal (a brake is present), an Unverified
// rateLimitConcern on any ambiguity (insufficient budget, a blocked/budget/
// transport error, a guard that cannot prove the probe reaches the auth check, or
// an unexpected success), or a Medium rateLimitFinding only when all N attempts
// complete cleanly and the guard passed. It is deliberately conservative — it
// NEVER raises a false finding. It computes the redacted URL internally and sends
// requests to rawURL; rawURL is never logged nor placed in a finding or error.
func rateLimitReplay(ctx context.Context, eng *httpengine.Engine, method, rawURL string, headers map[string]string, badBody, malformedBody string, kind rateLimitKind, opts RateLimitOptions) (finding.Finding, error) {
	red := llm.RedactURL(rawURL)

	// 1. Budget pre-reserve: guard (2) + N attempts must fit, or we must not
	//    start a replay burst we cannot finish.
	if eng.RequestsRemaining() < opts.N+2 {
		return rateLimitConcern(kind, red, kind.budgetReason), nil
	}

	// 2. Reach-the-auth-check guard. A bad-credentials probe (well-formed,
	//    nonexistent user) and a malformed probe (same body, password field
	//    dropped) must produce DIFFERENT response shapes — proof the server
	//    distinguishes wrong-password from malformed, i.e. the probe reaches the
	//    auth check. If it cannot (stale CSRF bounce, WAF, generic validation
	//    wall), we fail safe to a concern.
	bad, err := replayLogin(ctx, eng, method, rawURL, headers, badBody)
	if err != nil {
		return rateLimitConcern(kind, red, kind.badProbeSendErr+" ("+concernReason(err)+")"), nil
	}
	if replayAbortsOnSuccess(kind, bad) {
		return rateLimitConcern(kind, red, kind.badProbeSuccess), nil
	}
	mal, err := replayLogin(ctx, eng, method, rawURL, headers, malformedBody)
	if err != nil {
		return rateLimitConcern(kind, red, "the malformed guard probe could not be sent ("+concernReason(err)+")"), nil
	}
	if bodyShapeEquivalent(bad.Response, mal.Response) {
		return rateLimitConcern(kind, red, kind.guardIndistinct), nil
	}

	// 3. Replay N failed logins, watching for the first throttle signal.
	nowFn := opts.now
	if nowFn == nil {
		nowFn = time.Now
	}
	var baseline time.Duration
	proof := make([]finding.Evidence, 0, opts.N)
	for i := 0; i < opts.N; i++ {
		start := nowFn()
		ev, err := replayLogin(ctx, eng, method, rawURL, headers, badBody)
		elapsed := nowFn().Sub(start)
		if err != nil {
			return rateLimitConcern(kind, red, "the replay was aborted before completing all attempts ("+concernReason(err)+"), so the absence of rate-limiting is unproven"), nil
		}
		if replayAbortsOnSuccess(kind, ev) {
			return rateLimitConcern(kind, red, kind.replaySuccess), nil
		}
		if i == 0 {
			baseline = elapsed
		}
		if signaled, why := throttleSignal(ev, elapsed, baseline, opts.LatencyFactor); signaled {
			_ = why
			return finding.Finding{}, nil // a brake is present; stop early, no finding
		}
		proof = append(proof, rateLimitEvidence(kind.evidenceNote(i+1, opts.N, ev.Response.Status), method, red, elapsed, ev))
	}

	// 4. N clean attempts, guard passed: the endpoint has no brake.
	return rateLimitFinding(kind, red, opts.N, proof), nil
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

// dropIdentityField builds the malformed guard probe for a password-reset request
// (which has no password field) by removing the field that carries the email
// address, yielding a request that parses but fails input validation BEFORE any
// account lookup. The field is identified by fieldName when non-empty (an
// case-insensitive exact match on the captured UserField); otherwise it is the
// field whose value equals value. It handles a flat JSON object and a
// form-urlencoded body; when the field cannot be identified it falls back to an
// empty body (a reliably pre-processing-rejected reset request). dropPasswordField
// is left untouched for the login check.
func dropIdentityField(body, fieldName, value string) string {
	var m map[string]any
	if json.Unmarshal([]byte(body), &m) == nil {
		if k, ok := identityKeyJSON(m, fieldName, value); ok {
			delete(m, k)
			if b, err := json.Marshal(m); err == nil {
				return string(b)
			}
		}
		return ""
	}
	if vals, err := url.ParseQuery(body); err == nil && len(vals) > 0 {
		if k, ok := identityKeyForm(vals, fieldName, value); ok {
			vals.Del(k)
			return vals.Encode()
		}
	}
	return ""
}

// identityKeyJSON picks the email-bearing key of a decoded JSON object: first a
// key matching fieldName (case-insensitive), else a key whose string value equals
// value. The two deterministic passes avoid any dependence on map iteration order.
func identityKeyJSON(m map[string]any, fieldName, value string) (string, bool) {
	if fieldName != "" {
		for k := range m {
			if strings.EqualFold(k, fieldName) {
				return k, true
			}
		}
	}
	for k, v := range m {
		if s, ok := v.(string); ok && s == value {
			return k, true
		}
	}
	return "", false
}

// identityKeyForm is identityKeyJSON for a form-urlencoded body. url.ParseQuery
// has already percent-decoded the values, so the value comparison matches the raw
// email even when the wire form carried it as a%40b.com.
func identityKeyForm(vals url.Values, fieldName, value string) (string, bool) {
	if fieldName != "" {
		for k := range vals {
			if strings.EqualFold(k, fieldName) {
				return k, true
			}
		}
	}
	for k, vs := range vals {
		for _, v := range vs {
			if v == value {
				return k, true
			}
		}
	}
	return "", false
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
func rateLimitConcern(kind rateLimitKind, redactedURL, reason string) finding.Finding {
	return finding.Finding{
		Title:        kind.concernTitle,
		Class:        kind.class,
		Severity:     "medium",
		Endpoint:     redactedURL,
		Unverified:   true,
		Verification: "concern",
		Consequence:  kind.concernConsequence,
		Remediation:  kind.concernRemediation,
		Evidence:     []finding.Evidence{{Note: reason + " at " + redactedURL}},
	}
}

// rateLimitFinding builds the proven Medium finding: N attempts completed with no
// throttle signal and the reach-the-auth-check guard passed. Its class and wording
// come from kind, so the login and reset variants carry distinct, endpoint-correct
// text and classes.
func rateLimitFinding(kind rateLimitKind, redactedURL string, n int, proof []finding.Evidence) finding.Finding {
	return finding.Finding{
		Title:       kind.findingTitle,
		Class:       kind.class,
		Severity:    "medium",
		Endpoint:    redactedURL,
		Consequence: kind.findingConsequence(n),
		Remediation: kind.findingRemediation,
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
