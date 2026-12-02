package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/plan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func classesOf(fs []finding.Finding) map[string]finding.Finding {
	m := map[string]finding.Finding{}
	for _, f := range fs {
		m[f.Class] = f
	}
	return m
}

func TestPostureProposedItem_NonMutatingProposed(t *testing.T) {
	it, ok := PostureProposedItem("security-headers", "http://x.test")
	require.True(t, ok)
	assert.False(t, it.Mutating)
	assert.Equal(t, plan.StatusProposed, it.Status)
	assert.Equal(t, "security-headers", it.Class)
	assert.Equal(t, "security-headers", it.CheckID)
	assert.Equal(t, "http://x.test", it.Target)
	assert.NotEmpty(t, it.ID)

	_, ok = PostureProposedItem("nope", "http://x.test")
	assert.False(t, ok)
}

func TestPostureCheckIDs_SortedAndContainsSecurityHeaders(t *testing.T) {
	ids := PostureCheckIDs()
	assert.Contains(t, ids, "security-headers")
	for i := 1; i < len(ids); i++ {
		assert.Less(t, ids[i-1], ids[i])
	}
}

func TestIsHTTPS(t *testing.T) {
	assert.True(t, isHTTPS("https://a.test/x"))
	assert.True(t, isHTTPS("HTTPS://a.test"))
	assert.False(t, isHTTPS("http://a.test"))
	assert.False(t, isHTTPS("a.test"))
}

func TestSecurityHeaders_FlagsMissing(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html>ok</html>"))
	})
	fs, err := PostureRegistry["security-headers"].Run(context.Background(), eng, base+"/some/path?q=1", "", false)
	require.NoError(t, err)
	got := classesOf(fs)
	for _, c := range []string{"missing-csp", "missing-x-content-type-options", "missing-referrer-policy", "missing-x-frame-options", "missing-permissions-policy"} {
		f, ok := got[c]
		require.True(t, ok, c)
		assert.False(t, f.Unverified)
		assert.False(t, f.Active)
		assert.Equal(t, base, f.Endpoint)
		assert.NotEmpty(t, f.Evidence)
		assert.NotEmpty(t, f.Title)
		assert.NotEmpty(t, f.Consequence)
		assert.NotEmpty(t, f.Remediation)
		assert.NotEmpty(t, f.Severity)
	}
	assert.Equal(t, "medium", got["missing-csp"].Severity)
	assert.Equal(t, "low", got["missing-referrer-policy"].Severity)
	_, hsts := got["missing-hsts"]
	assert.False(t, hsts, "http target must not get HSTS finding")
}

func TestSecurityHeaders_WeakNosniff(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "sniff")
		w.WriteHeader(200)
	})
	fs, err := PostureRegistry["security-headers"].Run(context.Background(), eng, base, "", false)
	require.NoError(t, err)
	assert.Contains(t, classesOf(fs), "missing-x-content-type-options")
}

func TestSecurityHeaders_PresentHeadersNoFinding(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("content-security-policy", "default-src 'self'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "NoSniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=()")
		w.WriteHeader(200)
	})
	fs, err := PostureRegistry["security-headers"].Run(context.Background(), eng, base, "", false)
	require.NoError(t, err)
	assert.Empty(t, fs)
}

func TestSecurityHeaders_HSTSNAOverHTTP(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	fs, err := PostureRegistry["security-headers"].Run(context.Background(), eng, base, "", false)
	require.NoError(t, err)
	assert.NotContains(t, classesOf(fs), "missing-hsts")

	// https path: the engine cannot trust an httptest TLS cert, so grade directly.
	ev := finding.Evidence{Response: finding.CapturedResponse{Status: 200, Headers: map[string]string{}}}
	assert.Contains(t, classesOf(gradeSecurityHeaders("https://x.test", ev)), "missing-hsts")
	assert.NotContains(t, classesOf(gradeSecurityHeaders("http://x.test", ev)), "missing-hsts")
}

func TestSecurityHeaders_AuthRequiredIsNA(t *testing.T) {
	for _, code := range []int{401, 403} {
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })
		fs, err := PostureRegistry["security-headers"].Run(context.Background(), eng, base, "", false)
		require.NoError(t, err, code)
		assert.Empty(t, fs, code)
	}
}

func TestSecurityHeaders_Non2xxIsNA(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	fs, err := PostureRegistry["security-headers"].Run(context.Background(), eng, base, "", false)
	require.NoError(t, err)
	assert.Empty(t, fs)
}

// TestSecurityHeaders_NonHTMLResponse_NoDocumentFindings pins posture-D: a 2xx
// whose Content-Type is not a document (JSON API root) must not accrue the
// document-only header gaps (CSP, X-Frame-Options, Permissions-Policy), which do
// not apply to a non-rendered response. nosniff/HSTS still apply broadly.
func TestSecurityHeaders_NonHTMLResponse_NoDocumentFindings(t *testing.T) {
	ev := finding.Evidence{Response: finding.CapturedResponse{Status: 200,
		Headers: map[string]string{"Content-Type": "application/json; charset=utf-8"}}}
	got := classesOf(gradeSecurityHeaders("https://api.test/", ev))
	for _, c := range []string{"missing-csp", "missing-x-frame-options", "missing-permissions-policy"} {
		_, ok := got[c]
		assert.False(t, ok, "%s must not fire on a non-HTML response", c)
	}
	// Transport/sniffing headers still apply to any response.
	_, hasHSTS := got["missing-hsts"]
	assert.True(t, hasHSTS, "HSTS applies to any HTTPS response")
	_, hasNosniff := got["missing-x-content-type-options"]
	assert.True(t, hasNosniff, "nosniff applies to any response")
}

// TestSecurityHeaders_CSPFrameAncestorsSuppressesXFO pins posture-E: CSP
// frame-ancestors is an equivalent (stronger) clickjacking defense, so a missing
// X-Frame-Options is not a gap when CSP carries frame-ancestors.
func TestSecurityHeaders_CSPFrameAncestorsSuppressesXFO(t *testing.T) {
	ev := finding.Evidence{Response: finding.CapturedResponse{Status: 200,
		Headers: map[string]string{
			"Content-Type":            "text/html",
			"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
		}}}
	got := classesOf(gradeSecurityHeaders("https://app.test/", ev))
	_, ok := got["missing-x-frame-options"]
	assert.False(t, ok, "CSP frame-ancestors covers clickjacking; XFO is not a separate gap")
	_, csp := got["missing-csp"]
	assert.False(t, csp, "CSP is present")

	// Two CSP headers (flattened with ", ") — frame-ancestors in the second policy
	// still suppresses XFO.
	ev2 := finding.Evidence{Response: finding.CapturedResponse{Status: 200,
		Headers: map[string]string{
			"Content-Type":            "text/html",
			"Content-Security-Policy": "default-src 'self', frame-ancestors 'none'",
		}}}
	_, ok2 := classesOf(gradeSecurityHeaders("https://app.test/", ev2))["missing-x-frame-options"]
	assert.False(t, ok2, "frame-ancestors in any flattened CSP policy suppresses XFO")
}

// TestSecurityHeaders_HSTSKeyedOnFinalScheme pins posture-F: an http:// target
// the engine followed to https:// must be graded for HSTS on the final (https)
// scheme, not skipped because the original target was http.
func TestSecurityHeaders_HSTSKeyedOnFinalScheme(t *testing.T) {
	ev := finding.Evidence{
		Note:     "final URL after redirects: https://app.test/home",
		Response: finding.CapturedResponse{Status: 200, Headers: map[string]string{"Content-Type": "text/html"}},
	}
	got := classesOf(gradeSecurityHeaders("http://app.test/", ev))
	_, ok := got["missing-hsts"]
	assert.True(t, ok, "an http->https redirect root is graded for HSTS on the final scheme")
}

// TestSecurityHeaders_CrossHostRedirectNotGradedHTTPS pins the cross-host guard:
// an http target that redirects to an https page on a DIFFERENT host (SSO/www)
// must NOT be graded for HSTS on the final (other host's) scheme — the finding is
// reported against the original target, so grading the other host would be a false
// missing-hsts (Unverified=false) against a host that was never https.
func TestSecurityHeaders_CrossHostRedirectNotGradedHTTPS(t *testing.T) {
	ev := finding.Evidence{
		Note:     "final URL after redirects: https://sso.other.test/login",
		Response: finding.CapturedResponse{Status: 200, Headers: map[string]string{"Content-Type": "text/html"}},
	}
	got := classesOf(gradeSecurityHeaders("http://app.test/", ev))
	_, ok := got["missing-hsts"]
	assert.False(t, ok, "a cross-host https redirect must not grade HSTS against the http target")
	// Same-host upgrade is still graded (control).
	same := finding.Evidence{
		Note:     "final URL after redirects: https://app.test/home",
		Response: finding.CapturedResponse{Status: 200, Headers: map[string]string{"Content-Type": "text/html"}},
	}
	_, ok2 := classesOf(gradeSecurityHeaders("http://app.test/", same))["missing-hsts"]
	assert.True(t, ok2, "a same-host http->https upgrade is still graded for HSTS")
}

// TestCookieSecurity_SecureKeyedOnFinalScheme pins posture-F for cookies: a
// Secure-less session cookie set on a response that ended on https (via redirect
// from http) is a missing-Secure gap.
func TestCookieSecurity_SecureKeyedOnFinalScheme(t *testing.T) {
	ev := finding.Evidence{
		Note: "final URL after redirects: https://app.test/",
		Response: finding.CapturedResponse{Status: 200,
			Headers: map[string]string{"Set-Cookie": "sid=x; HttpOnly; SameSite=Lax"}},
	}
	fs := gradeCookies("http://app.test/", ev)
	require.Len(t, fs, 1)
	assert.Equal(t, "cookie-no-secure", fs[0].Class)
}

// --- cookie-security ---

func cookieHandler(cookies ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, c := range cookies {
			w.Header().Add("Set-Cookie", c)
		}
		w.WriteHeader(200)
	}
}

func runCookies(t *testing.T, h http.HandlerFunc, acct string) ([]finding.Finding, string) {
	t.Helper()
	eng, base := engineFor(t, h)
	fs, err := PostureRegistry["cookie-security"].Run(context.Background(), eng, base, acct, false)
	require.NoError(t, err)
	return fs, base
}

func TestCookieSecurity_FlagsMissingOnSessionCookie(t *testing.T) {
	fs, base := runCookies(t, cookieHandler("sid=x"), "")
	got := classesOf(fs)
	require.Len(t, fs, 2)
	hf, ok := got["cookie-no-httponly"]
	require.True(t, ok)
	assert.Equal(t, "high", hf.Severity)
	assert.Equal(t, base+" (cookie: sid)", hf.Endpoint)
	assert.False(t, hf.Unverified)
	assert.False(t, hf.Active)
	assert.NotEmpty(t, hf.Evidence)
	assert.NotEmpty(t, hf.Title)
	assert.NotEmpty(t, hf.Consequence)
	assert.NotEmpty(t, hf.Remediation)
	sf, ok := got["cookie-no-samesite"]
	require.True(t, ok)
	assert.Equal(t, "medium", sf.Severity)
	assert.Contains(t, sf.Endpoint, "(cookie: sid)")
	_, sec := got["cookie-no-secure"]
	assert.False(t, sec, "http target: no Secure finding")
}

func TestCookieSecurity_FullyFlaggedCookieClean(t *testing.T) {
	ev := finding.Evidence{Response: finding.CapturedResponse{Status: 200,
		Headers: map[string]string{"Set-Cookie": "sid=x; Path=/; HttpOnly; Secure; SameSite=Lax"}}}
	assert.Empty(t, gradeCookies("https://a.test", ev))
}

func TestCookieSecurity_NoSecureOverHTTPS(t *testing.T) {
	ev := finding.Evidence{Response: finding.CapturedResponse{Status: 200,
		Headers: map[string]string{"set-cookie": "sid=x; HttpOnly; SameSite=Lax"}}}
	fs := gradeCookies("https://a.test", ev)
	require.Len(t, fs, 1)
	assert.Equal(t, "cookie-no-secure", fs[0].Class)
	assert.Equal(t, "high", fs[0].Severity)
}

func TestCookieSecurity_NonSessionCookieIgnored(t *testing.T) {
	fs, _ := runCookies(t, cookieHandler("_ga=x"), "")
	assert.Empty(t, fs)
}

func TestCookieSecurity_TwoCookiesBothReported(t *testing.T) {
	fs, _ := runCookies(t, cookieHandler("sid=x; SameSite=Lax", "token=y; SameSite=Lax"), "")
	n := 0
	eps := map[string]bool{}
	for _, f := range fs {
		if f.Class == "cookie-no-httponly" {
			n++
			eps[f.Endpoint] = true
		}
	}
	assert.Equal(t, 2, n)
	assert.Len(t, eps, 2)
}

func TestParseSetCookie_FlattenedWithExpires(t *testing.T) {
	// Two Set-Cookie lines joined with a newline (the engine's join). The comma in
	// the Expires date stays inside the sid line and is never read as a boundary.
	cs := parseSetCookie("sid=a; Expires=Wed, 21 Oct 2035 07:28:00 GMT; HttpOnly\ntoken=b; Secure; SameSite=None")
	require.Len(t, cs, 2)
	assert.Equal(t, "sid", cs[0].name)
	assert.True(t, cs[0].httpOnly)
	assert.False(t, cs[0].secure)
	assert.False(t, cs[0].sameSite)
	assert.Equal(t, "token", cs[1].name)
	assert.True(t, cs[1].secure)
	assert.False(t, cs[1].sameSite, "SameSite=None disables CSRF protection and is not satisfied")
	assert.False(t, cs[1].httpOnly)
}

func TestCookieSecurity_ParsesFlattenedMultiCookie(t *testing.T) {
	// The engine joins repeated Set-Cookie headers with a newline (one cookie per
	// line), so the parser reads both cookies unambiguously.
	ev := finding.Evidence{Response: finding.CapturedResponse{Status: 200,
		Headers: map[string]string{"Set-Cookie": "sid=a; HttpOnly; SameSite=Lax\njwt=b; Path=/; SameSite=Lax"}}}
	fs := gradeCookies("http://a.test", ev)
	require.Len(t, fs, 1)
	assert.Equal(t, "cookie-no-httponly", fs[0].Class)
	assert.Equal(t, "http://a.test (cookie: jwt)", fs[0].Endpoint)
}

func TestCookieSecurity_SecureNAOverHTTP(t *testing.T) {
	fs, _ := runCookies(t, cookieHandler("sid=x; HttpOnly; SameSite=Lax"), "")
	assert.Empty(t, fs)
}

// TestGradeCookies_CommaInSessionValue_NoFalseHigh pins posture-H: a comma inside
// the session cookie's value must not be read as a cookie boundary that moves the
// real cookie's flags onto a phantom cookie — which produced a false High (missing
// HttpOnly/Secure) on a properly-flagged session cookie.
func TestGradeCookies_CommaInSessionValue_NoFalseHigh(t *testing.T) {
	ev := finding.Evidence{Response: finding.CapturedResponse{Status: 200,
		Headers: map[string]string{"Set-Cookie": "session=a,b=c; HttpOnly; Secure; SameSite=Lax"}}}
	assert.Empty(t, gradeCookies("https://app.test/", ev),
		"a comma in the cookie value must not strip the session cookie's flags")
}

// TestCookieSecurity_RealMultiCookiePath drives two real Set-Cookie headers
// through the engine (not a hand-built joined string), proving the engine's
// newline join + the parser agree: both session cookies are graded.
func TestCookieSecurity_RealMultiCookiePath(t *testing.T) {
	fs, _ := runCookies(t, cookieHandler("sid=a; HttpOnly; SameSite=Lax", "jwt=b; Path=/; SameSite=Lax"), "")
	var httpOnly string
	for _, f := range fs {
		if f.Class == "cookie-no-httponly" {
			require.Empty(t, httpOnly, "only jwt should lack HttpOnly")
			httpOnly = f.Endpoint
		}
	}
	assert.Contains(t, httpOnly, "(cookie: jwt)", "only jwt lacks HttpOnly; sid keeps its flags")
}

func TestCookieSecurity_AuthProbeGradesPostLoginCookie(t *testing.T) {
	h := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			w.Header().Add("Set-Cookie", "sessionid=zzz")
		}
		w.WriteHeader(200)
	}
	fs, _ := runCookies(t, h, "alice")
	assert.Contains(t, classesOf(fs), "cookie-no-httponly")
	fs, _ = runCookies(t, h, "")
	assert.Empty(t, fs)
}

func TestCookieSecurity_NoAccountSkipsAuthProbe(t *testing.T) {
	var authed int
	h := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			authed++
		}
		w.WriteHeader(200)
	}
	fs, _ := runCookies(t, h, "")
	assert.Empty(t, fs)
	assert.Zero(t, authed)
}

func TestCookieSecurity_Non2xxNoFindings(t *testing.T) {
	h := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "sid=x")
		w.WriteHeader(500)
	}
	fs, _ := runCookies(t, h, "")
	assert.Empty(t, fs)
}

func probeCORS(t *testing.T, h http.HandlerFunc) ([]finding.Finding, string) {
	t.Helper()
	eng, base := engineFor(t, h)
	fs, err := PostureRegistry["cors"].Run(context.Background(), eng, base+"/p?q=1", "", false)
	require.NoError(t, err)
	return fs, base
}

func TestCORS_WildcardReported(t *testing.T) {
	fs, base := probeCORS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(200)
	})
	require.Len(t, fs, 1)
	assert.Equal(t, "cors-wildcard", fs[0].Class)
	assert.Equal(t, "medium", fs[0].Severity)
	assert.Equal(t, rootURL(base), fs[0].Endpoint)
	assert.False(t, fs[0].Unverified)
}

func TestCORS_ReflectedOriginReported(t *testing.T) {
	fs, _ := probeCORS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.WriteHeader(200)
	})
	require.Len(t, fs, 1)
	assert.Equal(t, "cors-origin-reflected", fs[0].Class)
	assert.Equal(t, "medium", fs[0].Severity)
}

func TestCORS_ReflectedWithCredentialsIsHigh(t *testing.T) {
	fs, _ := probeCORS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "True")
		w.WriteHeader(200)
	})
	require.Len(t, fs, 1)
	assert.Equal(t, "cors-origin-reflected", fs[0].Class)
	assert.Equal(t, "high", fs[0].Severity)
}

func TestCORS_WildcardNotEscalatedByCredentials(t *testing.T) {
	fs, _ := probeCORS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.WriteHeader(200)
	})
	require.Len(t, fs, 1)
	assert.Equal(t, "cors-wildcard", fs[0].Class)
	assert.Equal(t, "medium", fs[0].Severity)
}

func TestCORS_NonReflectingIsClean(t *testing.T) {
	fs, _ := probeCORS(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	assert.Empty(t, fs)
	fs, _ = probeCORS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
		w.WriteHeader(200)
	})
	assert.Empty(t, fs)
}

func TestCORS_Non2xxIsNA(t *testing.T) {
	fs, _ := probeCORS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(404)
	})
	assert.Empty(t, fs)
}

func TestParseSetCookie_SameSiteValues(t *testing.T) {
	for v, want := range map[string]bool{"Lax": true, "strict": true, "STRICT": true, "None": false, "none": false, "": false, "bogus": false} {
		cs := parseSetCookie("sid=a; SameSite=" + v)
		require.Len(t, cs, 1, v)
		assert.Equal(t, want, cs[0].sameSite, v)
	}
}

func TestCookieSecurity_SameSiteNoneFlagged(t *testing.T) {
	fs, _ := runCookies(t, cookieHandler("sid=x; HttpOnly; SameSite=None"), "")
	require.Len(t, fs, 1)
	assert.Equal(t, "cookie-no-samesite", fs[0].Class)
}

// An app whose root redirects to a 200 /login page makes the engine return
// ErrAuthFailed alongside usable evidence; the posture checks must still grade
// that final 2xx response rather than silently yielding nothing.
func loginRedirectHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/login" {
		w.Header().Add("Set-Cookie", "sid=pre")
		w.WriteHeader(200)
		return
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

func TestPosture_GradesLoginRedirectLandingPage(t *testing.T) {
	eng, base := engineFor(t, loginRedirectHandler)
	fs, err := PostureRegistry["cookie-security"].Run(context.Background(), eng, base, "", false)
	require.NoError(t, err)
	assert.Contains(t, classesOf(fs), "cookie-no-httponly")
	fs, err = PostureRegistry["security-headers"].Run(context.Background(), eng, base, "", false)
	require.NoError(t, err)
	assert.Contains(t, classesOf(fs), "missing-csp")
}

func TestCookieSecurity_AuthFailedIsNA(t *testing.T) {
	for _, code := range []int{401, 403} {
		fs, _ := runCookies(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Set-Cookie", "sid=x")
			w.WriteHeader(code)
		}, "alice")
		assert.Empty(t, fs, code)
	}
}

// TestCookieSecurity_SameSiteNoneWording pins the posture cosmetic fix: a session
// cookie with SameSite=None is PRESENT-but-unsafe (CSRF-exposed), not "missing
// SameSite", so the finding's wording must name SameSite=None rather than claim it
// is absent. A cookie with no SameSite at all keeps the "missing" wording.
func TestCookieSecurity_SameSiteNoneWording(t *testing.T) {
	none := finding.Evidence{Response: finding.CapturedResponse{Status: 200,
		Headers: map[string]string{"Set-Cookie": "sid=x; HttpOnly; Secure; SameSite=None"}}}
	fs := gradeCookies("https://a.test", none)
	require.Len(t, fs, 1)
	assert.Equal(t, "cookie-no-samesite", fs[0].Class)
	assert.Contains(t, fs[0].Title, "None", "the title must name SameSite=None, not call it missing")
	assert.NotContains(t, fs[0].Title, "missing", "SameSite=None is present, not missing")
	assert.Contains(t, strings.ToLower(fs[0].Consequence), "none")

	absent := finding.Evidence{Response: finding.CapturedResponse{Status: 200,
		Headers: map[string]string{"Set-Cookie": "sid=x; HttpOnly; Secure"}}}
	af := gradeCookies("https://a.test", absent)
	require.Len(t, af, 1)
	assert.Contains(t, af[0].Title, "missing", "a cookie with no SameSite keeps the missing wording")
}
