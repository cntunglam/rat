package checks

import (
	"context"
	"net/http"
	"testing"

	"github.com/lamcao/aipentest/internal/browserrecon"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sess builds a browserrecon.Session from name=value cookie pairs.
func sess(pairs ...string) browserrecon.Session {
	var cookies []*http.Cookie
	for i := 0; i+1 < len(pairs); i += 2 {
		cookies = append(cookies, &http.Cookie{Name: pairs[i], Value: pairs[i+1]})
	}
	return browserrecon.Session{Cookies: cookies}
}

// --- fixation ---------------------------------------------------------------

func TestFixation_UnchangedFinding(t *testing.T) {
	pre := sess("sessionid", "ANON-FIXED-123", "theme", "dark")
	post := sess("sessionid", "ANON-FIXED-123", "theme", "dark")

	f, err := CheckSessionFixation(pre, post)
	require.NoError(t, err)
	assert.Equal(t, "high", f.Severity)
	assert.False(t, f.Unverified)
	require.NotEmpty(t, f.Evidence)
	// The secret cookie value must NEVER appear anywhere in the finding.
	assertNoCookieValue(t, f, "ANON-FIXED-123")
}

func TestFixation_RotatedNoFinding(t *testing.T) {
	pre := sess("sessionid", "ANON-123")
	post := sess("sessionid", "AUTHED-999")

	f, err := CheckSessionFixation(pre, post)
	require.NoError(t, err)
	assert.Empty(t, f.Title)
	assert.Empty(t, f.Severity)
}

func TestFixation_NoSessionCookieNoFinding(t *testing.T) {
	pre := sess("theme", "dark", "lang", "en")
	post := sess("theme", "light", "lang", "en")

	f, err := CheckSessionFixation(pre, post)
	require.NoError(t, err)
	assert.Empty(t, f.Title)
	assert.Empty(t, f.Severity)
}

func TestWordpressCookiePrefixMatch(t *testing.T) {
	// The WordPress logged-in cookie has a dynamic hash suffix, so only a prefix
	// match identifies it.
	pre := sess("wordpress_logged_in_0a1b2c3d", "anon%7Cfixed", "theme", "dark")
	post := sess("wordpress_logged_in_0a1b2c3d", "anon%7Cfixed", "theme", "dark")

	name, ok := identifySessionCookie(pre, post)
	require.True(t, ok)
	assert.Equal(t, "wordpress_logged_in_0a1b2c3d", name)

	// And it drives a fixation finding when the value never rotates.
	f, err := CheckSessionFixation(pre, post)
	require.NoError(t, err)
	assert.Equal(t, "high", f.Severity)
	assertNoCookieValue(t, f, "anon%7Cfixed")
}

// --- invalidation -----------------------------------------------------------

func authedCookies() []*http.Cookie {
	return []*http.Cookie{{Name: "SID", Value: "GOODSESSION"}, {Name: "csrf", Value: "zzz"}}
}

func noopLogout(context.Context) error { return nil }

func TestInvalidation_SurvivesLogoutFinding(t *testing.T) {
	// The server honours SID=GOODSESSION forever (never invalidates on logout);
	// no-cookie is rejected (a valid oracle). Logout succeeds but the captured
	// session still authenticates afterwards -> finding.
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("SID"); err == nil && c.Value == "GOODSESSION" {
			authedOK(w)
			return
		}
		reject(w)
	})

	f, err := CheckSessionInvalidation(context.Background(), eng, base+"/account", authedCookies(), noopLogout)
	require.NoError(t, err)
	assert.Equal(t, "high", f.Severity)
	assert.False(t, f.Unverified)
	require.NotEmpty(t, f.Evidence)
	assertNoCookieValue(t, f, "GOODSESSION")
}

func TestInvalidation_ProperlyInvalidatedNoFinding(t *testing.T) {
	// The server invalidates SID server-side once logout fires.
	loggedOut := false
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("SID"); err == nil && c.Value == "GOODSESSION" && !loggedOut {
			authedOK(w)
			return
		}
		reject(w)
	})
	logout := func(context.Context) error { loggedOut = true; return nil }

	f, err := CheckSessionInvalidation(context.Background(), eng, base+"/account", authedCookies(), logout)
	require.NoError(t, err)
	assert.Empty(t, f.Title)
	assert.Empty(t, f.Severity)
}

func TestInvalidation_NoOracleNoOp(t *testing.T) {
	// The server returns the same body for everyone (authed == no-cookie): it
	// cannot distinguish a session, so it is not an oracle.
	eng, base := engineForServer(t, func(w http.ResponseWriter, _ *http.Request) {
		authedOK(w)
	})

	f, err := CheckSessionInvalidation(context.Background(), eng, base+"/account", authedCookies(), noopLogout)
	require.NoError(t, err)
	assert.Empty(t, f.Title)
	assert.Empty(t, f.Severity)
}

func TestInvalidation_NoLogoutNoOp(t *testing.T) {
	// A valid oracle, but logout is unavailable: no way to test invalidation, so
	// no finding and no crash.
	eng, base := engineForServer(t, func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("SID"); err == nil && c.Value == "GOODSESSION" {
			authedOK(w)
			return
		}
		reject(w)
	})
	logout := func(context.Context) error { return browserrecon.ErrNoLogout }

	f, err := CheckSessionInvalidation(context.Background(), eng, base+"/account", authedCookies(), logout)
	require.NoError(t, err)
	assert.Empty(t, f.Title)
	assert.Empty(t, f.Severity)
}

// assertNoCookieValue fails if the secret cookie value leaks anywhere into the
// finding (title, prose, endpoint, evidence notes, request/response fields).
func assertNoCookieValue(t *testing.T, f finding.Finding, value string) {
	t.Helper()
	blob := f.Title + " " + f.Consequence + " " + f.Remediation + " " + f.Endpoint
	for _, ev := range f.Evidence {
		blob += " " + ev.Note + " " + ev.Request.URL + " " + ev.Response.Body
		for _, v := range ev.Request.Headers {
			blob += " " + v
		}
		for _, v := range ev.Response.Headers {
			blob += " " + v
		}
	}
	assert.NotContains(t, blob, value, "cookie value leaked into finding")
}
