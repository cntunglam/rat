package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSSTI_BodyFieldInjection: a POST endpoint that evaluates ${a*b} submitted
// in a urlencoded form field (returning the PRODUCT, not the literal) is flagged
// by CheckSSTIBody, and the probe that found it used POST with a form-encoded
// body carrying the field — never a GET query param.
func TestSSTI_BodyFieldInjection(t *testing.T) {
	var methods, ctypes []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		ctypes = append(ctypes, r.Header.Get("Content-Type"))
		// Read ONLY the body field (not the query), emulating a template rendered
		// from a submitted login/search form value.
		tmpl := r.PostFormValue("q")
		if m := sstiExpr.FindStringSubmatch(tmpl); m != nil {
			a, _ := strconv.Atoi(firstNonEmpty(m[1], m[3]))
			b, _ := strconv.Atoi(firstNonEmpty(m[2], m[4]))
			_, _ = fmt.Fprintf(w, "<p>Hello %d</p>", a*b) // product only, no literal echo
			return
		}
		_, _ = fmt.Fprintf(w, "<p>Hello %s</p>", tmpl)
	})

	f, err := CheckSSTIBody(context.Background(), eng, base+"/search", "q", "POST")
	require.NoError(t, err)
	assert.Equal(t, "ssti", f.Class)
	assert.Equal(t, "high", f.Severity)
	require.NotEmpty(t, f.Evidence)

	// The injection probes must all be POSTs (never GET), form-encoded.
	require.NotEmpty(t, methods)
	for _, m := range methods {
		assert.Equal(t, "POST", m, "every SSTI body probe must be a POST")
	}
	for _, ct := range ctypes {
		assert.Equal(t, "application/x-www-form-urlencoded", ct, "the probe body must be form-encoded")
	}
	// The finding's evidence proves the hit probe was a POST with the field in its
	// urlencoded body.
	hit := f.Evidence[len(f.Evidence)-1]
	assert.Equal(t, "POST", hit.Request.Method)
	assert.Contains(t, hit.Request.Body, "q=", "the canary must be in the form body")
	assert.NotContains(t, hit.Request.URL, "q=", "the canary must NOT be in the query string")
}

// TestNoSQLi_BodyFieldInjection: a POST login-style endpoint that parses a
// Mongo-style operator object in a urlencoded body field (user[$ne]=<orig> ->
// {user:{$ne:orig}}) and returns a materially different, stable body is flagged
// by CheckNoSQLiBody via the differential, and every probe is a POST.
func TestNoSQLi_BodyFieldInjection(t *testing.T) {
	var methods []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		_ = r.ParseForm()
		if _, bypassed := r.PostForm["user[$ne]"]; bypassed {
			// Operator object matched "any user not equal to <orig>": auth bypass.
			_, _ = w.Write([]byte("<h1>Welcome back, administrator</h1>"))
			return
		}
		_, _ = w.Write([]byte("<p>Invalid credentials</p>"))
	})

	f, err := CheckNoSQLiBody(context.Background(), eng, base+"/session", "user", "POST")
	require.NoError(t, err)
	assert.Equal(t, "nosql-injection", f.Class)
	assert.Equal(t, "high", f.Severity)
	require.NotEmpty(t, f.Evidence)

	require.NotEmpty(t, methods)
	for _, m := range methods {
		assert.Equal(t, "POST", m, "every NoSQLi body probe must be a POST")
	}
	// The operator-probe evidence carries the bracketed operator key in its body.
	var sawOperatorBody bool
	for _, ev := range f.Evidence {
		if strings.Contains(ev.Request.Body, "user%5B%24ne%5D=") {
			sawOperatorBody = true
			assert.Equal(t, "POST", ev.Request.Method)
		}
	}
	assert.True(t, sawOperatorBody, "the operator variant must have been sent in the form body")
}

// TestSQLi_BodyFieldInjection: a POST login endpoint whose field is concatenated
// into a SQL query emits a DB error on a lone quote in the body field; the
// error-based detector flags it and the probe is a POST.
func TestSQLi_BodyFieldInjection(t *testing.T) {
	var methods []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		user := r.PostFormValue("user")
		if strings.Contains(user, "'") {
			_, _ = w.Write([]byte("Error: You have an error in your SQL syntax near \"'\""))
			return
		}
		_, _ = w.Write([]byte("<p>Login form</p>"))
	})

	f, err := CheckSQLiBody(context.Background(), eng, base+"/session", "user", "POST")
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "sql-injection", f.Class)
	require.NotEmpty(t, f.Evidence)
	require.NotEmpty(t, methods)
	for _, m := range methods {
		assert.Equal(t, "POST", m, "every SQLi body probe must be a POST")
	}
}

// TestInjectBody_FormEncoded: the shared helper builds a urlencoded body request
// with the field=value pair and the form content-type, carrying the chosen
// method.
func TestInjectBody_FormEncoded(t *testing.T) {
	req := injectBody("POST", "https://h/login", url.Values{"user": {"a'b"}})
	assert.Equal(t, "POST", req.Method)
	assert.Equal(t, "https://h/login", req.URL)
	assert.Equal(t, "application/x-www-form-urlencoded", req.Headers["Content-Type"])
	assert.Equal(t, "user=a%27b", req.Body)
}
