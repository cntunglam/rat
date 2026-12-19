package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const invoiceBody = `{"id":1,"owner":"alice","total":42}`

// newApp models per-account resources. Tokens: alice-tok, bob-tok, dead-tok
// (rejected everywhere). /invoices/1 is alice's; /scoped/1 returns 403 to
// anyone but alice; /public/pricing is shared; /open is readable anonymously.
func newApp(t *testing.T, leaky bool) (*httpengine.Engine, string) {
	t.Helper()
	mux := http.NewServeMux()
	user := func(r *http.Request) string {
		switch r.Header.Get("Authorization") {
		case "Bearer alice-tok":
			return "alice"
		case "Bearer bob-tok":
			return "bob"
		}
		return ""
	}
	mux.HandleFunc("/invoices/1", func(w http.ResponseWriter, r *http.Request) {
		u := user(r)
		if u == "" {
			w.WriteHeader(401)
			return
		}
		if u != "alice" && !leaky {
			w.WriteHeader(403)
			return
		}
		_, _ = w.Write([]byte(invoiceBody))
	})
	mux.HandleFunc("/public/pricing", func(w http.ResponseWriter, r *http.Request) {
		if user(r) == "" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"plans":["free","pro"]}`))
	})
	mux.HandleFunc("/open", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"users":[{"email":"a@x.com"}]}`))
	})
	mux.HandleFunc("/closed", func(w http.ResponseWriter, r *http.Request) {
		if user(r) == "" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`secret`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New([]config.Account{
		{ID: "alice", BearerToken: "alice-tok"},
		{ID: "bob", BearerToken: "bob-tok"},
		{ID: "dead", BearerToken: "dead-tok"},
	}, pol, 100)
	return eng, srv.URL
}

func TestCompareAccess_FlagsCrossAccountRead(t *testing.T) {
	eng, base := newApp(t, true)
	f, err := CompareAccess(context.Background(), eng, "alice", "bob", base+"/invoices/1")
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "broken-access-control", f.Class)
	assert.Len(t, f.Evidence, 2)
	assert.NotEmpty(t, f.Consequence)
	assert.NotEmpty(t, f.Remediation)
	assert.Equal(t, base+"/invoices/1", f.Endpoint)
}

func TestCompareAccess_NoFindingWhenProperlyScoped(t *testing.T) {
	eng, base := newApp(t, false)
	f, err := CompareAccess(context.Background(), eng, "alice", "bob", base+"/invoices/1")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCompareAccess_NoFindingForSharedPublicResource(t *testing.T) {
	eng, base := newApp(t, false)
	f, err := CompareAccess(context.Background(), eng, "alice", "bob", base+"/public/pricing")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCompareAccess_OwnerAuthFailureErrors(t *testing.T) {
	eng, base := newApp(t, true)
	f, err := CompareAccess(context.Background(), eng, "dead", "bob", base+"/invoices/1")
	require.Error(t, err)
	assert.ErrorIs(t, err, httpengine.ErrAuthFailed)
	assert.Nil(t, f)
}

func TestUnauthenticatedAccess_FlagsOpenEndpoint(t *testing.T) {
	eng, base := newApp(t, false)
	f, err := CheckUnauthenticatedAccess(context.Background(), eng, base+"/open")
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "missing-authentication", f.Class)
	assert.Len(t, f.Evidence, 1)
	assert.NotEmpty(t, f.Consequence)
	assert.NotEmpty(t, f.Remediation)
}

func TestUnauthenticatedAccess_NoFindingWhenAuthRequired(t *testing.T) {
	eng, base := newApp(t, false)
	f, err := CheckUnauthenticatedAccess(context.Background(), eng, base+"/closed")
	require.NoError(t, err)
	assert.Nil(t, f)
}

// engineFor serves h and returns an engine with alice/bob (valid) accounts.
func engineFor(t *testing.T, h http.HandlerFunc) (*httpengine.Engine, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	return httpengine.New([]config.Account{
		{ID: "alice", BearerToken: "a"}, {ID: "bob", BearerToken: "b"}, {ID: "pro", BearerToken: "p"},
	}, pol, 100), srv.URL
}

func TestCompareAccess_RejectsSameOrEmptyAccounts(t *testing.T) {
	eng, base := newApp(t, true)
	for _, c := range [][2]string{{"alice", "alice"}, {"", "bob"}, {"alice", ""}} {
		f, err := CompareAccess(context.Background(), eng, c[0], c[1], base+"/invoices/1")
		require.Error(t, err, c)
		assert.Nil(t, f)
	}
}

func TestCompareAccess_NoFindingWhenOwnerIDOnlyCollidesWithBodyText(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"plans":["free","pro"]}`))
	})
	f, err := CompareAccess(context.Background(), eng, "pro", "bob", base+"/plans")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCompareAccess_OwnerLoginPage200IsAuthError(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><form action="/session">Sign in <input name="user"></form></html>`))
	})
	f, err := CompareAccess(context.Background(), eng, "alice", "bob", base+"/invoices/1")
	require.Error(t, err)
	assert.ErrorIs(t, err, httpengine.ErrAuthFailed)
	assert.Nil(t, f)
}

func TestCompareAccess_OtherGetsErrorEnvelopeIsNoFinding(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer a" {
			_, _ = w.Write([]byte(`{"owner":"alice","total":1}`))
			return
		}
		_, _ = w.Write([]byte(`{"error":"forbidden"}`))
	})
	f, err := CompareAccess(context.Background(), eng, "alice", "bob", base+"/x")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestUnauthenticatedAccess_NoFindingOnNonDataResponses(t *testing.T) {
	bodies := map[string]string{
		"error envelope": `{"error":"unauthenticated"}`,
		"message denial": `{"message":"Unauthorized"}`,
		"spa shell":      `<!doctype html><html><body><div id="root"></div><script src="/app.js"></script></body></html>`,
		"angular shell":  `<!doctype html><html><body><app-root></app-root><script src="/main.js"></script></body></html>`,
		"sso login":      `<html><body><a href="/sso">Sign in with SSO</a></body></html>`,
		// Soft-404 shapes: a catch-all host answers 2xx with an envelope or custom
		// HTML page saying the resource does not exist. Pre-fix these passed as
		// "data" and fired a false High on every seeded sensitive path.
		"msg envelope not found":  `{"msg":"Not found"}`,
		"code envelope not found": `{"code":"NOT_FOUND","data":null}`,
		"html 404 page":           `<!doctype html><html><body><div id="site-main"><h1>404</h1><p>we could not locate that page</p></div></body></html>`,
		"html not-found wording":  `<html><body><div id="custom">Sorry, the page you requested was not found.</div></body></html>`,
	}
	for name, body := range bodies {
		body := body
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
		f, err := CheckUnauthenticatedAccess(context.Background(), eng, base+"/x")
		require.NoError(t, err, name)
		assert.Nil(t, f, name)
	}
}
