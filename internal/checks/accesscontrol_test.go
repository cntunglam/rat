package checks

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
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
	}
	for name, body := range bodies {
		body := body
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
		f, err := CheckUnauthenticatedAccess(context.Background(), eng, base+"/x")
		require.NoError(t, err, name)
		assert.Nil(t, f, name)
	}
}

// TestCompareAccess_InvoicePageMentioning404IsData: an HTML resource whose
// text mentions another record number ("replaces invoice #404") is data — the
// shared notData keeps its base semantics for CompareAccess and the CSRF
// checks, so a true cross-account read is still proven instead of being
// misread as a dead session.
func TestCompareAccess_InvoicePageMentioning404IsData(t *testing.T) {
	page := `<html><body><table><tr><td>Invoice 7</td><td>replaces invoice #404</td><td>owner: alice</td></tr></table></body></html>`
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(page))
	})
	f, err := CompareAccess(context.Background(), eng, "alice", "bob", base+"/invoices/7")
	require.NoError(t, err)
	require.NotNil(t, f, "an invoice page mentioning #404 must stay provable as an IDOR")
	assert.Equal(t, "broken-access-control", f.Class)

	// The shared predicate keeps base semantics for every caller.
	assert.False(t, notData(page))
	assert.False(t, notData(`<html><body><table><tr><td>404 Elm Street</td></tr></table></body></html>`))
	assert.False(t, notData(`{"status":"jobs not found in queue 7","db_url":"postgres://u:p@db/x"}`))
}

// TestUnauthenticatedAccess_Soft404ShapesSuppressed: on a host whose unknown
// siblings answer a real 404 (so the catch-all canary proceeds), 2xx bodies
// shaped like a catch-all's "nothing here" answer are non-data for the
// exposure path: JSON envelopes whose msg/code value carries denial or
// 404/not-found text, HTML whose <title>/<h1> says Not Found, and short
// bodies carrying the wording.
func TestUnauthenticatedAccess_Soft404ShapesSuppressed(t *testing.T) {
	// Padding keeps the HTML documents past the short-body bound so only the
	// <title>/<h1> rule can suppress them.
	pad := strings.Repeat("This sentence keeps the document well past the short-body bound. ", 12)
	bodies := map[string]string{
		"msg envelope":     `{"msg":"Not found"}`,
		"code envelope":    `{"code":"NOT_FOUND","data":null}`,
		"html title":       `<!doctype html><html><head><title>Not Found</title></head><body><div id="site-main"><h1>Acme Portal</h1><p>` + pad + `</p></div></body></html>`,
		"html h1":          `<!doctype html><html><body><div id="site-main"><h1>404</h1><p>` + pad + `</p></div></body></html>`,
		"short plain body": `Not Found`,
	}
	for name, body := range bodies {
		body := body
		require.Greater(t, len(body), 0, name)
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/metrics" {
				_, _ = w.Write([]byte(body))
				return
			}
			http.NotFound(w, r)
		})
		f, err := CheckUnauthenticatedAccess(context.Background(), eng, base+"/metrics")
		require.NoError(t, err, name)
		assert.Nil(t, f, name)
	}
}

// TestUnauthenticatedAccess_DataWith404WordingStillReported: 404/not-found
// wording inside a JSON document outside the msg/code envelope keys (a queue
// status) is content, not a denial: with unknown siblings answering a real
// 404, the exposed document must still be reported.
func TestUnauthenticatedAccess_DataWith404WordingStillReported(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"jobs not found in queue 7","db_url":"postgres://u:p@db/x"}`))
			return
		}
		http.NotFound(w, r)
	})
	f, err := CheckUnauthenticatedAccess(context.Background(), eng, base+"/metrics")
	require.NoError(t, err)
	require.NotNil(t, f, "a data document that mentions 'not found' outside msg/code keys is an exposure")
	assert.Equal(t, "missing-authentication", f.Class)
}

// TestCheckUnauthenticatedAccess_CatchAllHostSuppressed: the sibling canary
// guards the check itself, so the agent/MCP test_unauthenticated_access path
// (which calls CheckUnauthenticatedAccess directly) carries the same guard as
// the deterministic floor: a host answering 200 with the same custom HTML for
// everything yields no finding.
func TestCheckUnauthenticatedAccess_CatchAllHostSuppressed(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body><div id="site-main"><h1>Acme Portal</h1><p>requested: %s</p></div></body></html>`, r.URL.Path)
	})
	f, err := CheckUnauthenticatedAccess(context.Background(), eng, base+"/metrics")
	require.NoError(t, err)
	assert.Nil(t, f, "a catch-all host must not yield missing-authentication findings")
}

// TestCheckUnauthenticatedAccess_PrefixCatchAllSuppressed: a prefix catch-all
// (/rest/admin/* answers 200 JSON while unknown paths at the root return a
// real 404) is caught by the SIBLING canary: the random path next to the
// target answers 2xx with the seed's media type, identifying the seed answer
// as the catch-all body.
func TestCheckUnauthenticatedAccess_PrefixCatchAllSuppressed(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/rest/admin/application-configuration":
			_, _ = w.Write([]byte(`{"config":{"application":{"name":"demo"}}}`))
		case strings.HasPrefix(r.URL.Path, "/rest/admin/"):
			_, _ = w.Write([]byte(`{"status":"ok","data":null}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"no route"}`))
		}
	})
	f, err := CheckUnauthenticatedAccess(context.Background(), eng, base+"/rest/admin/application-configuration")
	require.NoError(t, err)
	assert.Nil(t, f, "a prefix catch-all answering the sibling canary with the seed's media type must suppress")
}

// TestCheckUnauthenticatedAccess_NonceCatchAllSuppressed: a catch-all page
// embedding a per-request nonce never compares body-equal; the same-media-type
// rule still identifies it as a catch-all.
func TestCheckUnauthenticatedAccess_NonceCatchAllSuppressed(t *testing.T) {
	var mu sync.Mutex
	n := 0
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body><div id="site-main">Acme Portal <span class="nonce">%d</span> requested: %s</div></body></html>`, c, r.URL.Path)
	})
	f, err := CheckUnauthenticatedAccess(context.Background(), eng, base+"/metrics")
	require.NoError(t, err)
	assert.Nil(t, f, "a per-request nonce must not defeat the catch-all canary")
}

// TestCheckUnauthenticatedAccess_QueryEchoCatchAllSuppressed: a catch-all
// echoing RequestURI against a target carrying a query (?page=2): the
// similarity comparison un-reflects the full RequestURI, and the sibling
// canary shares the seed's media type.
func TestCheckUnauthenticatedAccess_QueryEchoCatchAllSuppressed(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body><div id="site-main">requested: %s</div></body></html>`, r.RequestURI)
	})
	f, err := CheckUnauthenticatedAccess(context.Background(), eng, base+"/admin/users?page=2")
	require.NoError(t, err)
	assert.Nil(t, f, "a RequestURI-echoing catch-all must suppress for a target with a query")
}

// TestCheckUnauthenticatedAccess_CanaryMemoizedPerSiblingDir: two exposed
// endpoints in the same directory share one canary fetch — the verdict
// memoizes per (host, sibling directory) for the run.
func TestCheckUnauthenticatedAccess_CanaryMemoizedPerSiblingDir(t *testing.T) {
	var mu sync.Mutex
	canaries := 0
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/admin/a":
			_, _ = w.Write([]byte(`{"table":"a","rows":[1,2,3]}`))
		case "/admin/b":
			_, _ = w.Write([]byte(`{"table":"b","rows":[4,5,6]}`))
		default:
			if strings.HasPrefix(r.URL.Path, "/admin/") {
				mu.Lock()
				canaries++
				mu.Unlock()
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"no route"}`))
		}
	})
	f1, err := CheckUnauthenticatedAccess(context.Background(), eng, base+"/admin/a")
	require.NoError(t, err)
	require.NotNil(t, f1, "a real 404 on the sibling canary must not suppress")
	f2, err := CheckUnauthenticatedAccess(context.Background(), eng, base+"/admin/b")
	require.NoError(t, err)
	require.NotNil(t, f2, "a memoized not-catch-all verdict must not suppress")
	mu.Lock()
	got := canaries
	mu.Unlock()
	assert.Equal(t, 1, got, "both endpoints share the /admin sibling directory: exactly one canary fetch")
}

// TestCheckUnauthenticatedAccess_BudgetCanaryWarnsAndSkips: when the request
// budget is exhausted at the canary, the candidate is skipped — no finding,
// no error — with a surfaced operator warning, never a silent drop.
func TestCheckUnauthenticatedAccess_BudgetCanaryWarnsAndSkips(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"go_goroutines":42}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 1) // the seed fetch spends the whole budget

	var buf bytes.Buffer
	prev := log.Writer()
	flags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prev); log.SetFlags(flags) }()

	f, err := CheckUnauthenticatedAccess(context.Background(), eng, srv.URL+"/metrics")
	require.NoError(t, err, "a budget-exhausted canary skips the candidate; it is not a transport error")
	assert.Nil(t, f)
	assert.Contains(t, buf.String(), "WARNING")
	assert.Contains(t, buf.String(), "canary")
}
