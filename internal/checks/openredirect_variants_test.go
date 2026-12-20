package checks

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the open-redirect payload variants (PR-2 test row B6): each
// injected form of the off-scope marker URL is a redirect to the marker host in a
// BROWSER, and the oracle is unchanged — the 3xx Location's resolved host must
// equal the marker host. The engine still never follows the off-scope target, so
// what is graded is the redirect the victim would get.

// openRedirectVariant is one payload form: the naive server-side filter that lets
// exactly it through (so the probe that fires is unambiguous), the URL-encoded
// text expected in that probe, and the injected form the evidence must name.
type openRedirectVariant struct {
	name     string
	pass     func(v string) bool
	inProbe  string
	inNote   string
	absolute bool // the value addresses the marker host with an explicit scheme
}

var openRedirectVariants = []openRedirectVariant{
	{
		name:     "absolute",
		pass:     func(v string) bool { return strings.HasPrefix(v, "https://") },
		inProbe:  "https%3A%2F%2F",
		inNote:   "https://",
		absolute: true,
	},
	{
		name:    "protocol-relative",
		pass:    func(v string) bool { return strings.HasPrefix(v, "//") },
		inProbe: "%2F%2F",
		inNote:  "//",
	},
	{
		name:    "single-slash",
		pass:    func(v string) bool { return strings.HasPrefix(v, "https:/") && !strings.HasPrefix(v, "https://") },
		inProbe: "https%3A%2F",
		inNote:  "https:/",
	},
	{
		name:    "backslash-escaped-scheme",
		pass:    func(v string) bool { return strings.Contains(v, `https:\/\/`) },
		inProbe: "%5C%2F%5C%2F",
		inNote:  `https:\/\/`,
	},
}

// injectedFormRe extracts the injected payload form from the finding's evidence
// note.
var injectedFormRe = regexp.MustCompile(`injected form "(.*)", read as a browser would`)

// filteredRedirectServer redirects to the injected value only when the server's
// naive filter lets it through — the shape a real "must start with https://" or
// "must not start with //" check has, which the variants bypass.
func filteredRedirectServer(pass func(string) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("next")
		if !pass(v) {
			_, _ = w.Write([]byte("<p>blocked redirect</p>"))
			return
		}
		w.Header().Set("Location", v)
		w.WriteHeader(http.StatusFound)
	}
}

// B6: every variant that a browser would follow to the marker host is proven by
// the same host==marker oracle, and the evidence names the form that fired.
func TestOpenRedirect_ProvesEachVariant(t *testing.T) {
	for _, v := range openRedirectVariants {
		t.Run(v.name, func(t *testing.T) {
			var mu sync.Mutex
			var methods []string
			eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				methods = append(methods, r.Method)
				mu.Unlock()
				filteredRedirectServer(v.pass)(w, r)
			})

			f, err := CheckOpenRedirect(context.Background(), eng, base+"/go?next=x", "next", "")
			require.NoError(t, err)
			assert.Equal(t, "open-redirect", f.Class)
			assert.Equal(t, "medium", f.Severity)
			assert.Equal(t, base+"/go?next=x", f.Endpoint)
			require.Len(t, f.Evidence, 1)
			ev := f.Evidence[0]
			assert.Contains(t, ev.Request.URL, v.inProbe, "the variant that fired must be the one injected")
			// The evidence names the exact injected form (Go-quoted, so a
			// backslash payload survives verbatim).
			m := injectedFormRe.FindStringSubmatch(ev.Note)
			require.NotNil(t, m, "the evidence must name the injected form")
			form, qerr := strconv.Unquote(`"` + m[1] + `"`)
			require.NoError(t, qerr)
			assert.True(t, strings.HasPrefix(form, v.inNote), "the variant that fired must be named: %q", form)
			assert.True(t, strings.HasSuffix(form, ".aipentest.example/"), "the named form addresses the marker host: %q", form)
			assert.Contains(t, ev.Note, "aipentest.example", "the note names the injected off-scope host")
			assert.GreaterOrEqual(t, ev.Response.Status, 300)
			assert.Less(t, ev.Response.Status, 400)
			// The engine never followed the off-scope target: the evidence is the
			// 3xx itself, with no post-redirect URL.
			assert.Empty(t, httpengine.FinalURL(ev), "the off-scope redirect must not be followed")
			mu.Lock()
			defer mu.Unlock()
			require.NotEmpty(t, methods)
			for _, m := range methods {
				assert.Equal(t, "GET", m, "every variant probe is a GET")
			}
		})
	}
}

// B6: an allow-listing server that always redirects to a fixed in-scope path
// yields no finding for any variant, and every variant was probed.
func TestOpenRedirect_NoFindingAgainstAllowlistServer(t *testing.T) {
	var mu sync.Mutex
	probes := 0
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dashboard" {
			_, _ = w.Write([]byte("<p>welcome</p>"))
			return
		}
		mu.Lock()
		probes++
		mu.Unlock()
		// The value is validated against an allow-list: only a fixed internal path
		// is ever used as the redirect target (which the engine then follows).
		w.Header().Set("Location", "/dashboard")
		w.WriteHeader(http.StatusFound)
	})
	f, err := CheckOpenRedirect(context.Background(), eng, base+"/go?next=x", "next", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "an allow-listed in-scope redirect is not an open redirect")
	assert.Empty(t, f.Evidence)
	assert.Equal(t, len(openRedirectPayloads("marker.example")), probes, "every variant is probed before giving up")
}

// B6: a server that reflects the value into an in-scope Location's query is not a
// hit, and neither is the hardened "/"+value reflection — the normalization must
// not turn a same-host redirect into an off-site one.
func TestOpenRedirect_NoFindingOnSameHostReflection(t *testing.T) {
	for _, tc := range []struct {
		name     string
		location func(v string) string
	}{
		{"marker only in an in-scope query", func(v string) string { return "/landing?next=" + v }},
		{"hardened leading slash", func(v string) string { return "/" + v }},
		{"hardened leading slash on a backslash payload", func(string) string { return `/\/\/deadbeefcafebabe.aipentest.example/` }},
		{"in-scope absolute", func(string) string { return "http://" + "app.example/dashboard" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
				loc := tc.location(r.URL.Query().Get("next"))
				// An in-scope Location is followed by the engine, so answer the
				// landing request too.
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusFound)
			})
			f, err := CheckOpenRedirect(context.Background(), eng, base+"/go?next=x", "next", "")
			require.NoError(t, err)
			assert.Equal(t, "", f.Class, "a same-host redirect target is not an open redirect")
		})
	}
}

// The browser-faithful Location normalization the oracle grades: what a browser
// resolves, not what Go's parser happens to see.
func TestBrowserNormalizeLocation(t *testing.T) {
	req := &url.URL{Scheme: "http", Host: "app.example", Path: "/go"}
	for _, tc := range []struct {
		loc      string
		wantNorm string
		wantHost string // the host a browser lands on, resolved against req
	}{
		{"https://m.example/", "https://m.example/", "m.example"},
		{"//m.example/", "//m.example/", "m.example"},
		{"https:/m.example/", "https://m.example/", "m.example"},
		{`https:\/\/m.example/`, "https://m.example/", "m.example"},
		{"https:////m.example/", "https://m.example/", "m.example"},
		{"https:\t/m.example/", "https://m.example/", "m.example"},
		{"/dashboard", "/dashboard", "app.example"},
		{"/landing?next=//m.example/", "/landing?next=//m.example/", "app.example"},
		// The hardened "/"+value reflection of a backslash payload stays same-host:
		// a scheme-less Location is never slash-collapsed.
		{`/\/\/m.example/`, "/////m.example/", "app.example"},
		// A percent-encoded tab is not a control character to a browser either: its
		// "host" is not a parseable one, so the Location names no host at all and
		// can never match the marker.
		{"https://%09/m.example/", "https://%09/m.example/", ""},
	} {
		assert.Equal(t, tc.wantNorm, browserNormalizeLocation(tc.loc), "loc=%q", tc.loc)
		assert.Equal(t, tc.wantHost, openRedirectTargetHost(tc.loc, req), "loc=%q", tc.loc)
	}
	assert.Equal(t, "", openRedirectTargetHost("::not a url::", req), "an unparseable Location names no host")
}

// The variant table is exactly the browser-real, observable set: no payload that
// the engine would follow in-scope (unobservable) or that a browser would not
// actually redirect off-site (a false positive) is probed.
func TestOpenRedirectPayloads_BrowserRealSetOnly(t *testing.T) {
	got := openRedirectPayloads("m.example")
	assert.Equal(t, []string{
		"https://m.example/",
		"//m.example/",
		"https:/m.example/",
		`https:\/\/m.example/`,
	}, got)
	for _, p := range got {
		assert.False(t, strings.Contains(p, "\t"), "a literal tab makes Go's client fail to parse the Location")
		assert.False(t, strings.Contains(p, "%09"), "a percent-encoded tab is not a browser-level redirect")
		assert.False(t, strings.HasPrefix(p, `\`), `\/\/host/ is followed in-scope by the engine and so is unobservable`)
		assert.Equal(t, "m.example", openRedirectTargetHost(p, &url.URL{Scheme: "http", Host: "app.example", Path: "/go"}),
			"every probed form must address the marker host in a browser")
	}
}
