package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func resClient(t *testing.T, e *Engagement) *mcp.ClientSession {
	t.Helper()
	ct, st := mcp.NewInMemoryTransports()
	ctx := context.Background()
	_, err := New(e).Connect(ctx, st, nil)
	require.NoError(t, err)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, ct, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func readRes(t *testing.T, cs *mcp.ClientSession, uri string) string {
	t.Helper()
	r, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: uri})
	require.NoError(t, err)
	require.Len(t, r.Contents, 1)
	return r.Contents[0].Text
}

func TestResources_FindingsPartition(t *testing.T) {
	st := finding.NewStore()
	ev := []finding.Evidence{{
		Request:  finding.CapturedRequest{Method: "GET", URL: "http://x/a?token=abc123secretvalue", Headers: map[string]string{"Authorization": "Bearer sekrit.jwt.value"}},
		Response: finding.CapturedResponse{Status: 200, Headers: map[string]string{"Set-Cookie": "sid=topsecret"}, Body: "password=hunter2hunter2"},
	}}
	st.Add(context.Background(), finding.Finding{Title: "verified one", Class: "idor", Severity: "high", Endpoint: "http://x/a", Evidence: ev, Verification: "verified", Active: true})
	st.Add(context.Background(), finding.Finding{Title: "a concern", Class: "injection-risk", Severity: "low", Endpoint: "http://x/b", Verification: "concern"})
	cs := resClient(t, &Engagement{Store: st})

	body := readRes(t, cs, "aipentest://findings")
	var got struct {
		Reported   []finding.Finding `json:"reported"`
		Unresolved []finding.Finding `json:"unresolved"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &got))
	require.Len(t, got.Reported, 1)
	require.Len(t, got.Unresolved, 1)
	assert.Equal(t, "verified one", got.Reported[0].Title)
	assert.Equal(t, "a concern", got.Unresolved[0].Title)
	for _, s := range []string{"sekrit.jwt.value", "topsecret", "hunter2hunter2", "abc123secretvalue"} {
		assert.NotContains(t, body, s)
		assert.NotContains(t, readRes(t, cs, "aipentest://report"), s)
	}
	assert.Contains(t, readRes(t, cs, "aipentest://report"), "verified one")
}

func TestMethodology_TeachesAskAndNeverInvent(t *testing.T) {
	cs := resClient(t, &Engagement{Store: finding.NewStore()})
	body := readRes(t, cs, "aipentest://skill/methodology")
	assert.Contains(t, body, "ask the operator")
	assert.Contains(t, strings.ToLower(body), "never invent a target")
}

func TestResources_SurfaceJSON(t *testing.T) {
	e := &Engagement{Store: finding.NewStore(), Surface: recon.Surface{
		Endpoints:       []string{"http://x/api/users", "http://x/login"},
		FrontendSecrets: []recon.SecretCandidate{{Value: "AKIAREALSECRETVALUE1", Kind: "aws", SourceURL: "http://x/app.js"}},
	}}
	cs := resClient(t, e)
	body := readRes(t, cs, "aipentest://surface")
	assert.Contains(t, body, "http://x/api/users")
	assert.Contains(t, body, "http://x/login")
	assert.NotContains(t, body, "AKIAREALSECRETVALUE1")
}

func TestResources_Redacted(t *testing.T) {
	const (
		appKey = "base64:Zm9vYmFyYmF6cXV4c2VjcmV0a2V5MTIzNDU2Nzg5MDE="
		dbURL  = "postgres://dbuser:Sup3rPw@dbhost/prod"
	)
	st := finding.NewStore()
	envEv := []finding.Evidence{{
		Request:  finding.CapturedRequest{Method: "GET", URL: "http://x/.env"},
		Response: finding.CapturedResponse{Status: 200, Body: "APP_NAME=x\nAPP_KEY=" + appKey + "\nDATABASE_URL=" + dbURL + "\nCUSTOM_VAULT=zzvaultvalue99\n"},
	}}
	st.Add(context.Background(), finding.Finding{Title: "env exposed", Class: "exposed-secret", Severity: "high", Endpoint: "http://x/.env", Evidence: envEv, Verification: "verified", Active: true})
	jsonEv := []finding.Evidence{{
		Request:  finding.CapturedRequest{Method: "POST", URL: "http://x/login", Headers: map[string]string{"Authorization": "Bearer evid.bearer.tokenvalue", "Cookie": "sid=cookiesecret77"}, Body: `{"password":"hunter2hunter2"}`},
		Response: finding.CapturedResponse{Status: 200, Headers: map[string]string{"Set-Cookie": "sid=setcookiesecret88"}, Body: `{"password":"hunter2hunter2"}`},
		Note:     "leaked password=notesecret1234",
	}}
	st.Add(context.Background(), finding.Finding{Title: "idor", Class: "idor", Severity: "high", Endpoint: "http://x/login", Evidence: jsonEv, Verification: "verified", Active: true})
	st.Add(context.Background(), finding.Finding{Title: "vcs concern", Class: "exposed-vcs", Severity: "low", Endpoint: "http://x/.git/config", Verification: "concern",
		Evidence: []finding.Evidence{{Response: finding.CapturedResponse{Status: 200, Body: "[remote \"origin\"]\n url = https://user:gitpat9999@h/r.git"}}}})
	cs := resClient(t, &Engagement{Store: st, Surface: recon.Surface{
		Signals: map[string]recon.HostSignals{"x": {
			Headers: map[string]string{"Authorization": "Bearer surf.bearer.value", "Set-Cookie": "sid=surfcookie55"},
			Cookies: []string{"sid=surfcookie55"},
		}},
	}})

	secrets := []string{appKey, "Zm9vYmFy", dbURL, "Sup3rPw", "zzvaultvalue99", "hunter2hunter2", "evid.bearer.tokenvalue",
		"cookiesecret77", "setcookiesecret88", "notesecret1234", "gitpat9999", "surf.bearer.value", "surfcookie55"}
	findings := readRes(t, cs, "aipentest://findings")
	for _, uri := range []string{"aipentest://findings", "aipentest://report", "aipentest://surface"} {
		body := readRes(t, cs, uri)
		for _, s := range secrets {
			assert.NotContains(t, body, s, "%s leaked %s", uri, s)
		}
	}
	assert.Contains(t, findings, "[REDACTED secrets-file body]")
}

// A new string field on finding.Finding/Evidence/Captured* must be classified
// here (and handled in redactFinding) before it can ship through resources.
func TestRedactFinding_FieldInventory(t *testing.T) {
	known := map[string]bool{
		"finding.Finding.ID": true, "finding.Finding.Title": true, "finding.Finding.Class": true,
		"finding.Finding.Severity": true, "finding.Finding.Endpoint": true, "finding.Finding.Consequence": true,
		"finding.Finding.Remediation": true, "finding.Finding.Verification": true,
		"finding.Evidence.Note":          true,
		"finding.CapturedRequest.Method": true, "finding.CapturedRequest.URL": true, "finding.CapturedRequest.Body": true,
		"finding.CapturedResponse.Body": true,
	}
	for _, typ := range []reflect.Type{reflect.TypeOf(finding.Finding{}), reflect.TypeOf(finding.Evidence{}),
		reflect.TypeOf(finding.CapturedRequest{}), reflect.TypeOf(finding.CapturedResponse{})} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			k := reflect.TypeOf(finding.Finding{}).PkgPath()
			_ = k
			name := "finding." + typ.Name() + "." + f.Name
			switch f.Type.Kind() {
			case reflect.String, reflect.Map, reflect.Slice, reflect.Interface, reflect.Struct:
				if f.Type == reflect.TypeOf(finding.CapturedRequest{}) || f.Type == reflect.TypeOf(finding.CapturedResponse{}) ||
					f.Type == reflect.TypeOf([]finding.Evidence{}) || f.Type == reflect.TypeOf(map[string]string{}) {
					continue // structurally handled (Headers via redactHdrs, nested types inventoried)
				}
				assert.True(t, known[name], "unclassified field %s: add redaction in redactFinding and list it here", name)
			}
		}
	}
}

// The surface resource exposes recon.Surface/HostSignals; a new string-bearing
// field there must be classified (and handled in the surface redaction).
func TestRedactSurface_FieldInventory(t *testing.T) {
	known := map[string]bool{
		"recon.Surface.Endpoints": true, "recon.Surface.FrontendSecrets": true, "recon.Surface.Signals": true,
		"recon.Surface.AuthRequired": true,
		"recon.HostSignals.Headers":  true, "recon.HostSignals.Cookies": true, "recon.HostSignals.Metas": true,
		"recon.HostSignals.ScriptSrcs": true, "recon.HostSignals.Subresources": true,
		"recon.HostSignals.FaviconHash": true, "recon.HostSignals.ProbePaths": true, "recon.HostSignals.Soft404": true,
	}
	for _, typ := range []reflect.Type{reflect.TypeOf(recon.Surface{}), reflect.TypeOf(recon.HostSignals{})} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			assert.True(t, known["recon."+typ.Name()+"."+f.Name], "unclassified field recon.%s.%s: add redaction in the surface resource and list it here", typ.Name(), f.Name)
		}
	}
}

func TestResources_SurfaceServesLiveDiscoveredSurface(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><a href="/api/search?q=x">s</a></html>`))
	}))
	t.Cleanup(srv.Close)
	cfg := &config.Engagement{Promptable: true, Budgets: config.Budgets{MaxRequests: 100},
		Accounts: []config.Account{{ID: "u", BearerToken: "live.acct.jwtvalue"}}}
	e, err := NewEngagement(context.Background(), cfg)
	require.NoError(t, err)
	cs, _ := connectEngagement(t, e, "accept")
	assert.NotContains(t, readRes(t, cs, "aipentest://surface"), "api/search")

	require.False(t, callTool(t, cs, "set_scope", map[string]any{"in_scope": []string{"127.0.0.1"}}).IsError)
	r := callTool(t, cs, "set_target", map[string]any{"targets": []string{srv.URL + "/"}})
	require.False(t, r.IsError, text(t, r))
	body := readRes(t, cs, "aipentest://surface")
	assert.Contains(t, body, "api/search")
	assert.NotContains(t, body, "live.acct.jwtvalue")
}

// mdInline must flatten every line separator and escape HTML and markdown
// control characters, so interpolated client text can never forge report
// structure or inject raw HTML.
func TestMdInline(t *testing.T) {
	assert.Equal(t, "a  b c d e", mdInline("a\r\nb\u2028c\u2029d\u0085e"))
	assert.Equal(t, "&lt;img src=x onerror=alert(1)&gt;", mdInline("<img src=x onerror=alert(1)>"))
	assert.Equal(t, "tom &amp; jerry", mdInline("tom & jerry"))
	assert.Equal(t, `\[click\](javascript:alert(1))`, mdInline("[click](javascript:alert(1))"))
	assert.Equal(t, "\\`code\\` \\*em\\* \\_u\\_ a\\|b \\#h c\\\\d", mdInline("`code` *em* _u_ a|b #h c\\d"))
}

// recon.Surface.AuthRequired carries crawled URLs (it is how the sweep learns
// which endpoints answered 401), so a credential riding in a query string must be
// masked before the surface reaches the model — the same guarantee Endpoints has.
func TestRedactSurface_AuthRequiredQueryMasked(t *testing.T) {
	s := recon.Surface{
		AuthRequired: []string{
			"https://app.test/api/me?access_token=LIVESECRET123",
			"https://app.test/orders?api_key=ANOTHER456&id=7",
		},
	}
	out := redactSurface(s)
	require.Len(t, out.AuthRequired, 2)
	for _, u := range out.AuthRequired {
		assert.NotContains(t, u, "LIVESECRET123")
		assert.NotContains(t, u, "ANOTHER456")
	}
	// The path survives so the operator/model can still see WHICH endpoint.
	assert.Contains(t, out.AuthRequired[0], "/api/me")
	assert.Contains(t, out.AuthRequired[1], "/orders")
}
