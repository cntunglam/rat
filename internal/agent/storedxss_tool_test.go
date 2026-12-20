package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cntunglam/rat/internal/browserrecon"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the test_stored_xss tool (PR-2 test row B4): the destructive
// gate (zero probes and zero browser actions when closed), the captured-form
// submit path, the per-identity sink re-fetch, the DOM-execution evidence upgrade
// and the tool's advertisement. The oracle itself is covered in
// internal/checks/storedxss_test.go.

// storedBoard is a hermetic stored-XSS target: POST /api/comments stores the
// comment, GET /api/comments renders the stored comments as HTML, and GET
// /comments is the page the form was rendered from (it renders nothing).
type storedBoard struct {
	mu       sync.Mutex
	stored   []string
	submits  []string
	requests []string
	// authOnly makes the sink render the stored comments only to an
	// authenticated visitor, so the per-account sink re-fetch is exercised.
	authOnly bool
}

func (b *storedBoard) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.requests = append(b.requests, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		b.mu.Unlock()
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/comments":
			_ = r.ParseForm()
			value := r.PostForm.Get("comment")
			b.mu.Lock()
			b.submits = append(b.submits, r.PostForm.Encode())
			b.stored = append(b.stored, value)
			comments := append([]string(nil), b.stored...)
			b.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`<p>received</p><!--` + strings.Join(comments, "") + `-->`))
		case r.URL.Path == "/api/comments":
			b.mu.Lock()
			comments := append([]string(nil), b.stored...)
			b.mu.Unlock()
			if b.authOnly && r.Header.Get("Authorization") == "" {
				comments = nil
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<ul><li>" + strings.Join(comments, "</li><li>") + "</li></ul>"))
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html><body><form method=post action=/api/comments><input name=comment></form></body></html>"))
		}
	}
}

func (b *storedBoard) snapshot() (requests, submits []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.requests...), append([]string(nil), b.submits...)
}

// countingBrowser wraps a FakeBrowser and counts ReadFormValues calls, so a
// refusal can be shown to have driven no browser at all.
type countingBrowser struct {
	*browserrecon.FakeBrowser
	mu    sync.Mutex
	reads int
}

func (c *countingBrowser) ReadFormValues(ctx context.Context, page string, index int) (browserrecon.FormValues, error) {
	c.mu.Lock()
	c.reads++
	c.mu.Unlock()
	return c.FakeBrowser.ReadFormValues(ctx, page, index)
}

func (c *countingBrowser) formReads() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

// capturedFormBrowser scripts the form the execute browser reads on the page: a
// comment field plus a hidden anti-CSRF token that must ride along unchanged.
func capturedFormBrowser(sink bool) *countingBrowser {
	fb := browserrecon.NewFakeBrowser(nil)
	fb.FormValuesByIndex = map[int]browserrecon.FormValues{
		0: {Action: "/api/comments", Method: "POST", Fields: map[string]string{"comment": "hello", "csrf_token": "tok-secret"}},
	}
	if sink {
		fb.DOMXSSSinks = map[string]bool{"comment": true}
	}
	return &countingBrowser{FakeBrowser: fb}
}

func storedItem(srvURL, class string, param string, mutating bool, status plan.Status) plan.Item {
	return plan.Item{Class: class, Target: srvURL + "/comments", Param: param, Status: status, Mutating: mutating}
}

// B4(d): with allow_destructive OFF the tool submits nothing, reads no form and
// records nothing — even with an approved mutating stored-xss item.
func TestDispatch_StoredXSSZeroProbesWhenSwitchOff(t *testing.T) {
	board := &storedBoard{}
	srv := httptest.NewServer(board.handler())
	t.Cleanup(srv.Close)
	fb := capturedFormBrowser(true)
	ag := payloadAgent(t, srv, []plan.Item{storedItem(srv.URL, storedXSSClass, "0", true, plan.StatusApproved)},
		false, nil, recon.Surface{}, fb)

	out, err := ag.dispatch(context.Background(), call("1", "test_stored_xss", map[string]any{"page": srv.URL + "/comments", "form": 0}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix, "the refusal must use the counted prefix so stall detection sees it")
	assert.Contains(t, out, "allow_destructive is not enabled")
	reqs, submits := board.snapshot()
	assert.Empty(t, reqs, "ZERO requests may be sent with the switch off")
	assert.Empty(t, submits)
	assert.Equal(t, 0, fb.formReads(), "no browser action on a refusal")
	assert.Empty(t, ag.store.List())
}

// B4(d): with the switch ON, an explicitly approved MUTATING stored-xss item is
// still required. A read-class reflected-xss approval, a non-mutating item, a
// proposed item or an item for another form never arms the tool.
func TestDispatch_StoredXSSZeroProbesWithoutApprovedMutatingItem(t *testing.T) {
	for _, tc := range []struct {
		name  string
		items []plan.Item
	}{
		{"no item at all", nil},
		{"item not mutating", []plan.Item{storedItem("URL", "stored-xss", "0", false, plan.StatusApproved)}},
		{"read-class reflected-xss item", []plan.Item{storedItem("URL", "reflected-xss", "0", true, plan.StatusApproved)}},
		{"item still proposed", []plan.Item{storedItem("URL", "stored-xss", "0", true, plan.StatusProposed)}},
		{"item for another form index", []plan.Item{storedItem("URL", "stored-xss", "1", true, plan.StatusApproved)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			board := &storedBoard{}
			srv := httptest.NewServer(board.handler())
			t.Cleanup(srv.Close)
			items := make([]plan.Item, 0, len(tc.items))
			for _, it := range tc.items {
				it.Target = strings.Replace(it.Target, "URL", srv.URL, 1)
				items = append(items, it)
			}
			fb := capturedFormBrowser(true)
			ag := payloadAgent(t, srv, items, true, nil, recon.Surface{}, fb)

			out, err := ag.dispatch(context.Background(), call("1", "test_stored_xss", map[string]any{"page": srv.URL + "/comments", "form": 0}))
			require.NoError(t, err)
			assert.Contains(t, out, gateRefusalPrefix)
			assert.Contains(t, out, storedXSSClass)
			reqs, _ := board.snapshot()
			assert.Empty(t, reqs, "no request may be sent without an approved mutating item")
			assert.Equal(t, 0, fb.formReads(), "no browser action on a refusal")
			assert.Empty(t, ag.store.List())
		})
	}
}

// B4(a): an approved, switch-on run submits the marked payload through the
// captured form (its live token riding along) and records a native-verified
// stored-xss finding whose endpoint is the sink that renders it.
func TestDispatch_StoredXSSProvesStoredPayload(t *testing.T) {
	board := &storedBoard{authOnly: true}
	srv := httptest.NewServer(board.handler())
	t.Cleanup(srv.Close)
	fb := capturedFormBrowser(false)
	accounts := []config.Account{{ID: "alice", BearerToken: "a"}, {ID: "bob", BearerToken: "b"}}
	ag := payloadAgent(t, srv, []plan.Item{storedItem(srv.URL, storedXSSClass, "0", true, plan.StatusApproved)},
		true, accounts, recon.Surface{Endpoints: []string{"/api/comments", "/api/moderation"}}, fb)

	out, err := ag.dispatch(context.Background(), call("1", "test_stored_xss", map[string]any{"page": srv.URL + "/comments", "form": 0}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	assert.Contains(t, out, `"class":"stored-xss"`)
	assert.Equal(t, 1, fb.formReads(), "the captured form is read exactly once")

	fs := ag.store.List()
	require.Len(t, fs, 1)
	f := fs[0]
	assert.Equal(t, "stored-xss", f.Class, "the class is the tool-derived constant, never a model argument")
	assert.False(t, f.Unverified, "a native-oracle proof is verified")
	assert.True(t, f.Active, "an executed plan item flags its finding active")
	assert.Equal(t, srv.URL+"/api/comments", f.Endpoint, "the finding points at the sink")
	require.Len(t, f.Evidence, 2)
	assert.Contains(t, f.Evidence[1].Note, `sink re-fetched as account "alice"`,
		"the sink is re-fetched anonymously and per configured account until one renders the marker")
	// The submit carried the marked payload in the comment field and the form's
	// live token unchanged, so the target accepted it.
	_, submits := board.snapshot()
	require.Len(t, submits, 1)
	assert.Contains(t, submits[0], "csrf_token=tok-secret")
	assert.Contains(t, submits[0], "comment=%22%3E%3Cxss")
	// The captured form values never reach the evidence.
	for _, ev := range f.Evidence {
		assert.NotContains(t, ev.Request.Body, "tok-secret")
		assert.NotContains(t, ev.Response.Body, "tok-secret")
		assert.NotContains(t, ev.Note, "tok-secret")
		assert.NotContains(t, strings.Join(headerValues(ev.Request.Headers), "|"), "tok-secret")
	}
	// The sinks were re-fetched anonymously first, then as the configured accounts.
	reqs, _ := board.snapshot()
	joined := strings.Join(reqs, "\n")
	assert.Contains(t, joined, "GET /api/comments \n", "the anonymous sink fetch comes first")
	assert.Contains(t, joined, "GET /api/comments Bearer a")
}

// B4(e): when the execute browser observes the stored marker executing in a DOM
// sink, the recorded finding carries that third evidence item.
func TestDispatch_StoredXSSDOMExecutionUpgradesEvidence(t *testing.T) {
	board := &storedBoard{}
	srv := httptest.NewServer(board.handler())
	t.Cleanup(srv.Close)
	fb := capturedFormBrowser(true) // the comment field is scripted as an unescaped sink
	ag := payloadAgent(t, srv, []plan.Item{storedItem(srv.URL, storedXSSClass, "0", true, plan.StatusApproved)},
		true, nil, recon.Surface{}, fb)

	out, err := ag.dispatch(context.Background(), call("1", "test_stored_xss", map[string]any{"page": srv.URL + "/comments", "form": 0}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	require.Len(t, fb.DOMXSSProbes, 1, "only a proven sink is rendered in the browser")
	assert.Equal(t, srv.URL+"/api/comments", fb.DOMXSSProbes[0].URL)
	assert.Equal(t, "comment", fb.DOMXSSProbes[0].Param)

	fs := ag.store.List()
	require.Len(t, fs, 1)
	require.Len(t, fs[0].Evidence, 3, "submit, sink and the browser DOM-execution observation")
	assert.Contains(t, fs[0].Evidence[2].Note, "browser confirmation")
	assert.Contains(t, fs[0].Evidence[2].Note, fb.DOMXSSProbes[0].Marker)
}

// The direct POST-endpoint mode needs no captured form: it gates on (endpoint,
// field) and submits the payload as that single field.
func TestDispatch_StoredXSSDirectEndpointMode(t *testing.T) {
	board := &storedBoard{}
	srv := httptest.NewServer(board.handler())
	t.Cleanup(srv.Close)
	fb := capturedFormBrowser(false)
	item := plan.Item{Class: storedXSSClass, Target: srv.URL + "/api/comments", Param: "comment", Status: plan.StatusApproved, Mutating: true}
	ag := payloadAgent(t, srv, []plan.Item{item}, true, nil, recon.Surface{}, fb)

	out, err := ag.dispatch(context.Background(), call("1", "test_stored_xss", map[string]any{
		"url": srv.URL + "/api/comments", "field": "comment", "method": "POST",
	}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	assert.Contains(t, out, `"class":"stored-xss"`)
	assert.Equal(t, 0, fb.formReads(), "the direct mode reads no form")
	require.Len(t, ag.store.List(), 1)
	assert.Equal(t, srv.URL+"/api/comments", ag.store.List()[0].Endpoint)

	// The direct mode is gated on its own key: an item for the captured-form key
	// (page, index) does not arm it.
	board2 := &storedBoard{}
	srv2 := httptest.NewServer(board2.handler())
	t.Cleanup(srv2.Close)
	ag2 := payloadAgent(t, srv2, []plan.Item{storedItem(srv2.URL, storedXSSClass, "0", true, plan.StatusApproved)},
		true, nil, recon.Surface{}, capturedFormBrowser(false))
	out, err = ag2.dispatch(context.Background(), call("1", "test_stored_xss", map[string]any{
		"url": srv2.URL + "/api/comments", "field": "comment",
	}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	reqs, _ := board2.snapshot()
	assert.Empty(t, reqs)
}

// The tool is advertised only in execute and only when the execute browser exists
// (its captured-form path reads the form through it); without a browser the
// dispatch guard refuses it before any handler runs.
func TestDispatch_StoredXSSAdvertisementAndNoBrowser(t *testing.T) {
	board := &storedBoard{}
	srv := httptest.NewServer(board.handler())
	t.Cleanup(srv.Close)

	withBrowser := payloadAgent(t, srv, nil, true, nil, recon.Surface{}, browserrecon.NewFakeBrowser(nil))
	var advertised bool
	for _, d := range withBrowser.toolDefsForPhase() {
		if d.Name == "test_stored_xss" {
			advertised = true
			assert.Contains(t, d.Description, "allow_destructive")
			assert.Contains(t, string(d.Schema), `"page"`)
			assert.Contains(t, string(d.Schema), "account")
		}
	}
	assert.True(t, advertised, "execute with a browser must advertise test_stored_xss")

	noBrowser := payloadAgent(t, srv, []plan.Item{storedItem(srv.URL, storedXSSClass, "0", true, plan.StatusApproved)},
		true, nil, recon.Surface{}, nil)
	for _, d := range noBrowser.toolDefsForPhase() {
		assert.NotEqual(t, "test_stored_xss", d.Name, "without a browser the tool is not offered")
	}
	out, err := noBrowser.dispatch(context.Background(), call("1", "test_stored_xss", map[string]any{"page": srv.URL + "/comments", "form": 0}))
	require.Error(t, err, "a tool the phase does not advertise is refused at dispatch")
	assert.Contains(t, err.Error(), "not available in the \"execute\" phase")
	assert.Empty(t, out)
	reqs, _ := board.snapshot()
	assert.Empty(t, reqs)

	discover := New(nil, nil, finding.NewStore(), recon.Surface{}, nil, config.Budgets{}, nil, nil, "", nil,
		NetworkOptions{}, PhaseOptions{Phase: "discover", Browser: browserrecon.NewFakeBrowser(nil)})
	for _, d := range discover.toolDefsForPhase() {
		assert.NotEqual(t, "test_stored_xss", d.Name, "discover never offers the intrusive tool")
	}
}

// The account argument follows the shared injection validation: an unknown id is
// a tool error naming the configured ids and sends nothing.
func TestDispatch_StoredXSSUnknownAccountIsToolError(t *testing.T) {
	board := &storedBoard{}
	srv := httptest.NewServer(board.handler())
	t.Cleanup(srv.Close)
	fb := capturedFormBrowser(false)
	ag := payloadAgent(t, srv, []plan.Item{storedItem(srv.URL, storedXSSClass, "0", true, plan.StatusApproved)},
		true, []config.Account{{ID: "alice", BearerToken: "a"}}, recon.Surface{}, fb)

	_, err := ag.dispatch(context.Background(), call("1", "test_stored_xss", map[string]any{
		"page": srv.URL + "/comments", "form": 0, "account": "zzz",
	}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown account "zzz"`)
	assert.Contains(t, err.Error(), "configured accounts: alice")
	reqs, _ := board.snapshot()
	assert.Empty(t, reqs, "an unknown account must send no probe at all")
	assert.Equal(t, 0, fb.formReads())

	// A valid account submits as that identity.
	out, err := ag.dispatch(context.Background(), call("2", "test_stored_xss", map[string]any{
		"page": srv.URL + "/comments", "form": 0, "account": "alice",
	}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	reqs, _ = board.snapshot()
	assert.Contains(t, strings.Join(reqs, "\n"), "Bearer a", "the submit rides the chosen account")
}

// The gate consults an installed approval source (the MCP elicitation path) with
// the tool-derived class and Destructive=true, and the switch still runs first.
func TestDispatch_StoredXSSApprovalSourceIsDestructive(t *testing.T) {
	board := &storedBoard{}
	srv := httptest.NewServer(board.handler())
	t.Cleanup(srv.Close)

	off := payloadAgent(t, srv, nil, false, nil, recon.Surface{}, capturedFormBrowser(true))
	asked := 0
	off.SetApprovalSource(func(GateRequest) bool { asked++; return true })
	out, err := off.dispatch(context.Background(), call("1", "test_stored_xss", map[string]any{"page": srv.URL + "/comments", "form": 0}))
	require.NoError(t, err)
	assert.Contains(t, out, "allow_destructive is not enabled")
	assert.Equal(t, 0, asked, "the source is never consulted when the switch is off")
	reqs, _ := board.snapshot()
	assert.Empty(t, reqs)

	on := payloadAgent(t, srv, nil, true, nil, recon.Surface{}, capturedFormBrowser(true))
	var got []GateRequest
	on.SetApprovalSource(func(r GateRequest) bool { got = append(got, r); return true })
	out, err = on.dispatch(context.Background(), call("2", "test_stored_xss", map[string]any{"page": srv.URL + "/comments", "form": 0}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	require.Len(t, got, 1)
	assert.Equal(t, storedXSSClass, got[0].Class, "the class is tool-derived")
	assert.True(t, got[0].Destructive)
	assert.Equal(t, srv.URL+"/comments", got[0].Target)
	assert.Equal(t, "0", got[0].Param)
	assert.Contains(t, out, `"class":"stored-xss"`)
}

// headerValues flattens an evidence header map for an assertion.
func headerValues(h map[string]string) []string {
	out := make([]string, 0, len(h))
	for k, v := range h {
		out = append(out, k+": "+v)
	}
	return out
}
