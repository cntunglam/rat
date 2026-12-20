package checks

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the stored-XSS oracle (PR-2 test row B4): the marked payload
// submitted through a captured form, the sink re-fetches (same-path GET, the
// Referer page, prefix-sharing surface endpoints) anonymously and per account,
// the marker start-tag proof, the DOM-execution evidence upgrade, and the
// evidence scrubbing that keeps submitted form values out of a finding. The
// destructive gate (allow_destructive plus an approved mutating item, zero probes
// when closed) is covered in internal/agent.

// commentBoard is a hermetic stored-XSS fixture: POST /api/comments accepts a
// comment, GET /api/comments renders the stored comments, and GET /comments is
// the page the form was rendered from. render decides which stored comments a
// request sees (per identity), sanitize mangles the payload the way an escaping
// or stripping application would, and status is the submit's response code.
type commentBoard struct {
	mu       sync.Mutex
	stored   []string
	submits  []string
	requests []string
	sanitize func(string) string
	render   func(auth string) []string
	status   int
}

func newCommentBoard() *commentBoard {
	return &commentBoard{status: 201}
}

func (b *commentBoard) put(v string) {
	if b.sanitize != nil {
		v = b.sanitize(v)
	}
	b.mu.Lock()
	b.stored = append(b.stored, v)
	b.mu.Unlock()
}

func (b *commentBoard) all() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.stored...)
}

func (b *commentBoard) log(method, path, auth string) {
	b.mu.Lock()
	b.requests = append(b.requests, method+" "+path+" "+auth)
	b.mu.Unlock()
}

func (b *commentBoard) snapshot() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.requests...)
}

func (b *commentBoard) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		b.log(r.Method, r.URL.Path, auth)
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/comments":
			_ = r.ParseForm()
			b.mu.Lock()
			b.submits = append(b.submits, r.PostForm.Encode())
			b.mu.Unlock()
			b.put(r.PostForm.Get("comment"))
			status := b.status
			w.WriteHeader(status)
			// The submit response echoes the payload: a merely reflected payload
			// must never be graded as stored.
			_, _ = w.Write([]byte(`<p>received: ` + r.PostForm.Get("comment") + `</p>`))
		case r.URL.Path == "/api/comments":
			comments := b.all()
			if b.render != nil {
				comments = b.render(auth)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			var sb strings.Builder
			sb.WriteString("<ul>")
			for _, c := range comments {
				sb.WriteString("<li>" + c + "</li>")
			}
			sb.WriteString("</ul>")
			_, _ = w.Write([]byte(sb.String()))
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><body><form method="post" action="/api/comments">` +
				`<input name="comment"><input name="csrf_token" value="tok"></form></body></html>`))
		}
	}
}

func (b *commentBoard) submitted() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.submits...)
}

// B4(a): the payload submitted through a captured form renders at a sink an
// ANONYMOUS visitor reads — proven by the marker's start tag, with the sink URL as
// the finding's endpoint.
func TestCheckStoredXSS_ProvesAnonymousSink(t *testing.T) {
	board := newCommentBoard()
	eng, base := engineFor(t, board.handler())

	f, err := CheckStoredXSS(context.Background(), eng, StoredXSSInput{
		Form: StoredXSSForm{
			Action:  "/api/comments", // relative: resolved against PageURL
			Method:  "POST",
			Fields:  map[string]string{"comment": "hello", "csrf_token": "tok"},
			PageURL: base + "/comments",
		},
	})
	require.NoError(t, err)
	require.NotNil(t, f, "a stored payload that renders un-escaped at a sink must be proven")
	assert.Equal(t, StoredXSSClass, f.Class)
	assert.Equal(t, "stored-xss", f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.False(t, f.Unverified)
	assert.Equal(t, base+"/api/comments", f.Endpoint, "the finding points at the sink that renders the stored payload")
	assert.Contains(t, f.Title, base+"/api/comments")
	assert.NotEmpty(t, f.Consequence)
	assert.NotEmpty(t, f.Remediation)

	require.Len(t, f.Evidence, 2, "the accepted submit and the sink that renders it")
	submit, sink := f.Evidence[0], f.Evidence[1]
	assert.Equal(t, "POST", submit.Request.Method)
	assert.Equal(t, base+"/api/comments", submit.Request.URL)
	assert.Contains(t, submit.Note, "was submitted in the \"comment\" field")
	assert.Contains(t, submit.Note, "anonymously")
	assert.Contains(t, submit.Note, "accepted with 201")
	assert.Contains(t, sink.Note, "sink re-fetched anonymously")
	assert.Contains(t, sink.Note, "start tag")
	// The payload field carries the marked element, the other fields ride along
	// unchanged so the target accepts the form.
	sent := board.submitted()
	require.Len(t, sent, 1)
	assert.Contains(t, sent[0], "csrf_token=tok")
	assert.Contains(t, sent[0], "comment=%22%3E%3Cxss")
	// The captured form values never reach the evidence.
	assert.Empty(t, submit.Request.Body, "the submitted body (form values, token) must be scrubbed")
	assert.NotContains(t, submit.Response.Body, "tok")
	for _, ev := range f.Evidence {
		assert.NotContains(t, ev.Request.Body, "hello")
	}
	// The marker is looked for in the SINKS only: the submit response echoes the
	// payload, and that echo is not the proof.
	assert.Contains(t, submit.Response.Body, "received:")
	assert.Contains(t, sink.Response.Body, "<li>")
}

// B4(b): a sink only an authenticated visitor reads is proven by re-fetching the
// sinks per configured account, and the evidence names the identity that saw it.
func TestCheckStoredXSS_ProvesAccountOnlySink(t *testing.T) {
	board := newCommentBoard()
	board.render = func(auth string) []string {
		if auth == "Bearer b" {
			return board.all()
		}
		return nil // anonymous and every other account see an empty list
	}
	eng, base := engineFor(t, board.handler())

	f, err := CheckStoredXSS(context.Background(), eng, StoredXSSInput{
		Form: StoredXSSForm{
			Action:  base + "/api/comments",
			Method:  "POST",
			Fields:  map[string]string{"comment": ""},
			PageURL: base + "/comments",
		},
		Accounts: []string{"alice", "bob"},
	})
	require.NoError(t, err)
	require.NotNil(t, f, "a sink visible only to a configured account must still be proven")
	assert.Equal(t, StoredXSSClass, f.Class)
	require.Len(t, f.Evidence, 2)
	assert.Contains(t, f.Evidence[1].Note, `sink re-fetched as account "bob"`)
	assert.Equal(t, "Bearer b", f.Evidence[1].Request.Headers["Authorization"], "the sink evidence stays raw")
	// The sinks were tried anonymously and as each account, in that order.
	reqs := board.snapshot()
	assert.Contains(t, reqs, "GET /api/comments ")
	assert.Contains(t, reqs, "GET /api/comments Bearer a")
	assert.Contains(t, reqs, "GET /api/comments Bearer b")
}

// B4(c): an application that escapes or strips the payload stores no executable
// markup, so the marker never becomes an element and nothing is reported.
func TestCheckStoredXSS_NoFindingWhenPayloadIsSanitized(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sanitize func(string) string
	}{
		{"html-escaped", html.EscapeString},
		{"tags stripped", func(s string) string {
			var sb strings.Builder
			for _, r := range s {
				if r != '<' && r != '>' {
					sb.WriteRune(r)
				}
			}
			return sb.String()
		}},
		{"rejected silently", func(string) string { return "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			board := newCommentBoard()
			board.sanitize = tc.sanitize
			eng, base := engineFor(t, board.handler())
			f, err := CheckStoredXSS(context.Background(), eng, StoredXSSInput{
				Form: StoredXSSForm{Action: base + "/api/comments", Method: "POST", Fields: map[string]string{"comment": ""}, PageURL: base + "/comments"},
			})
			require.NoError(t, err)
			assert.Nil(t, f, "a sanitized payload must not be reported")
		})
	}
}

// B4(c): a rejected submission stored nothing, so no sink is even fetched.
func TestCheckStoredXSS_NoFindingWhenSubmitRejected(t *testing.T) {
	board := newCommentBoard()
	board.status = 400
	eng, base := engineFor(t, board.handler())
	f, err := CheckStoredXSS(context.Background(), eng, StoredXSSInput{
		Form: StoredXSSForm{Action: base + "/api/comments", Method: "POST", Fields: map[string]string{"comment": ""}, PageURL: base + "/comments"},
	})
	require.NoError(t, err)
	assert.Nil(t, f)
	assert.Len(t, board.snapshot(), 1, "a rejected submit must not be followed by sink re-fetches")
}

// B4(e): when a browser confirms the stored marker executed in a DOM sink, that
// observation upgrades the finding's evidence; without a browser the HTTP proof
// stands alone.
func TestCheckStoredXSS_DOMConfirmationUpgradesEvidence(t *testing.T) {
	board := newCommentBoard()
	eng, base := engineFor(t, board.handler())
	var gotSink, gotField, gotMarker string
	confirm := func(_ context.Context, sinkURL, field, marker string) (finding.Evidence, bool) {
		gotSink, gotField, gotMarker = sinkURL, field, marker
		return finding.Evidence{
			Request:  finding.CapturedRequest{Method: "GET", URL: sinkURL},
			Response: finding.CapturedResponse{Status: 200},
			Note:     fmt.Sprintf("browser confirmation: the stored marker %q executed in a DOM sink", marker),
		}, true
	}

	f, err := CheckStoredXSS(context.Background(), eng, StoredXSSInput{
		Form:       StoredXSSForm{Action: base + "/api/comments", Method: "POST", Fields: map[string]string{"comment": ""}, PageURL: base + "/comments"},
		ConfirmDOM: confirm,
	})
	require.NoError(t, err)
	require.NotNil(t, f)
	require.Len(t, f.Evidence, 3, "submit, sink, and the browser DOM-execution observation")
	assert.Contains(t, f.Evidence[2].Note, "browser confirmation")
	assert.Equal(t, base+"/api/comments", gotSink, "only a PROVEN sink is rendered in a browser")
	assert.Equal(t, "comment", gotField)
	assert.Contains(t, gotMarker, "xss")
	assert.True(t, strings.HasPrefix(gotMarker, "xss"), "the DOM marker is the run's unique marker")

	// A browser that observes no execution leaves the HTTP proof unchanged.
	board2 := newCommentBoard()
	eng2, base2 := engineFor(t, board2.handler())
	f2, err := CheckStoredXSS(context.Background(), eng2, StoredXSSInput{
		Form: StoredXSSForm{Action: base2 + "/api/comments", Method: "POST", Fields: map[string]string{"comment": ""}, PageURL: base2 + "/comments"},
		ConfirmDOM: func(context.Context, string, string, string) (finding.Evidence, bool) {
			return finding.Evidence{}, false
		},
	})
	require.NoError(t, err)
	require.NotNil(t, f2)
	assert.Len(t, f2.Evidence, 2, "a non-executing browser render must not add or remove proof")
}

// The surface endpoints sharing the submit path's prefix are sink candidates, so
// a view that renders the stored value on another endpoint is still found.
func TestCheckStoredXSS_FindsSinkOnPrefixSharingSurfaceEndpoint(t *testing.T) {
	var mu sync.Mutex
	var stored []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/comments":
			_ = r.ParseForm()
			mu.Lock()
			stored = append(stored, r.PostForm.Get("comment"))
			mu.Unlock()
			w.WriteHeader(204)
		case r.URL.Path == "/api/moderation/queue":
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<table>" + strings.Join(stored, "") + "</table>"))
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<p>nothing stored here</p>"))
		}
	})
	f, err := CheckStoredXSS(context.Background(), eng, StoredXSSInput{
		Form: StoredXSSForm{
			Action:  base + "/api/comments",
			Method:  "POST",
			Fields:  map[string]string{"comment": ""},
			PageURL: base + "/comments",
		},
		Surface: []string{"/api/moderation/queue", "/api/comments", "https://other.example/x", "/unrelated"},
	})
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, base+"/api/moderation/queue", f.Endpoint, "the prefix-sharing surface endpoint that renders the payload is the sink")
}

// Usage guards: a GET form stores nothing, a form with no plausible payload field
// submits nothing, and an action with no page to resolve against is a usage error.
func TestCheckStoredXSS_UsageGuards(t *testing.T) {
	board := newCommentBoard()
	eng, base := engineFor(t, board.handler())

	_, err := CheckStoredXSS(context.Background(), eng, StoredXSSInput{
		Form: StoredXSSForm{Action: base + "/api/comments", Method: "GET", Fields: map[string]string{"comment": ""}},
	})
	require.Error(t, err, "a GET form cannot store a payload")
	assert.Empty(t, board.snapshot(), "no request may be sent for a refused GET form")

	f, err := CheckStoredXSS(context.Background(), eng, StoredXSSInput{
		Form: StoredXSSForm{Action: base + "/api/comments", Method: "POST", Fields: map[string]string{"csrf_token": "tok", "password": "p"}},
	})
	require.NoError(t, err)
	assert.Nil(t, f, "no plausible payload field means nothing to submit")
	assert.Empty(t, board.snapshot())

	_, err = CheckStoredXSS(context.Background(), eng, StoredXSSInput{Form: StoredXSSForm{Method: "POST"}})
	require.Error(t, err, "no action and no page to resolve it against is a usage error")
}

// The payload is a uniquely-marked element that also carries the inert DOM marker
// assignment: rendered un-escaped it tokenizes to the marker's start tag, escaped
// it does not.
func TestStoredXSSPayload_MarkerElementAndDOMGlobal(t *testing.T) {
	payload := storedXSSPayload("xss0123456789abcdef")
	assert.True(t, hasMarkerStartTag("<ul><li>"+payload+"</li></ul>", "xss0123456789abcdef"))
	assert.False(t, hasMarkerStartTag("<ul><li>"+html.EscapeString(payload)+"</li></ul>", "xss0123456789abcdef"))
	assert.Contains(t, payload, `window.__AIPENTEST_DOMXSS__='xss0123456789abcdef'`,
		"the DOM half of the payload must write browserrecon's fixed marker global")
	assert.Contains(t, payload, `"><`, "the payload must break out of a quoted attribute context")

	marker, err := storedXSSMarker()
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(marker, "xss"))
	assert.Len(t, marker, 19, "xss + 16 hex chars")
}

// The payload field is chosen deterministically and never lands on an anti-CSRF
// token, a credential or a file field.
func TestStoredXSSField_PicksFirstPlausibleField(t *testing.T) {
	assert.Equal(t, "body", StoredXSSField([]string{"csrf_token", "comment", "body"}), "sorted, first plausible")
	assert.Equal(t, "body", StoredXSSField([]string{"csrf_token", "authenticity_token", "body"}))
	assert.Equal(t, "note", StoredXSSField([]string{"password", "passwd", "file", "upload", "note"}))
	assert.Equal(t, "", StoredXSSField([]string{"csrf_token", "password", "attachment"}))
	assert.Equal(t, "", StoredXSSField(nil))
	assert.Equal(t, "b", StoredXSSField([]string{"", "  ", "b"}), "a blank name is never plausible")
	assert.Equal(t, " a ", StoredXSSField([]string{"b", " a "}), "the raw name is returned so it stays a valid form-field key")
}

// The sink list is the submit endpoint, the Referer page, then the prefix-sharing
// surface endpoints — deduped, host-bound and capped.
func TestStoredXSSSinks_OrderPrefixAndCap(t *testing.T) {
	got := storedXSSSinks("https://app.example/api/comments", "https://app.example/comments", []string{
		"/api/comments", // duplicate of the submit endpoint
		"/api/feedback", // shares the /api prefix
		"https://app.example/api/moderation/queue",
		"/unrelated/page",             // different prefix
		"https://other.example/api/x", // another host
		"   ",
	})
	assert.Equal(t, []string{
		"https://app.example/api/comments",
		"https://app.example/comments",
		"https://app.example/api/feedback",
		"https://app.example/api/moderation/queue",
	}, got)

	// The cap bounds the re-fetch fan-out.
	var surface []string
	for i := 0; i < 20; i++ {
		surface = append(surface, fmt.Sprintf("/api/e%d", i))
	}
	assert.Len(t, storedXSSSinks("https://app.example/api/comments", "https://app.example/comments", surface), maxStoredXSSSinks)
	assert.Empty(t, storedXSSSinks("::bad::", "", nil))
}

// The identities the sinks are re-fetched as: anonymous first, then each
// configured account once.
func TestStoredXSSIdentities_AnonymousFirstAndDeduped(t *testing.T) {
	assert.Equal(t, []string{""}, storedXSSIdentities(nil))
	assert.Equal(t, []string{"", "a", "b"}, storedXSSIdentities([]string{"a", "", "b", "a"}))
}
