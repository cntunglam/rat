package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// splitInjectedHeaders emulates a response-splitting-vulnerable server: it
// decodes the query parameter, splits the decoded value on CRLF, and treats any
// trailing "Name: value" line as a real response header. Go's net/http strips
// CR/LF inside a header VALUE, so a faithful split must parse the injected line
// and Set it as its own header (name + CR/LF-free value).
func splitInjectedHeaders(w http.ResponseWriter, v string) {
	for _, line := range strings.Split(v, "\r\n")[1:] {
		if name, val, ok := strings.Cut(line, ": "); ok {
			w.Header().Set(name, val)
		}
	}
}

// TestCRLF_HeaderSplit: a server that decodes the param and splits the injected
// CRLF into a real response header is flagged — the marker header appears in the
// response headers and is absent from the baseline.
func TestCRLF_HeaderSplit(t *testing.T) {
	var methods []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		splitInjectedHeaders(w, r.URL.Query().Get("lang"))
		_, _ = w.Write([]byte("ok"))
	})
	f, err := CheckCRLF(context.Background(), eng, base+"/page?lang=en", "lang", "")
	require.NoError(t, err)
	assert.Equal(t, "crlf", f.Class)
	assert.Equal(t, "medium", f.Severity)
	assert.Equal(t, base+"/page?lang=en", f.Endpoint)
	assert.False(t, f.Unverified)
	assert.NotEmpty(t, f.Consequence)
	assert.NotEmpty(t, f.Remediation)
	require.NotEmpty(t, f.Evidence)
	require.NotEmpty(t, methods)
	for _, m := range methods {
		assert.Equal(t, "GET", m, "every probe must be a GET")
	}
}

// TestCRLF_BodyEchoNoFinding: a server that reflects the payload into the
// response BODY only (never splitting it into a header) must not be flagged.
func TestCRLF_BodyEchoNoFinding(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		// Pure body reflection of the decoded value — no header splitting.
		_, _ = w.Write([]byte("you chose: " + r.URL.Query().Get("lang")))
	})
	f, err := CheckCRLF(context.Background(), eng, base+"/page?lang=en", "lang", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "a body echo of the payload must not be a finding")
	assert.Empty(t, f.Evidence)
}

// TestCRLF_HeaderValueEchoNoFinding: a server that reflects the whole value into
// a header VALUE (Go strips the CR/LF, so no split) must not be flagged — the
// injected marker header name never appears.
func TestCRLF_HeaderValueEchoNoFinding(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", r.URL.Query().Get("lang"))
		_, _ = w.Write([]byte("ok"))
	})
	f, err := CheckCRLF(context.Background(), eng, base+"/page?lang=en", "lang", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "reflection into a header value is not a split")
	assert.Empty(t, f.Evidence)
}

// TestCRLF_RequiresParam: an empty param is a usage error.
func TestCRLF_RequiresParam(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {})
	_, err := CheckCRLF(context.Background(), eng, base+"/p?lang=en", "", "")
	require.Error(t, err)
}

// TestCRLF_PropagatesEngineError: a blocked (out-of-scope) target is an engine
// error, surfaced to the caller.
func TestCRLF_PropagatesEngineError(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"127.0.0.1"}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 100)
	f, err := CheckCRLF(context.Background(), eng, "http://example.com/p?lang=en", "lang", "")
	require.Error(t, err)
	assert.ErrorIs(t, err, httpengine.ErrBlocked)
	assert.Equal(t, "", f.Class)
}
