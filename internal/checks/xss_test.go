package checks

import (
	"context"
	"errors"
	"html"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckReflectedXSS_FlagsUnescapedHTMLReflection(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<input value="` + r.URL.Query().Get("q") + `">`))
	})
	f, err := CheckReflectedXSS(context.Background(), eng, base+"/s?q=hello", "q", "")
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "reflected-xss", f.Class)
	assert.Equal(t, "medium", f.Severity)
	assert.Equal(t, base+"/s?q=hello", f.Endpoint)
	assert.NotEmpty(t, f.Consequence)
	assert.NotEmpty(t, f.Remediation)
	require.NotEmpty(t, f.Evidence)
	assert.Contains(t, f.Evidence[len(f.Evidence)-1].Response.Body, "<xss")
}

func TestCheckReflectedXSS_NoFindingWhenEscaped(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<p>` + html.EscapeString(r.URL.Query().Get("q")) + `</p>`))
	})
	f, err := CheckReflectedXSS(context.Background(), eng, base+"/s?q=hello", "q", "")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckReflectedXSS_NoFindingForJSONContentType(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(r.URL.Query().Get("q")))
	})
	f, err := CheckReflectedXSS(context.Background(), eng, base+"/s?q=hello", "q", "")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckReflectedXSS_NoFindingWhenNotReflected(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<p>static</p>`))
	})
	f, err := CheckReflectedXSS(context.Background(), eng, base+"/s?q=hello", "q", "")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckReflectedXSS_UniqueMarkerNoCollision(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<p>xss guide: "><xss></p>`))
	})
	f, err := CheckReflectedXSS(context.Background(), eng, base+"/s?q=hello", "q", "")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckReflectedXSS_UsesGetOnly(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(r.URL.Query().Get("q")))
	})
	_, err := CheckReflectedXSS(context.Background(), eng, base+"/s?q=hello", "q", "")
	require.NoError(t, err)
	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, methods)
	for _, m := range methods {
		assert.Equal(t, "GET", m)
	}
}

func TestCheckReflectedXSS_PropagatesEngineError(t *testing.T) {
	eng, _ := engineFor(t, func(w http.ResponseWriter, r *http.Request) {})
	f, err := CheckReflectedXSS(context.Background(), eng, "http://out-of-scope.example/s?q=1", "q", "")
	require.Error(t, err)
	assert.True(t, errors.Is(err, httpengine.ErrBlocked))
	assert.Nil(t, f)
}

// reflect serves a handler that wraps the (marker-bearing) q value via tmpl.
func xssApp(t *testing.T, ct string, wrap func(q string) string) (*httpengine.Engine, string) {
	return engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if ct == "" {
			w.Header()["Content-Type"] = nil // suppress sniffing: truly empty
		} else {
			w.Header().Set("Content-Type", ct)
		}
		_, _ = w.Write([]byte(wrap(r.URL.Query().Get("q"))))
	})
}

func TestCheckReflectedXSS_FlagsElementContextWithEscapedQuote(t *testing.T) {
	eng, base := xssApp(t, "text/html", func(q string) string {
		return "<div>" + strings.ReplaceAll(q, `"`, "&quot;") + "</div>"
	})
	f, err := CheckReflectedXSS(context.Background(), eng, base+"/s?q=hello", "q", "")
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "reflected-xss", f.Class)
}

func TestCheckReflectedXSS_NoFindingInQuotedAttributeEscapingOnlyQuote(t *testing.T) {
	eng, base := xssApp(t, "text/html", func(q string) string {
		return `<input value="` + strings.ReplaceAll(q, `"`, "&quot;") + `">`
	})
	f, err := CheckReflectedXSS(context.Background(), eng, base+"/s?q=hello", "q", "")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckReflectedXSS_NoFindingInScriptStringContext(t *testing.T) {
	eng, base := xssApp(t, "text/html", func(q string) string {
		return `<script>var q = "` + strings.ReplaceAll(q, `"`, `\"`) + `";</script>`
	})
	f, err := CheckReflectedXSS(context.Background(), eng, base+"/s?q=hello", "q", "")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckReflectedXSS_FlagsWithEmptyContentType(t *testing.T) {
	eng, base := xssApp(t, "", func(q string) string { return "<p>" + q + "</p>" })
	f, err := CheckReflectedXSS(context.Background(), eng, base+"/s?q=hello", "q", "")
	require.NoError(t, err)
	require.NotNil(t, f)
}
