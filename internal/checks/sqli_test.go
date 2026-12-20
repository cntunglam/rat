package checks

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckSQLi_FlagsErrorBasedInjection(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Count(id, "'")%2 == 1 {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("You have an error in your SQL syntax; check the manual near '''"))
			return
		}
		_, _ = w.Write([]byte("item " + id))
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/item?id=1", "id", "")
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "sql-injection", f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.Equal(t, base+"/item?id=1", f.Endpoint)
	assert.NotEmpty(t, f.Consequence)
	assert.NotEmpty(t, f.Remediation)
	require.Len(t, f.Evidence, 2)
	assert.Contains(t, f.Evidence[1].Request.URL, "id=1%27")
	assert.Contains(t, f.Evidence[1].Response.Body, "SQL syntax")
}

func TestCheckSQLi_FlagsBooleanBasedInjection(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		switch {
		case strings.Contains(id, "'1'='2"):
			_, _ = w.Write([]byte("<ul>\n</ul>"))
		default: // quote alone and true condition behave like the original
			_, _ = w.Write([]byte("<ul>\n  <li>widget</li>\n  <li>gadget</li>\n</ul>"))
		}
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/search?id=1&x=y", "id", "")
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "sql-injection", f.Class)
	assert.GreaterOrEqual(t, len(f.Evidence), 3) // baseline, true, false
}

func TestCheckSQLi_NoFindingOnSafeEndpoint(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("static page"))
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/p?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckSQLi_NoFalsePositiveOnNoisyEndpoint(t *testing.T) {
	var mu sync.Mutex
	n := 0
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		_, _ = fmt.Fprintf(w, "<p>generated %s #%d</p>", time.Now().Format(time.RFC3339Nano), c)
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/p?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckSQLi_NoFalsePositiveOnReflectedInput(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		_, _ = w.Write([]byte("<p>You searched for: " + html.EscapeString(id) + "</p><pre>" + id + "</pre>"))
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/s?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckSQLi_UsesGetOnly(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	})
	_, err := CheckSQLi(context.Background(), eng, base+"/p?id=1", "id", "")
	require.NoError(t, err)
	require.NotEmpty(t, methods)
	for _, m := range methods {
		assert.Equal(t, "GET", m)
	}
}

func TestCheckSQLi_PropagatesEngineError(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"127.0.0.1"}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 100)
	f, err := CheckSQLi(context.Background(), eng, "http://example.com/p?id=1", "id", "")
	require.Error(t, err)
	assert.ErrorIs(t, err, httpengine.ErrBlocked)
	assert.Nil(t, f)
}

func TestCheckSQLi_NoFindingWhenBaselineAlreadyHasErrorText(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Docs: a typical message is 'You have an error in your SQL syntax'"))
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/docs?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckSQLi_NoFalsePositiveOnThrottle(t *testing.T) {
	// Keyed on the PAYLOAD VALUE, not a request index: the AND-false probe is
	// throttled (503), so the FALSE!=baseline differential must not be trusted and
	// no finding may fire.
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("id")
		if strings.Contains(v, "1'='2") || strings.Contains(v, "1=2") {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("busy"))
			return
		}
		_, _ = w.Write([]byte("static page"))
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/p?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckSQLi_NoFalsePositiveOnContentShift(t *testing.T) {
	// Keyed on the payload value: once an AND-true probe has been seen the page
	// changes for good (a redeploy mid-run), so the post-run baseline re-fetch no
	// longer matches and the differential is discarded.
	var mu sync.Mutex
	shifted := false
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("id")
		mu.Lock()
		if strings.Contains(v, "1'='1") || strings.Contains(v, "1=1") {
			shifted = true
		}
		changed := shifted
		mu.Unlock()
		if changed {
			_, _ = w.Write([]byte("redeployed page"))
			return
		}
		_, _ = w.Write([]byte("original page"))
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/p?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckSQLi_PreservesExistingEvidenceNote(t *testing.T) {
	assert.Equal(t, "a; b", appendNote("a", "b"))
	assert.Equal(t, "b", appendNote("", "b"))
}

func TestSQLErrorSignature_BareSQLSyntaxIgnored(t *testing.T) {
	assert.Empty(t, sqlErrorSignature("Learn SQL syntax in our tutorial"))
	assert.NotEmpty(t, sqlErrorSignature("You have an error in your SQL syntax"))
}
