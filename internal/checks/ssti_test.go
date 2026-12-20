package checks

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sstiExpr matches the two canary delimiters CheckSSTI injects (${a*b} and
// {{a*b}}) and captures the two integer factors, so a test server can emulate a
// template engine that evaluates the multiplication.
var sstiExpr = regexp.MustCompile(`\$\{(\d+)\*(\d+)\}|\{\{(\d+)\*(\d+)\}\}`)

// TestSSTI_EvaluatesExpression: a server that evaluates the injected template
// expression (returning the PRODUCT, not the literal) is flagged.
func TestSSTI_EvaluatesExpression(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if m := sstiExpr.FindStringSubmatch(name); m != nil {
			a, _ := strconv.Atoi(firstNonEmpty(m[1], m[3]))
			b, _ := strconv.Atoi(firstNonEmpty(m[2], m[4]))
			// Evaluate server-side and emit ONLY the product (no echo of the literal).
			_, _ = fmt.Fprintf(w, "<p>Hello %d</p>", a*b)
			return
		}
		_, _ = fmt.Fprintf(w, "<p>Hello %s</p>", name)
	})
	f, err := CheckSSTI(context.Background(), eng, base+"/greet?name=x", "name", "")
	require.NoError(t, err)
	assert.Equal(t, "ssti", f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.Equal(t, base+"/greet?name=x", f.Endpoint)
	assert.False(t, f.Unverified)
	assert.NotEmpty(t, f.Consequence)
	assert.NotEmpty(t, f.Remediation)
	require.NotEmpty(t, f.Evidence)
}

// TestSSTI_ReflectedPayloadNoFinding: a server that merely echoes the literal
// payload back (including the raw ${a*b}/{{a*b}} text and its digits) does NOT
// evaluate it, so it must not be flagged.
func TestSSTI_ReflectedPayloadNoFinding(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		// Pure reflection of the literal input — no evaluation.
		_, _ = fmt.Fprintf(w, "<p>You searched for: %s</p>", name)
	})
	f, err := CheckSSTI(context.Background(), eng, base+"/s?name=x", "name", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "a reflected echo of the payload must not be a finding")
	assert.Empty(t, f.Evidence)
}

// TestSSTI_NoFindingOnStaticPage: a static page that ignores the parameter
// yields no finding.
func TestSSTI_NoFindingOnStaticPage(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("static page"))
	})
	f, err := CheckSSTI(context.Background(), eng, base+"/p?id=1", "id", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class)
}

// TestSSTI_UsesGetOnly: every probe is a GET (non-destructive).
func TestSSTI_UsesGetOnly(t *testing.T) {
	var methods []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		_, _ = w.Write([]byte("ok"))
	})
	_, err := CheckSSTI(context.Background(), eng, base+"/p?id=1", "id", "")
	require.NoError(t, err)
	require.NotEmpty(t, methods)
	for _, m := range methods {
		assert.Equal(t, "GET", m)
	}
}

// TestSSTI_RequiresParam: an empty param is a usage error.
func TestSSTI_RequiresParam(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {})
	_, err := CheckSSTI(context.Background(), eng, base+"/p?id=1", "", "")
	require.Error(t, err)
}

// TestSSTI_PropagatesEngineError: a blocked (out-of-scope) target is an engine
// error, surfaced to the caller.
func TestSSTI_PropagatesEngineError(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"127.0.0.1"}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 100)
	f, err := CheckSSTI(context.Background(), eng, "http://example.com/p?id=1", "id", "")
	require.Error(t, err)
	assert.ErrorIs(t, err, httpengine.ErrBlocked)
	assert.Equal(t, "", f.Class)
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
