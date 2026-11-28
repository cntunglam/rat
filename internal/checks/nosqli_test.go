package checks

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNoSQLi_OperatorBypassDiffers: a server that parses the Mongo-style
// operator query key (id[$ne]=1 -> {id: {$ne: 1}}) and, treating it as a
// bypassed filter, returns a materially different (and stable) body is flagged.
func TestNoSQLi_OperatorBypassDiffers(t *testing.T) {
	var methods []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		if _, bypassed := r.URL.Query()["id[$ne]"]; bypassed {
			// The operator object matched "everything not equal to 1": a leaked list.
			_, _ = w.Write([]byte("<ul><li>alice</li><li>bob</li><li>carol</li></ul>"))
			return
		}
		_, _ = w.Write([]byte("<ul><li>alice</li></ul>"))
	})
	f, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "id")
	require.NoError(t, err)
	assert.Equal(t, "nosql-injection", f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.Equal(t, base+"/users?id=1", f.Endpoint)
	assert.False(t, f.Unverified)
	assert.NotEmpty(t, f.Consequence)
	assert.NotEmpty(t, f.Remediation)
	require.NotEmpty(t, f.Evidence)
	require.NotEmpty(t, methods)
	for _, m := range methods {
		assert.Equal(t, "GET", m, "every probe must be a GET")
	}
}

// TestNoSQLi_StableNoDiffNoFinding: the operator produces no body change — only
// a status change (200 -> 400). A status-only change is NOT a hit.
func TestNoSQLi_StableNoDiffNoFinding(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		// Identical body in every case; only the status differs when the operator
		// object is seen (e.g. the framework rejects the unexpected shape).
		if _, operator := r.URL.Query()["id[$ne]"]; operator {
			w.WriteHeader(http.StatusBadRequest)
		}
		_, _ = w.Write([]byte("<ul><li>alice</li></ul>"))
	})
	f, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "id")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "a status-only change must not be a finding")
	assert.Empty(t, f.Evidence)
}

// TestNoSQLi_Non2xxErrorBodyNoFinding: a framework that rejects the operator
// shape with a NON-2xx status (400, then 500) and a different BUT STABLE error
// body must not be flagged — a probe response that is not 2xx is never a hit,
// even though its body differs from the 2xx baseline and reproduces on repeat.
func TestNoSQLi_Non2xxErrorBodyNoFinding(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusInternalServerError} {
		status := status
		t.Run(fmt.Sprintf("status-%d", status), func(t *testing.T) {
			eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
				if _, operator := r.URL.Query()["id[$ne]"]; operator {
					// Stable, materially-different error page — but a non-2xx status.
					w.WriteHeader(status)
					_, _ = w.Write([]byte("<h1>Error</h1><p>unexpected object for parameter id</p>"))
					return
				}
				_, _ = w.Write([]byte("<ul><li>alice</li></ul>"))
			})
			f, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "id")
			require.NoError(t, err)
			assert.Equal(t, "", f.Class, "a non-2xx error body must not be a finding")
			assert.Empty(t, f.Evidence)
		})
	}
}

// TestNoSQLi_NoisyNoFinding: a baseline that differs across repeats (timestamp)
// is unstable, so no differential is attributable to the operator.
func TestNoSQLi_NoisyNoFinding(t *testing.T) {
	var mu sync.Mutex
	n := 0
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		_, _ = fmt.Fprintf(w, "<p>generated %s #%d</p>", time.Now().Format(time.RFC3339Nano), c)
	})
	f, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "id")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class)
	assert.Empty(t, f.Evidence)
}

// TestNoSQLi_RequiresParam: an empty param is a usage error.
func TestNoSQLi_RequiresParam(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {})
	_, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "")
	require.Error(t, err)
}

// TestNoSQLi_PropagatesEngineError: a blocked (out-of-scope) target is an engine
// error, surfaced to the caller.
func TestNoSQLi_PropagatesEngineError(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"127.0.0.1"}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 100)
	f, err := CheckNoSQLi(context.Background(), eng, "http://example.com/users?id=1", "id")
	require.Error(t, err)
	assert.ErrorIs(t, err, httpengine.ErrBlocked)
	assert.Equal(t, "", f.Class)
}
