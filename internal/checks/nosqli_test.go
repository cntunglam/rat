package checks

import (
	"context"
	"fmt"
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
	f, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "id", "")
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
	f, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "id", "")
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
			f, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "id", "")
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
	f, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "id", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class)
	assert.Empty(t, f.Evidence)
}

// TestNoSQLi_RequiresParam: an empty param is a usage error.
func TestNoSQLi_RequiresParam(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {})
	_, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "", "")
	require.Error(t, err)
}

// TestNoSQLi_PropagatesEngineError: a blocked (out-of-scope) target is an engine
// error, surfaced to the caller.
func TestNoSQLi_PropagatesEngineError(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"127.0.0.1"}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 100)
	f, err := CheckNoSQLi(context.Background(), eng, "http://example.com/users?id=1", "id", "")
	require.Error(t, err)
	assert.ErrorIs(t, err, httpengine.ErrBlocked)
	assert.Equal(t, "", f.Class)
}

// TestNoSQLi_BracketedKeysIgnoredNoFinding: a healthy backend that does NOT
// parse bracketed keys sees every bracketed probe — $eq control and $ne alike —
// as "parameter absent". A listing endpoint legitimately answers a missing
// filter param with a different, stable body, so the oracle must attribute a
// differential to operator parsing: the inconclusive control suppresses the
// family instead of reporting a param-removal differential.
func TestNoSQLi_BracketedKeysIgnoredNoFinding(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if v := r.URL.Query().Get("id"); v != "" {
			_, _ = w.Write([]byte("<ul><li>alice</li></ul>")) // filtered results
			return
		}
		// Every bracketed key (id[$eq], id[$ne]) is unknown to this backend: the
		// parameter is effectively absent and the full list is shown.
		_, _ = w.Write([]byte("<p>showing all 3 results</p>"))
	})
	f, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "id", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "a param-removal differential must not be a finding")
	assert.Empty(t, f.Evidence)
}

// TestNoSQLi_QsMongoOperatorSemanticsStillFinds models a real Express (qs) +
// Mongo stack: qs decodes every bracketed key id[<op>]=v into the operator
// object {id: {<op>: v}}; Mongo honors $eq/$ne as operators and treats an
// unknown key (id[foo]) as an exact subdocument match, which matches no
// string-valued record. The baseline id=1 matches a record, so $eq=1 returns
// the baseline body, $ne=1 returns the other records, and an inert bracketed
// key returns the empty list — the shape on which a non-operator control key
// would abort a genuine bypass. The $ne injection must still be reported.
func TestNoSQLi_QsMongoOperatorSemanticsStillFinds(t *testing.T) {
	users := []struct{ id, name string }{{"1", "alice"}, {"2", "bob"}, {"3", "carol"}}
	render := func(names ...string) []byte {
		var b strings.Builder
		b.WriteString("<ul>")
		for _, n := range names {
			b.WriteString("<li>" + n + "</li>")
		}
		b.WriteString("</ul>")
		return []byte(b.String())
	}
	var sawEq bool
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if v := q.Get("id"); v != "" {
			for _, u := range users {
				if u.id == v {
					_, _ = w.Write(render(u.name))
					return
				}
			}
			_, _ = w.Write(render())
			return
		}
		for k, vs := range q {
			op, bracketed := strings.CutPrefix(k, "id[")
			if !bracketed {
				continue
			}
			v := vs[0]
			switch strings.TrimSuffix(op, "]") {
			case "$eq": // operator Mongo honors: the baseline record set
				sawEq = true
				for _, u := range users {
					if u.id == v {
						_, _ = w.Write(render(u.name))
						return
					}
				}
				_, _ = w.Write(render())
				return
			case "$ne": // operator Mongo honors: every other record
				var names []string
				for _, u := range users {
					if u.id != v {
						names = append(names, u.name)
					}
				}
				_, _ = w.Write(render(names...))
				return
			default: // unknown key: exact subdocument match, matches nothing
				_, _ = w.Write(render())
				return
			}
		}
		_, _ = w.Write(render()) // no id at all
	})
	f, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "id", "")
	require.NoError(t, err)
	assert.Equal(t, "nosql-injection", f.Class,
		"a genuine $ne bypass under qs+Mongo semantics must be reported when the baseline id matches a record")
	assert.False(t, f.Unverified)
	assert.True(t, sawEq, "the $eq operator control must be sent")
}

// TestNoSQLi_ControlProbeRequestBudget: the detector sends exactly six requests
// on the hit path — baseline ×2, the $eq control, the $ne probe ×2 and the
// baseline re-fetch — and aborts after exactly three (baseline ×2, control)
// when the control is inconclusive.
func TestNoSQLi_ControlProbeRequestBudget(t *testing.T) {
	t.Run("hit path costs exactly six", func(t *testing.T) {
		var mu sync.Mutex
		n := 0
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			n++
			mu.Unlock()
			q := r.URL.Query()
			if v := q.Get("id"); v == "1" {
				_, _ = w.Write([]byte("<ul><li>alice</li></ul>"))
				return
			}
			if _, ok := q["id[$eq]"]; ok { // Mongo honors $eq: the baseline record
				_, _ = w.Write([]byte("<ul><li>alice</li></ul>"))
				return
			}
			if _, ok := q["id[$ne]"]; ok { // Mongo honors $ne: every other record
				_, _ = w.Write([]byte("<ul><li>bob</li><li>carol</li></ul>"))
				return
			}
			_, _ = w.Write([]byte("<ul></ul>")) // unknown bracketed key: subdocument match, empty
		})
		f, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "id", "")
		require.NoError(t, err)
		require.Equal(t, "nosql-injection", f.Class)
		mu.Lock()
		got := n
		mu.Unlock()
		assert.Equalf(t, 6, got, "baseline x2, $eq control, $ne probe x2, baseline re-fetch; got %d", got)
	})
	t.Run("inconclusive control aborts after three", func(t *testing.T) {
		var mu sync.Mutex
		n := 0
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			n++
			mu.Unlock()
			if r.URL.Query().Get("id") != "" {
				_, _ = w.Write([]byte("<ul><li>alice</li></ul>"))
				return
			}
			_, _ = w.Write([]byte("<p>showing all results</p>"))
		})
		f, err := CheckNoSQLi(context.Background(), eng, base+"/users?id=1", "id", "")
		require.NoError(t, err)
		assert.Equal(t, "", f.Class)
		mu.Lock()
		got := n
		mu.Unlock()
		assert.Equalf(t, 3, got, "baseline x2 then the inconclusive control; got %d", got)
	})
}
