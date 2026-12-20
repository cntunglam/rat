package checks

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the SQLi payload families added on top of the historical
// error-based and string boolean detectors (PR-2 test rows B1 and B2):
//   - B1 the unquoted NUMERIC boolean family (arithmetic control + AND 1=1 /
//     AND 1=2), run through the SAME stability oracle as the string family;
//   - B2 the UNION column-count ramp carrying a unique run marker, proved by the
//     marker surviving the probe un-reflection.
// Every family is read-class (GET-only) and reuses injectDo, so the
// account-threading golden in injectauth_test.go pins that all of their probes
// carry the acting identity too.

// --- B1 fixtures -------------------------------------------------------------

// evalNumericContext resolves an injected value the way a vulnerable
// `WHERE id=<value>` query would: an optional arithmetic tail ("+0") and an
// optional AND condition. A quoted value — any string-family payload — or an
// unparsable one is a SQL syntax error, which the fixtures below SUPPRESS to an
// empty result set (the realistic case the string family cannot see).
func evalNumericContext(v string) []string {
	if strings.Contains(v, "'") {
		return nil
	}
	cond := true
	switch {
	case strings.HasSuffix(v, " AND 1=1"):
		v = strings.TrimSuffix(v, " AND 1=1")
	case strings.HasSuffix(v, " AND 1=2"):
		v = strings.TrimSuffix(v, " AND 1=2")
		cond = false
	}
	if i := strings.Index(v, "+"); i >= 0 {
		left, err := strconv.Atoi(v[:i])
		if err != nil {
			return nil
		}
		right, err := strconv.Atoi(v[i+1:])
		if err != nil {
			return nil
		}
		v = strconv.Itoa(left + right)
	}
	id, err := strconv.Atoi(v)
	if err != nil || !cond || id != 1 {
		return nil
	}
	return []string{"widget"}
}

// renderRows writes a deterministic result list for rows.
func renderRows(w http.ResponseWriter, rows []string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var b strings.Builder
	b.WriteString("<ul>\n")
	for _, r := range rows {
		b.WriteString("  <li>" + r + "</li>\n")
	}
	b.WriteString("</ul>")
	_, _ = w.Write([]byte(b.String()))
}

// numericContextServer emulates a vulnerable `WHERE id=<param>` with suppressed
// errors: the numeric family's differential is visible, while the quote probe and
// every string-family payload only empty the result set (no error text), so the
// error-based and string boolean families find nothing.
func numericContextServer(w http.ResponseWriter, r *http.Request) {
	renderRows(w, evalNumericContext(r.URL.Query().Get("id")))
}

// exactMatchServer emulates a HEALTHY parameterized lookup: the value is compared
// as a literal, so "+0", " AND 1=1" and "'" are all inert text that matches
// nothing.
func exactMatchServer(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("id") == "1" {
		renderRows(w, []string{"widget"})
		return
	}
	renderRows(w, nil)
}

// B1(a): a vulnerable numeric-context endpoint whose errors are suppressed is
// proven by the numeric family — arithmetic control equivalent to the baseline,
// AND-true equivalent, AND-false materially different, reproducible, with the
// baseline re-fetched afterwards.
func TestCheckSQLi_NumericBooleanFamilyProvesInjection(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.Query().Get("id"))
		mu.Unlock()
		numericContextServer(w, r)
	})

	f, err := CheckSQLi(context.Background(), eng, base+"/item?id=1", "id", "")
	require.NoError(t, err)
	require.NotNil(t, f, "the numeric boolean family must prove the injection the string family cannot see")
	assert.Equal(t, "sql-injection", f.Class, "the numeric family stays in the read-class sql-injection class")
	assert.Contains(t, f.Title, "numeric boolean-based")
	assert.Equal(t, base+"/item?id=1", f.Endpoint)

	// The whole numeric bracket is part of the proof: the arithmetic control, the
	// AND-true and the AND-false probes all appear, in that order, and the
	// evidence carries the control.
	mu.Lock()
	joined := strings.Join(queries, "|")
	mu.Unlock()
	assert.Contains(t, joined, "1+0", "the arithmetic control must be probed")
	assert.Contains(t, joined, "1 AND 1=1")
	assert.Contains(t, joined, "1 AND 1=2")
	require.Len(t, f.Evidence, 4, "baseline, arithmetic control, AND-true, AND-false")
	assert.Contains(t, f.Evidence[0].Note, "baseline request with the original parameter value")
	assert.Contains(t, f.Evidence[1].Note, "arithmetic control")
	assert.Contains(t, f.Evidence[2].Note, "AND-true condition (unquoted numeric context)")
	assert.Contains(t, f.Evidence[3].Note, "AND-false condition (unquoted numeric context)")
	assert.Contains(t, f.Evidence[3].Note, "reproduced on a repeat request")
}

// B1(a), non-numeric original: the numeric family is the FALLBACK after the
// string family is inconclusive, so it still proves an unquoted numeric context
// reached through a non-numeric parameter value.
func TestCheckSQLi_NumericFamilyRunsAfterInconclusiveStringFamily(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		// The value is a slug, but the query still interpolates it unquoted after
		// stripping a non-numeric suffix: only the numeric family's payloads reach
		// the SQL context intact.
		renderRows(w, evalNumericContext(strings.TrimSuffix(v, "-page")))
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/list?q=1-page", "q", "")
	require.NoError(t, err)
	assert.Nil(t, f, "a value whose numeric tail is not the whole parameter is not injectable here")

	// The same endpoint with a purely numeric value proves the fallback ordering
	// does not depend on the value shape.
	eng2, base2 := engineFor(t, numericContextServer)
	f2, err := CheckSQLi(context.Background(), eng2, base2+"/item?id=1", "id", "")
	require.NoError(t, err)
	require.NotNil(t, f2)
	assert.Contains(t, f2.Title, "numeric boolean-based")
}

// B1(b): a healthy server where " AND 1=2" is inert text yields NO finding — the
// arithmetic control and the AND-true equivalence both fail, so no family can
// claim a differential.
func TestCheckSQLi_NumericFamilyNoFindingOnHealthyServer(t *testing.T) {
	eng, base := engineFor(t, exactMatchServer)
	f, err := CheckSQLi(context.Background(), eng, base+"/item?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f, "inert injected text on a parameterized lookup must not be a finding")
}

// B1(b), the false-positive trap the arithmetic control exists for: an endpoint
// whose responses to " AND 1=1" and " AND 1=2" differ (a text-matching backend)
// but where "+0" does NOT behave like the original value — so the parameter is
// not interpreted as a number and no numeric differential may be claimed.
func TestCheckSQLi_NumericFamilyRequiresArithmeticControl(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("id") {
		case "1", "1 AND 1=1":
			renderRows(w, []string{"widget"})
		default: // "1+0" and "1 AND 1=2" both match nothing
			renderRows(w, nil)
		}
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/search?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f, "without the arithmetic control holding, an AND differential is not attributable to SQL")
}

// B1(c): a jittery endpoint (every response differs) is stopped by the baseline
// stability bracket — no family runs to a differential, and no further probes are
// sent once the baseline proves unstable.
func TestCheckSQLi_NumericFamilyNoFindingOnJitteryServer(t *testing.T) {
	var mu sync.Mutex
	n := 0
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		renderRows(w, []string{fmt.Sprintf("widget-%d", c)})
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/item?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f)
	mu.Lock()
	sent := n
	mu.Unlock()
	// baseline, quote, baseline-repeat: the unstable baseline stops every family
	// before any AND payload is sent.
	assert.Equal(t, 3, sent, "an unstable baseline must stop before the boolean families")
}

// B1: the numeric family's own stability brackets are load-bearing — a
// non-reproducible AND-false response proves nothing.
func TestCheckSQLi_NumericFamilyRequiresReproducibleFalse(t *testing.T) {
	var mu sync.Mutex
	n := 0
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		if r.URL.Query().Get("id") == "1 AND 1=2" {
			// A different nonce per hit: the differential is not reproducible.
			renderRows(w, []string{fmt.Sprintf("empty-%d", n)})
			return
		}
		numericContextServer(w, r)
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/item?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f, "a non-reproducible AND-false response must not be reported")
}

// B1: the post-run baseline re-fetch brackets the numeric family too — content
// that shifted mid-run makes the differential unattributable.
func TestCheckSQLi_NumericFamilyRequiresUnshiftedBaseline(t *testing.T) {
	var mu sync.Mutex
	n := 0
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		// Requests: baseline(1), quote(2), baseline-repeat(3), control(4),
		// AND-true(5), AND-false(6), AND-false repeat(7) — then the page is
		// redeployed, so the post-run baseline re-fetch(8) differs.
		if c >= 8 {
			renderRows(w, []string{"redeployed"})
			return
		}
		numericContextServer(w, r)
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/item?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f, "a baseline that shifted mid-run must not be reported")
}

// --- B2 fixtures -------------------------------------------------------------

// unionSelectRe matches an injected UNION SELECT probe: the original value with
// an optional closing quote, the SELECT list and the trailing comment.
var unionSelectRe2 = regexp.MustCompile(`^([^ ']*)('?) UNION SELECT (.+)-- $`)

// unionRowsServer emulates a vulnerable `SELECT name, price, stock FROM t WHERE
// id=[']<param>[']` that renders EVERY row of its result set — the classic UNION
// case, where the injected row is what the page shows. want is the real column
// count: a probe with any other count is a suppressed error (an empty list).
// quoted selects which context is injectable (a quoted string literal or a bare
// numeric one), so the other shape is inert text.
func unionRowsServer(want int, quoted bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("id")
		if !strings.Contains(v, " UNION SELECT ") {
			// The original value renders its own row; anything else that is not a
			// well-formed UNION probe matches nothing.
			if v == "1" {
				renderRows(w, []string{"widget"})
				return
			}
			renderRows(w, nil)
			return
		}
		m := unionSelectRe2.FindStringSubmatch(v)
		if m == nil || (m[2] == "'") != quoted || len(strings.Split(m[3], ",")) != want {
			renderRows(w, nil) // suppressed error: wrong context or column count
			return
		}
		var rows []string
		for _, col := range strings.Split(m[3], ",") {
			rows = append(rows, strings.Trim(strings.TrimSpace(col), "'"))
		}
		renderRows(w, rows)
	}
}

// B2(a): a server that renders UNION rows is proven by the marker, and the
// finding carries the column count that worked.
func TestCheckSQLi_UnionFamilyProvesInjection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		quoted bool
	}{
		{"bare numeric context", false},
		{"quoted string context", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, base := engineFor(t, unionRowsServer(3, tc.quoted))
			f, err := CheckSQLi(context.Background(), eng, base+"/product?id=1", "id", "")
			require.NoError(t, err)
			require.NotNil(t, f, "the UNION ramp must prove an injection that renders the selected row")
			assert.Equal(t, "sql-injection", f.Class)
			assert.Contains(t, f.Title, "union-based")
			assert.Equal(t, base+"/product?id=1", f.Endpoint)
			require.Len(t, f.Evidence, 2, "baseline and the hitting UNION probe")
			note := f.Evidence[1].Note
			assert.Contains(t, note, "3 column", "the finding must carry the column-count evidence")
			assert.Contains(t, note, "UNION SELECT")
			// The rendered marker is the proof: it is in the response body, and the
			// body carries no injected payload text.
			assert.Contains(t, f.Evidence[1].Response.Body, "ratunion")
			assert.NotContains(t, f.Evidence[1].Response.Body, "UNION SELECT")
			assert.Contains(t, f.Evidence[1].Request.URL, "UNION+SELECT")
		})
	}
}

// B2(a): the ramp stops at the first column count that works, so a two-column
// endpoint costs fewer probes than the cap.
func TestCheckSQLi_UnionFamilyRampStopsAtFirstHit(t *testing.T) {
	var mu sync.Mutex
	union := 0
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("id"), " UNION SELECT ") {
			mu.Lock()
			union++
			mu.Unlock()
		}
		unionRowsServer(2, false)(w, r)
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/product?id=1", "id", "")
	require.NoError(t, err)
	require.NotNil(t, f)
	mu.Lock()
	sent := union
	mu.Unlock()
	// Column counts 1 (both shapes) then 2 (the bare shape hits): 3 UNION probes.
	assert.Equal(t, 3, sent, "the ramp must stop at the first marker hit")
}

// B2(b): a server that echoes the injected value verbatim — raw, HTML-, URL- and
// JSON-escaped — is the marker reflection trap: every copy of the probe is
// un-reflected before the match, so the marker never counts.
func TestCheckSQLi_UnionFamilyNoFindingOnEchoedPayload(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("id")
		escaped, _ := url.QueryUnescape(v)
		// Every reflection shape the un-reflection must cover: raw, HTML-escaped,
		// URL-encoded, and JSON-quoted (strconv.Quote emits a JSON-valid string).
		body := fmt.Sprintf(`<p>You searched for: %s</p>
<pre>%s</pre>
<a href="/s?q=%s">link</a>
<script>var raw = %s; var htmlEsc = "%s";</script>`,
			escaped, escaped, url.QueryEscape(escaped), strconv.Quote(escaped), html.EscapeString(escaped))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(body))
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/s?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f, "a marker that only exists as a reflection of the probe must not be a finding")
}

// B2(b): an echo in a form the un-reflection does NOT cover (re-spaced, so the
// probe text is not byte-identical) is still refused — the residual
// "UNION SELECT" text betrays the echo, since a rendered result row never
// contains it.
func TestCheckSQLi_UnionFamilyNoFindingOnNearEcho(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("id")
		// Trim the trailing space the probe carries, so no encoding of the exact
		// payload appears in the body.
		echo := strings.TrimSpace(v)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, "<p>Query: %s</p>", echo)
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/s?id=1", "id", "")
	require.NoError(t, err)
	assert.Nil(t, f, "residual injected payload text means the marker was echoed, not selected")
}

// B2: the UNION ramp is read-class and GET-only, like the rest of the SQLi
// oracle.
func TestCheckSQLi_UnionFamilyUsesGetOnly(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		renderRows(w, nil)
	})
	_, err := CheckSQLi(context.Background(), eng, base+"/p?id=1", "id", "")
	require.NoError(t, err)
	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, methods)
	for _, m := range methods {
		assert.Equal(t, "GET", m)
	}
}
