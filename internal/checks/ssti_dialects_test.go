package checks

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the SSTI dialect families (PR-2 test row B5): each template
// dialect's canary is evaluated by a server that speaks only that dialect, and
// the SAME arithmetic oracle proves it (the expected output appears, is absent
// from the baseline, and the literal expression is not reflected). A server that
// merely echoes the payload proves nothing.

// sstiDialectCase is one dialect: the anchored pattern that recognises its
// payload, the output an evaluating engine produces, and the dialect name the
// finding's evidence must carry.
type sstiDialectCase struct {
	name    string
	pattern string // anchored regexp over the injected parameter value
	want    string // a substring of the evidence note naming the dialect
}

var sstiDialectCases = []sstiDialectCase{
	{"dollar-braces", `^\$\{(\d+)\*(\d+)\}$`, "${…}"},
	{"double-braces", `^\{\{(\d+)\*(\d+)\}\}$`, "{{…}}"},
	{"erb-expression", `^<%= (\d+)\*(\d+) %>$`, "ERB <%= … %>"},
	{"erb-interpolation", `^#\{(\d+)\*(\d+)\}$`, "ERB/Ruby interpolation"},
	{"smarty", `^\{(\d+)\*(\d+)\}$`, "Smarty"},
	{"thymeleaf-selection", `^\*\{(\d+)\*(\d+)\}$`, "Thymeleaf/Pebble selection"},
	{"jinja-string-mult", `^\{\{7\*'7'\}\}$`, "Jinja2 string multiplication"},
}

// dialectServer evaluates ONLY the given dialect's payload (an anchored match on
// the whole parameter value, so a sibling dialect's canary never fires it) and
// echoes everything else.
func dialectServer(tc sstiDialectCase) http.HandlerFunc {
	re := regexp.MustCompile(tc.pattern)
	return func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("name")
		if m := re.FindStringSubmatch(v); m != nil {
			if tc.name == "jinja-string-mult" {
				_, _ = w.Write([]byte("<p>7777777</p>"))
				return
			}
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			_, _ = fmt.Fprintf(w, "<p>%d</p>", a*b)
			return
		}
		_, _ = fmt.Fprintf(w, "<p>Hello %s</p>", v)
	}
}

// B5: every dialect that evaluates its canary is proven, and the finding's
// evidence names the dialect.
func TestSSTI_ProvesEachDialect(t *testing.T) {
	for _, tc := range sstiDialectCases {
		t.Run(tc.name, func(t *testing.T) {
			eng, base := engineFor(t, dialectServer(tc))
			f, err := CheckSSTI(context.Background(), eng, base+"/greet?name=x", "name", "")
			require.NoError(t, err)
			assert.Equal(t, "ssti", f.Class)
			assert.Equal(t, "high", f.Severity)
			assert.Equal(t, base+"/greet?name=x", f.Endpoint)
			assert.False(t, f.Unverified)
			require.Len(t, f.Evidence, 1)
			note := f.Evidence[0].Note
			assert.Contains(t, note, tc.want, "the evidence must name the dialect that fired")
			assert.Contains(t, note, "was evaluated server-side")
			if tc.name == "jinja-string-mult" {
				assert.Contains(t, note, "7777777")
				assert.Contains(t, f.Evidence[0].Request.URL, "%7B%7B7%2A%277%27%7D%7D")
			} else {
				assert.Contains(t, note, "to ", "the note carries the evaluated output")
			}
		})
	}
}

// B5 (control): a server that echoes every canary evaluates nothing, so no
// dialect is reported — and all of them were probed.
func TestSSTI_NoFindingWhenDialectsAreOnlyEchoed(t *testing.T) {
	var mu sync.Mutex
	var values []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("name")
		mu.Lock()
		values = append(values, v)
		mu.Unlock()
		// Pure reflection, in both a text and an HTML-escaped copy.
		_, _ = fmt.Fprintf(w, "<p>You searched for: %s</p><pre>%s</pre>", v, v)
	})
	f, err := CheckSSTI(context.Background(), eng, base+"/s?name=x", "name", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "an echoed canary is not an evaluation")
	assert.Empty(t, f.Evidence)
	mu.Lock()
	defer mu.Unlock()
	assert.Len(t, values, 8, "the baseline plus one probe per dialect")
	assert.Equal(t, "x", values[0])
	for _, want := range []string{"${", "{{", "<%= ", "#{", "*", "{{7*'7'}}"} {
		var found bool
		for _, v := range values[1:] {
			if strings.Contains(v, want) {
				found = true
				break
			}
		}
		assert.True(t, found, "the %q dialect canary must be probed", want)
	}
}

// The arithmetic oracle is unchanged for the new dialects: an engine that both
// evaluates AND reflects the literal is not proof (the digits could be the echo),
// and an expected output that already appears in the baseline cannot be
// attributed to the injection.
func TestSSTI_DialectsKeepTheArithmeticOracleDiscipline(t *testing.T) {
	t.Run("evaluated but also reflected", func(t *testing.T) {
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			v := r.URL.Query().Get("name")
			if v == "{{7*'7'}}" {
				// The product AND the literal: indistinguishable from an echo.
				_, _ = w.Write([]byte("<p>7777777 (from {{7*'7'}})</p>"))
				return
			}
			_, _ = fmt.Fprintf(w, "<p>Hello %s</p>", v)
		})
		f, err := CheckSSTI(context.Background(), eng, base+"/greet?name=x", "name", "")
		require.NoError(t, err)
		assert.Equal(t, "", f.Class)
	})

	t.Run("expected output already in the baseline", func(t *testing.T) {
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			v := r.URL.Query().Get("name")
			// The page naturally contains the discriminator's output, so a hit
			// could not be attributed to the injection.
			if v == "{{7*'7'}}" {
				_, _ = w.Write([]byte("<p>call 7777777 now</p>"))
				return
			}
			_, _ = w.Write([]byte("<p>call 7777777 now</p>"))
		})
		f, err := CheckSSTI(context.Background(), eng, base+"/greet?name=x", "name", "")
		require.NoError(t, err)
		assert.Equal(t, "", f.Class)
	})

	t.Run("static page probes every dialect", func(t *testing.T) {
		var mu sync.Mutex
		n := 0
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			n++
			mu.Unlock()
			_, _ = w.Write([]byte("<p>static</p>"))
		})
		f, err := CheckSSTI(context.Background(), eng, base+"/greet?name=x", "name", "")
		require.NoError(t, err)
		assert.Equal(t, "", f.Class)
		assert.Equal(t, 8, n, "one baseline plus one probe per dialect")
	})
}
