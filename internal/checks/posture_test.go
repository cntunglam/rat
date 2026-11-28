package checks

import (
	"context"
	"net/http"
	"testing"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/plan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func classesOf(fs []finding.Finding) map[string]finding.Finding {
	m := map[string]finding.Finding{}
	for _, f := range fs {
		m[f.Class] = f
	}
	return m
}

func TestPostureProposedItem_NonMutatingProposed(t *testing.T) {
	it, ok := PostureProposedItem("security-headers", "http://x.test")
	require.True(t, ok)
	assert.False(t, it.Mutating)
	assert.Equal(t, plan.StatusProposed, it.Status)
	assert.Equal(t, "security-headers", it.Class)
	assert.Equal(t, "security-headers", it.CheckID)
	assert.Equal(t, "http://x.test", it.Target)
	assert.NotEmpty(t, it.ID)

	_, ok = PostureProposedItem("nope", "http://x.test")
	assert.False(t, ok)
}

func TestPostureCheckIDs_SortedAndContainsSecurityHeaders(t *testing.T) {
	ids := PostureCheckIDs()
	assert.Contains(t, ids, "security-headers")
	for i := 1; i < len(ids); i++ {
		assert.Less(t, ids[i-1], ids[i])
	}
}

func TestIsHTTPS(t *testing.T) {
	assert.True(t, isHTTPS("https://a.test/x"))
	assert.True(t, isHTTPS("HTTPS://a.test"))
	assert.False(t, isHTTPS("http://a.test"))
	assert.False(t, isHTTPS("a.test"))
}

func TestSecurityHeaders_FlagsMissing(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})
	fs, err := PostureRegistry["security-headers"].Run(context.Background(), eng, base+"/some/path?q=1", "")
	require.NoError(t, err)
	got := classesOf(fs)
	for _, c := range []string{"missing-csp", "missing-x-content-type-options", "missing-referrer-policy", "missing-x-frame-options", "missing-permissions-policy"} {
		f, ok := got[c]
		require.True(t, ok, c)
		assert.False(t, f.Unverified)
		assert.False(t, f.Active)
		assert.Equal(t, base, f.Endpoint)
		assert.NotEmpty(t, f.Evidence)
		assert.NotEmpty(t, f.Title)
		assert.NotEmpty(t, f.Consequence)
		assert.NotEmpty(t, f.Remediation)
		assert.NotEmpty(t, f.Severity)
	}
	assert.Equal(t, "medium", got["missing-csp"].Severity)
	assert.Equal(t, "low", got["missing-referrer-policy"].Severity)
	_, hsts := got["missing-hsts"]
	assert.False(t, hsts, "http target must not get HSTS finding")
}

func TestSecurityHeaders_WeakNosniff(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "sniff")
		w.WriteHeader(200)
	})
	fs, err := PostureRegistry["security-headers"].Run(context.Background(), eng, base, "")
	require.NoError(t, err)
	assert.Contains(t, classesOf(fs), "missing-x-content-type-options")
}

func TestSecurityHeaders_PresentHeadersNoFinding(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("content-security-policy", "default-src 'self'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "NoSniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=()")
		w.WriteHeader(200)
	})
	fs, err := PostureRegistry["security-headers"].Run(context.Background(), eng, base, "")
	require.NoError(t, err)
	assert.Empty(t, fs)
}

func TestSecurityHeaders_HSTSNAOverHTTP(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	fs, err := PostureRegistry["security-headers"].Run(context.Background(), eng, base, "")
	require.NoError(t, err)
	assert.NotContains(t, classesOf(fs), "missing-hsts")

	// https path: the engine cannot trust an httptest TLS cert, so grade directly.
	ev := finding.Evidence{Response: finding.CapturedResponse{Status: 200, Headers: map[string]string{}}}
	assert.Contains(t, classesOf(gradeSecurityHeaders("https://x.test", ev)), "missing-hsts")
	assert.NotContains(t, classesOf(gradeSecurityHeaders("http://x.test", ev)), "missing-hsts")
}

func TestSecurityHeaders_AuthRequiredIsNA(t *testing.T) {
	for _, code := range []int{401, 403} {
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })
		fs, err := PostureRegistry["security-headers"].Run(context.Background(), eng, base, "")
		require.NoError(t, err, code)
		assert.Empty(t, fs, code)
	}
}

func TestSecurityHeaders_Non2xxIsNA(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	fs, err := PostureRegistry["security-headers"].Run(context.Background(), eng, base, "")
	require.NoError(t, err)
	assert.Empty(t, fs)
}
