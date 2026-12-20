package checks

import (
	"context"
	"net/http"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOpenRedirect_LocationToMarker: a server that reflects the injected value
// into the Location header of a 302 is an open redirect. The marker host is
// off-scope, so the engine returns the 3xx (it never follows it) and the check
// sees the marker host in Location.
func TestOpenRedirect_LocationToMarker(t *testing.T) {
	var methods []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		// Classic open redirect: whatever is in ?url= becomes the redirect target.
		w.Header().Set("Location", r.URL.Query().Get("url"))
		w.WriteHeader(http.StatusFound)
	})
	f, err := CheckOpenRedirect(context.Background(), eng, base+"/go?url=x", "url", "")
	require.NoError(t, err)
	assert.Equal(t, "open-redirect", f.Class)
	assert.Equal(t, "medium", f.Severity)
	assert.Equal(t, base+"/go?url=x", f.Endpoint)
	assert.False(t, f.Unverified)
	assert.NotEmpty(t, f.Consequence)
	assert.NotEmpty(t, f.Remediation)
	require.NotEmpty(t, f.Evidence)
	// The engine surfaced the 3xx rather than following the off-scope target.
	assert.GreaterOrEqual(t, f.Evidence[0].Response.Status, 300)
	assert.Less(t, f.Evidence[0].Response.Status, 400)
	require.NotEmpty(t, methods)
	for _, m := range methods {
		assert.Equal(t, "GET", m, "every probe must be a GET")
	}
}

// TestOpenRedirect_ProtocolRelativeLocation: a protocol-relative Location
// (//<marker-host>/) resolves to the marker host and is a hit.
func TestOpenRedirect_ProtocolRelativeLocation(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		// Strip the scheme so the Location is protocol-relative "//host/...".
		target := r.URL.Query().Get("next")
		if len(target) > len("https:") && target[:len("https:")] == "https:" {
			target = target[len("https:"):]
		}
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusMovedPermanently)
	})
	f, err := CheckOpenRedirect(context.Background(), eng, base+"/r?next=x", "next", "")
	require.NoError(t, err)
	assert.Equal(t, "open-redirect", f.Class)
}

// TestOpenRedirect_SafeLocationNoFinding: a 302 to an unrelated (off-scope)
// host, a 302 whose in-scope Location only carries the marker in its query, and
// a plain 200 all yield NO finding.
func TestOpenRedirect_SafeLocationNoFinding(t *testing.T) {
	// (1) 302 to a fixed, unrelated off-scope host — the engine returns the 3xx
	// but the Location host is not the marker host.
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://example.org/account")
		w.WriteHeader(http.StatusFound)
	})
	f, err := CheckOpenRedirect(context.Background(), eng, base+"/go?url=x", "url", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "a redirect to an unrelated host is not an open redirect")
	assert.Empty(t, f.Evidence)

	// (2) 302 to an IN-SCOPE path that merely reflects the marker into its query.
	// The engine FOLLOWS the in-scope redirect, so the final response is the
	// landing page (200) and the marker never governs the redirect target.
	eng2, base2 := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/landing" {
			_, _ = w.Write([]byte("landed"))
			return
		}
		w.Header().Set("Location", "/landing?next="+r.URL.Query().Get("url"))
		w.WriteHeader(http.StatusFound)
	})
	f, err = CheckOpenRedirect(context.Background(), eng2, base2+"/go?url=x", "url", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "the marker only inside an in-scope Location's query is not a hit")

	// (3) A static 200 that ignores the parameter.
	eng3, base3 := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("home"))
	})
	f, err = CheckOpenRedirect(context.Background(), eng3, base3+"/p?url=x", "url", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class)
}

// TestOpenRedirect_RequiresParam: an empty param is a usage error.
func TestOpenRedirect_RequiresParam(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {})
	_, err := CheckOpenRedirect(context.Background(), eng, base+"/p?url=x", "", "")
	require.Error(t, err)
}

// TestOpenRedirect_PropagatesEngineError: a blocked (out-of-scope) target is an
// engine error, surfaced to the caller.
func TestOpenRedirect_PropagatesEngineError(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"127.0.0.1"}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 100)
	f, err := CheckOpenRedirect(context.Background(), eng, "http://example.com/go?url=x", "url", "")
	require.Error(t, err)
	assert.ErrorIs(t, err, httpengine.ErrBlocked)
	assert.Equal(t, "", f.Class)
}
