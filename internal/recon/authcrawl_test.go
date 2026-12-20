package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An app that serves extra links only to an authenticated caller: DiscoverAs must
// see them, Discover must not, and the difference is what AuthOnlyEndpoints
// reports so the sweep can plan those endpoints as the authenticated variant.
func TestDiscoverAs_SeesTheAuthenticatedSurface(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			_, _ = w.Write([]byte(`<html><body>
				<a href="/api/admin/users">admin</a>
				<a href="/api/profile">profile</a>
			</body></html>`))
			return
		}
		_, _ = w.Write([]byte(`<html><body><a href="/api/profile">profile</a></body></html>`))
	}))
	defer srv.Close()

	u, perr := url.Parse(srv.URL)
	require.NoError(t, perr)
	eng := httpengine.New(nil,
		policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{}), 200)
	eng.AddAccount(config.Account{ID: "alice", BearerToken: "tok-alice"})
	anon, err := Discover(context.Background(), eng, []string{srv.URL + "/"}, "")
	require.NoError(t, err)
	auth, err := DiscoverAs(context.Background(), eng, []string{srv.URL + "/"}, "", "alice")
	require.NoError(t, err)

	onlyAuth := AuthOnlyEndpoints(anon, auth)
	joined := strings.Join(onlyAuth, " ")
	assert.Contains(t, joined, "/api/admin/users",
		"an endpoint only the signed-in crawl saw must be reported as auth-only")
	assert.NotContains(t, joined, "\"/api/profile\"",
		"an endpoint both crawls saw is not auth-only")
}
