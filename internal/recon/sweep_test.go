package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDiscover_RecordsAnonymous401Endpoints pins the observation the injection
// sweep uses to plan the authenticated variant: an endpoint linked from the
// crawled page that answers 401 to the crawl's anonymous GET is recorded in
// Surface.AuthRequired with its absolute URL. A 403 is NOT recorded — it means
// "authenticated but forbidden", which a credential upgrade does not fix — and
// an endpoint that answers 200 is not recorded either.
func TestDiscover_RecordsAnonymous401Endpoints(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<a href="/admin/users?id=1">a</a><a href="/forbidden">f</a><a href="/open?q=1">o</a>`))
	})
	mux.HandleFunc("/admin/users", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/forbidden", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	mux.HandleFunc("/open", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>open</html>"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	s, err := Discover(context.Background(), newEngine(t, srv.URL), []string{srv.URL + "/"}, "")
	require.NoError(t, err)

	assert.Equal(t, []string{srv.URL + "/admin/users?id=1"}, s.AuthRequired,
		"only the anonymous 401 is recorded, as an absolute URL")
}
