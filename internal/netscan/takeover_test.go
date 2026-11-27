package netscan

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// takeoverApp serves body for every request, counting how many it receives.
// It returns an engine scoped to the server host plus the server's host:port
// (suitable as a Subdomain.Name, since CheckTakeover builds the URL from it).
func takeoverApp(t *testing.T, body string, count *int64) (*httpengine.Engine, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if count != nil {
			atomic.AddInt64(count, 1)
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 100)
	return eng, u.Host
}

func TestCheckTakeover_FlagsUnclaimedS3(t *testing.T) {
	var count int64
	eng, host := takeoverApp(t, "<Error><Code>NoSuchBucket</Code></Error>", &count)
	sub := Subdomain{Name: host, CNAME: "assets.mybucket.s3.us-east-1.amazonaws.com"}

	f, err := CheckTakeover(eng, sub)
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "subdomain-takeover", f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.Equal(t, host, f.Endpoint)
	assert.Contains(t, f.Title, "S3")
	assert.Contains(t, f.Title, host)
	assert.NotEmpty(t, f.Consequence)
	assert.NotEmpty(t, f.Remediation)
	require.Len(t, f.Evidence, 1)
	assert.Contains(t, f.Evidence[0].Note, "S3")
	assert.Contains(t, f.Evidence[0].Note, sub.CNAME)
	// Only the http fetch reaches the handler; the https attempt fails the TLS
	// handshake against the plain-http test server and never arrives.
	assert.Equal(t, int64(1), atomic.LoadInt64(&count))
}

func TestCheckTakeover_NoFindingOnClaimedSite(t *testing.T) {
	eng, host := takeoverApp(t, "<html><body>Welcome to my live site</body></html>", nil)
	sub := Subdomain{Name: host, CNAME: "assets.mybucket.s3.us-east-1.amazonaws.com"}

	f, err := CheckTakeover(eng, sub)
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckTakeover_NoFindingForNonProviderCNAME(t *testing.T) {
	var count int64
	eng, host := takeoverApp(t, "NoSuchBucket", &count)
	sub := Subdomain{Name: host, CNAME: "internal.corp.example"}

	f, err := CheckTakeover(eng, sub)
	require.NoError(t, err)
	assert.Nil(t, f)
	assert.Equal(t, int64(0), atomic.LoadInt64(&count), "no fetch must happen for a non-provider CNAME")
}

func TestCheckTakeover_PropagatesEngineError(t *testing.T) {
	eng, _ := takeoverApp(t, "NoSuchBucket", nil)
	// Name is out of scope for the policy (scoped to the httptest host), so the
	// engine blocks the fetch before sending.
	sub := Subdomain{Name: "assets.victim.example", CNAME: "assets.mybucket.s3.us-east-1.amazonaws.com"}

	f, err := CheckTakeover(eng, sub)
	require.Error(t, err)
	assert.ErrorIs(t, err, httpengine.ErrBlocked)
	assert.Nil(t, f)
}

func TestCheckTakeover_NoFindingWhenHostUnreachable(t *testing.T) {
	// Stand a server up to learn an in-scope host:port, then close it so the
	// fetch fails to connect. A dead host is not a confirmed takeover.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	srv.Close()
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 100)
	sub := Subdomain{Name: u.Host, CNAME: "assets.mybucket.s3.us-east-1.amazonaws.com"}

	f, err := CheckTakeover(eng, sub)
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckTakeover_EmptyCNAMENoFetch(t *testing.T) {
	var count int64
	eng, host := takeoverApp(t, "NoSuchBucket", &count)
	sub := Subdomain{Name: host, CNAME: ""}

	f, err := CheckTakeover(eng, sub)
	require.NoError(t, err)
	assert.Nil(t, f)
	assert.Equal(t, int64(0), atomic.LoadInt64(&count), "empty CNAME must not trigger a fetch")
}
