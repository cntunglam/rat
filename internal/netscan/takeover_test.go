package netscan

import (
	"context"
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

	f, err := CheckTakeover(context.Background(), eng, sub)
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

	f, err := CheckTakeover(context.Background(), eng, sub)
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckTakeover_NoFindingForNonProviderCNAME(t *testing.T) {
	var count int64
	eng, host := takeoverApp(t, "NoSuchBucket", &count)
	sub := Subdomain{Name: host, CNAME: "internal.corp.example"}

	f, err := CheckTakeover(context.Background(), eng, sub)
	require.NoError(t, err)
	assert.Nil(t, f)
	assert.Equal(t, int64(0), atomic.LoadInt64(&count), "no fetch must happen for a non-provider CNAME")
}

func TestCheckTakeover_PropagatesEngineError(t *testing.T) {
	eng, _ := takeoverApp(t, "NoSuchBucket", nil)
	// Name is out of scope for the policy (scoped to the httptest host), so the
	// engine blocks the fetch before sending.
	sub := Subdomain{Name: "assets.victim.example", CNAME: "assets.mybucket.s3.us-east-1.amazonaws.com"}

	f, err := CheckTakeover(context.Background(), eng, sub)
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

	f, err := CheckTakeover(context.Background(), eng, sub)
	require.NoError(t, err)
	assert.Nil(t, f)
}

func TestCheckTakeover_EmptyCNAMENoFetch(t *testing.T) {
	var count int64
	eng, host := takeoverApp(t, "NoSuchBucket", &count)
	sub := Subdomain{Name: host, CNAME: ""}

	f, err := CheckTakeover(context.Background(), eng, sub)
	require.NoError(t, err)
	assert.Nil(t, f)
	assert.Equal(t, int64(0), atomic.LoadInt64(&count), "empty CNAME must not trigger a fetch")
}

// s3Sig returns the S3 signature from the package table.
func s3Sig(t *testing.T) takeoverSig {
	t.Helper()
	for _, s := range takeoverSigs {
		if s.provider == "S3" {
			return s
		}
	}
	t.Fatal("S3 signature not found in takeoverSigs")
	return takeoverSig{}
}

func TestTakeover_S3CNAMEMatch(t *testing.T) {
	re := s3Sig(t).cnameMatch
	match := []string{
		"x.s3.amazonaws.com",
		"x.s3-website-us-east-1.amazonaws.com",
		"x.s3-website.eu-central-1.amazonaws.com",
		"x.s3.dualstack.us-east-1.amazonaws.com",
		"assets.mybucket.s3.us-east-1.amazonaws.com",
	}
	for _, c := range match {
		assert.True(t, re.MatchString(c), "expected %q to match the S3 CNAME pattern", c)
	}
	// A lookalike whose real registrable domain is the attacker's must NOT match.
	assert.False(t, re.MatchString("evil-s3.amazonaws.com.attacker.com"),
		"a host ending in attacker.com must not match the S3 pattern")
}

func TestCheckTakeover_FlagsUnclaimedS3On404(t *testing.T) {
	// Unclaimed provider pages return 404, not 200. DoAnonymous surfaces a 404
	// body with a nil error, so the body matcher still fires.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<Error><Code>NoSuchBucket</Code></Error>"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 100)
	sub := Subdomain{Name: u.Host, CNAME: "assets.mybucket.s3.amazonaws.com"}

	f, err := CheckTakeover(context.Background(), eng, sub)
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "subdomain-takeover", f.Class)
}

func TestCheckTakeover_AllProviders(t *testing.T) {
	cases := []struct {
		provider string
		cname    string
		hitBody  string
	}{
		{"GitHub Pages", "myproject.github.io", "There isn't a GitHub Pages site here."},
		{"Heroku", "myapp.herokuapp.com", "No such app\n"},
		{"Heroku", "myapp.herokudns.com", "No such app\n"},
		{"Fastly", "cdn.fastly.net", "Fastly error: unknown domain: example.com"},
		{"Shopify", "shop.myshopify.com", "Sorry, this shop is currently unavailable."},
		{"Surge", "site.surge.sh", "project not found"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.provider+"/"+c.cname, func(t *testing.T) {
			// Positive: provider CNAME + matching unclaimed body -> finding.
			eng, host := takeoverApp(t, c.hitBody, nil)
			f, err := CheckTakeover(context.Background(), eng, Subdomain{Name: host, CNAME: c.cname})
			require.NoError(t, err)
			require.NotNil(t, f, "expected a finding for %s", c.provider)
			assert.Equal(t, "subdomain-takeover", f.Class)
			assert.Contains(t, f.Title, c.provider)

			// Negative: same CNAME, a normal live-site body -> no finding.
			eng2, host2 := takeoverApp(t, "<html><body>Welcome, this site is live.</body></html>", nil)
			f2, err := CheckTakeover(context.Background(), eng2, Subdomain{Name: host2, CNAME: c.cname})
			require.NoError(t, err)
			assert.Nil(t, f2, "a live/claimed %s site must not be flagged", c.provider)
		})
	}
}

func TestCheckTakeover_PropagatesBudgetError(t *testing.T) {
	// A zero-request budget exhausts before the fetch is sent.
	eng, host := takeoverApp(t, "NoSuchBucket", nil)
	// Rebuild the engine with a 0 budget against the same scope.
	u, err := url.Parse("http://" + host)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng = httpengine.New(nil, pol, 0)
	sub := Subdomain{Name: host, CNAME: "assets.mybucket.s3.amazonaws.com"}

	f, err := CheckTakeover(context.Background(), eng, sub)
	require.Error(t, err)
	assert.ErrorIs(t, err, httpengine.ErrBudget)
	assert.Nil(t, f)
}
