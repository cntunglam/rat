package checks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startTLSFixture(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func TestProbeTLSVersion_AcceptsTLS11_IsWeak(t *testing.T) {
	hostport := startTLSFixture(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11})
	v, weak, err := probeTLSVersion(context.Background(), hostport)
	require.NoError(t, err)
	assert.True(t, weak)
	assert.Equal(t, "TLS 1.1", tlsVersionName(v))
}

func TestProbeTLSVersion_ModernServer_NotWeak(t *testing.T) {
	hostport := startTLSFixture(t, &tls.Config{MinVersion: tls.VersionTLS12})
	_, weak, err := probeTLSVersion(context.Background(), hostport)
	assert.Error(t, err)
	assert.False(t, weak)
}

func TestProbeTLSVersion_Unreachable_NotWeakErr(t *testing.T) {
	_, weak, err := probeTLSVersion(context.Background(), "127.0.0.1:1")
	assert.False(t, weak)
	assert.Error(t, err)
}

func selfSignedCert(t *testing.T, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.local"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestProbeCertValidity_Expired(t *testing.T) {
	cert := selfSignedCert(t, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	hostport := startTLSFixture(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	problem, _, _, _, ok, err := probeCertValidity(context.Background(), hostport)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "expired", problem)
}

func TestProbeCertValidity_NotYetValid(t *testing.T) {
	cert := selfSignedCert(t, time.Now().Add(24*time.Hour), time.Now().Add(48*time.Hour))
	hostport := startTLSFixture(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	problem, _, _, _, ok, err := probeCertValidity(context.Background(), hostport)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "not-yet-valid", problem)
}

func TestProbeCertValidity_InWindow_NoProblem(t *testing.T) {
	cert := selfSignedCert(t, time.Now().Add(-1*time.Hour), time.Now().Add(24*time.Hour))
	hostport := startTLSFixture(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	problem, _, _, _, ok, err := probeCertValidity(context.Background(), hostport)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "", problem)
}

func TestProbeCertValidity_Unreachable_NoProblem(t *testing.T) {
	problem, _, _, _, ok, err := probeCertValidity(context.Background(), "127.0.0.1:1")
	assert.False(t, ok)
	assert.Error(t, err)
	assert.Equal(t, "", problem)
}

func nonFollowingClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func TestProbeRedirect_Upgrades_NotMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://secure.example/", http.StatusMovedPermanently)
	}))
	defer srv.Close()
	missing, _, loc, ok, err := probeMissingHTTPSRedirect(context.Background(), nonFollowingClient(), srv.URL)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.False(t, missing)
	assert.Contains(t, loc, "https://")
}

func TestProbeRedirect_PlaintextServed_Missing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()
	missing, status, _, ok, err := probeMissingHTTPSRedirect(context.Background(), nonFollowingClient(), srv.URL)
	require.NoError(t, err)
	assert.Equal(t, 200, status)
	assert.True(t, ok)
	assert.True(t, missing)
}

func TestProbeRedirect_3xxToHTTP_NotOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound) // 3xx to http, not https
	}))
	defer srv.Close()
	missing, _, _, ok, _ := probeMissingHTTPSRedirect(context.Background(), nonFollowingClient(), srv.URL)
	assert.False(t, ok)
	assert.False(t, missing)
}

func TestProbeRedirect_5xxAndTransportError_NotOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	missing, status, _, ok, err := probeMissingHTTPSRedirect(context.Background(), nonFollowingClient(), srv.URL)
	require.NoError(t, err)
	assert.Equal(t, 500, status)
	assert.False(t, ok)
	assert.False(t, missing)

	dead := srv.URL
	srv.Close()
	missing, _, _, ok, err = probeMissingHTTPSRedirect(context.Background(), nonFollowingClient(), dead)
	assert.Error(t, err)
	assert.False(t, ok)
	assert.False(t, missing)
}

func TestHTTPOriginOf(t *testing.T) {
	o, ok := httpOriginOf("https://ex.test/x")
	require.True(t, ok)
	assert.Equal(t, "http://ex.test", o)
	o, ok = httpOriginOf("https://host:8443")
	require.True(t, ok)
	assert.Equal(t, "http://host", o)
	o, _ = httpOriginOf("http://localhost:3000/")
	assert.Equal(t, "http://localhost:3000", o)
}

func engineWithBudget(t *testing.T, host string, budget int) *httpengine.Engine {
	t.Helper()
	pol := policy.New(config.Scope{InScope: []string{host}}, config.PolicyConfig{})
	return httpengine.New([]config.Account{{ID: "alice", BearerToken: "a"}}, pol, budget)
}

// tlsServer starts a TLS server with cfg and returns its https URL and host.
func tlsServer(t *testing.T, cfg *tls.Config) (httpsURL, host string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	return srv.URL, u.Hostname()
}

func TestTransport_WeakVersionAndExpiredCert_Https(t *testing.T) {
	cert := selfSignedCert(t, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	httpsURL, host := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11, Certificates: []tls.Certificate{cert}})
	eng := engineWithBudget(t, host, 100)
	fs, err := runTransportSecurity(context.Background(), eng, httpsURL, "", false)
	require.NoError(t, err)
	cl := classesOf(fs)
	assert.Contains(t, cl, "weak-tls-version")
	assert.Contains(t, cl, "tls-cert-expired")
	assert.Len(t, fs, 2)
	for _, f := range fs {
		assert.False(t, f.Unverified)
		assert.Equal(t, "high", f.Severity)
		assert.NotEmpty(t, f.Evidence)
	}
}

func TestTransport_ModernValidCert_NoFindings(t *testing.T) {
	cert := selfSignedCert(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	httpsURL, host := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	fs, err := runTransportSecurity(context.Background(), engineWithBudget(t, host, 100), httpsURL, "", false)
	require.NoError(t, err)
	assert.Empty(t, fs)
}

func TestTransport_PlaintextTarget_NoTLSFindings(t *testing.T) {
	// A LIVE weak+expired TLS server addressed with an http:// scheme: the
	// https-only guard must skip the TLS probes entirely.
	cert := selfSignedCert(t, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	httpsURL, host := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11, Certificates: []tls.Certificate{cert}})
	httpTarget := "http" + strings.TrimPrefix(httpsURL, "https")
	eng := engineWithBudget(t, host, 100)
	fs, err := runTransportSecurity(context.Background(), eng, httpTarget, "", false)
	require.NoError(t, err)
	assert.Empty(t, fs)
	assert.Equal(t, 0, eng.RequestsUsed())
}

func TestTransport_NotYetValidCert_Https(t *testing.T) {
	nb := time.Now().Add(24 * time.Hour)
	cert := selfSignedCert(t, nb, nb.Add(24*time.Hour))
	httpsURL, host := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	fs, err := runTransportSecurity(context.Background(), engineWithBudget(t, host, 100), httpsURL, "", false)
	require.NoError(t, err)
	require.Len(t, fs, 1)
	f := fs[0]
	assert.Equal(t, "tls-cert-not-yet-valid", f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.False(t, f.Unverified)
	require.NotEmpty(t, f.Evidence)
	assert.Contains(t, f.Evidence[0].Note, nb.UTC().Truncate(time.Second).Format(time.RFC3339))
}

func TestTransport_Budget1_KeepsPartialFindings(t *testing.T) {
	cert := selfSignedCert(t, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	httpsURL, host := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11, Certificates: []tls.Certificate{cert}})
	fs, err := runTransportSecurity(context.Background(), engineWithBudget(t, host, 1), httpsURL, "", false)
	require.NoError(t, err)
	require.Len(t, fs, 1)
	assert.Equal(t, "weak-tls-version", fs[0].Class)
}

func TestTransport_DevGate_SpendsNothing(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	eng := engineWithBudget(t, u.Hostname(), 100)
	fs, err := runTransportSecurity(context.Background(), eng, srv.URL, "", false)
	require.NoError(t, err)
	assert.Empty(t, fs)
	assert.Equal(t, 0, hits)
	assert.Equal(t, 0, eng.RequestsUsed())
}

func TestTransport_RedirectGatedOnProduction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("hi")) }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	eng := engineWithBudget(t, u.Hostname(), 100)
	fsProd, err := runTransportSecurity(context.Background(), eng, srv.URL, "", true)
	require.NoError(t, err)
	cl := classesOf(fsProd)
	require.Contains(t, cl, "missing-https-redirect")
	assert.Equal(t, "medium", cl["missing-https-redirect"].Severity)
	assert.False(t, cl["missing-https-redirect"].Unverified)
	fsDev, err := runTransportSecurity(context.Background(), eng, srv.URL, "", false)
	require.NoError(t, err)
	assert.NotContains(t, classesOf(fsDev), "missing-https-redirect")
}

func TestTransport_BudgetExhausted_NoFatal(t *testing.T) {
	cert := selfSignedCert(t, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	httpsURL, host := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11, Certificates: []tls.Certificate{cert}})
	fs, err := runTransportSecurity(context.Background(), engineWithBudget(t, host, 0), httpsURL, "", true)
	require.NoError(t, err)
	assert.Empty(t, fs)
}

func TestTransport_RegisteredInPostureRegistry(t *testing.T) {
	_, ok := PostureRegistry["transport-security"]
	assert.True(t, ok)
	assert.Contains(t, PostureCheckIDs(), "transport-security")
}
