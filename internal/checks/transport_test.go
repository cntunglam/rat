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
	"testing"
	"time"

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
	problem, _, _, ok, err := probeCertValidity(context.Background(), hostport)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "expired", problem)
}

func TestProbeCertValidity_NotYetValid(t *testing.T) {
	cert := selfSignedCert(t, time.Now().Add(24*time.Hour), time.Now().Add(48*time.Hour))
	hostport := startTLSFixture(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	problem, _, _, ok, err := probeCertValidity(context.Background(), hostport)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "not-yet-valid", problem)
}

func TestProbeCertValidity_InWindow_NoProblem(t *testing.T) {
	cert := selfSignedCert(t, time.Now().Add(-1*time.Hour), time.Now().Add(24*time.Hour))
	hostport := startTLSFixture(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	problem, _, _, ok, err := probeCertValidity(context.Background(), hostport)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "", problem)
}

func TestProbeCertValidity_Unreachable_NoProblem(t *testing.T) {
	problem, _, _, ok, err := probeCertValidity(context.Background(), "127.0.0.1:1")
	assert.False(t, ok)
	assert.Error(t, err)
	assert.Equal(t, "", problem)
}
