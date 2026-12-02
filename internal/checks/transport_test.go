package checks

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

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
	_, weak, _ := probeTLSVersion(context.Background(), hostport)
	assert.False(t, weak)
}

func TestProbeTLSVersion_Unreachable_NotWeakErr(t *testing.T) {
	_, weak, err := probeTLSVersion(context.Background(), "127.0.0.1:1")
	assert.False(t, weak)
	assert.Error(t, err)
}
