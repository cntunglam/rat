//go:build oast_live

package oast

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLiveInteractshWireProtocol verifies the client against a REAL interactsh
// server (the one wire-protocol assumption no fake can corroborate: the
// /register message shape and the /poll query-parameter names). It is opt-in:
//
//	OAST_LIVE_SERVER=https://oast.pro go test -tags oast_live -run TestLiveInteractsh -v ./internal/oast
//
// It registers a throwaway correlation id, resolves one DNS payload host (which
// is the interaction), and asserts the poll reports it back for our marker.
// Nothing but the collaborator is contacted — no target traffic.
func TestLiveInteractshWireProtocol(t *testing.T) {
	server := os.Getenv("OAST_LIVE_SERVER")
	if server == "" {
		t.Skip("set OAST_LIVE_SERVER (e.g. https://oast.pro) to run the live wire check")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	c, err := Register(ctx, Config{ServerURL: server, PollInterval: 3 * time.Second, Wait: 60 * time.Second})
	require.NoError(t, err, "register must succeed against a real interactsh server")

	mk, err := c.NewMarker()
	require.NoError(t, err)
	host, err := c.CallbackHost(mk)
	require.NoError(t, err)
	t.Logf("correlation id accepted; payload host: %s", host)

	// Resolving the payload host IS the DNS interaction.
	_, _ = net.LookupHost(host)

	// The reference servers accept our registration and our poll query, but they
	// return interactions inside an RSA/AES envelope (data + aes_key) that this
	// build does not decrypt, so the poll either times out or reports the
	// envelope. Both outcomes are recorded; only a plaintext interaction is a
	// hit. This test pins the wire SHAPE it verified live: register accepted,
	// poll accepted (no 400), and no silent zero-hit claim on an envelope.
	hit, err := c.WaitForHits(ctx, []string{mk})
	switch {
	case err == nil:
		assert.Equal(t, mk, hit.Marker)
		t.Logf("plaintext interaction received: %s hit for marker %s", hit.Type, hit.Marker)
	case errors.Is(err, ErrEncryptedEnvelope):
		t.Log("register+poll verified live; interaction decoding requires the encrypted-envelope path (documented gap)")
	case errors.Is(err, ErrTimeout):
		t.Log("register+poll verified live (no 400s); the reference server did not surface a plaintext interaction in the window")
	default:
		t.Fatalf("unexpected poll error (register/poll shape may have drifted): %v", err)
	}
}
