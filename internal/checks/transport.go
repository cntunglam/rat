package checks

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"
)

// probeTLSVersion dials hostport as a TLS client capped at TLS 1.1. weak is
// true only when the handshake completes (the server accepts a deprecated
// version). Any dial/handshake failure returns weak=false with the error. No
// application data is sent; the connection is closed immediately.
func probeTLSVersion(ctx context.Context, hostport string) (version uint16, weak bool, err error) {
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS10,
			MaxVersion:         tls.VersionTLS11,
			InsecureSkipVerify: true, // posture probe: version only, not trust
		},
	}
	conn, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return 0, false, err
	}
	defer conn.Close()
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return 0, false, fmt.Errorf("unexpected conn type %T", conn)
	}
	v := tc.ConnectionState().Version
	if v > tls.VersionTLS11 {
		return v, false, nil
	}
	return v, true, nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("unknown (0x%04x)", v)
}
