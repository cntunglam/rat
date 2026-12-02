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
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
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

// probeCertValidity reads the server's leaf certificate and reports whether its
// validity window excludes now. It dials permissively (MinVersion TLS 1.0, no
// MaxVersion, no verification) so the cert is readable on any server, including
// weak-version ones. problem is "expired", "not-yet-valid", or "". ok is true
// only when a leaf cert was actually read; otherwise err is set and no problem
// is asserted.
func probeCertValidity(ctx context.Context, hostport string) (problem, subject string, notAfter time.Time, ok bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS10,
			InsecureSkipVerify: true, // posture probe: read the cert, not trust it
		},
	}
	conn, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return "", "", time.Time{}, false, err
	}
	defer conn.Close()
	tc, isTLS := conn.(*tls.Conn)
	if !isTLS {
		return "", "", time.Time{}, false, fmt.Errorf("unexpected conn type %T", conn)
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", "", time.Time{}, false, fmt.Errorf("no peer certificate presented")
	}
	leaf := certs[0]
	now := time.Now()
	switch {
	case leaf.NotAfter.Before(now):
		problem = "expired"
	case leaf.NotBefore.After(now):
		problem = "not-yet-valid"
	}
	return problem, leaf.Subject.String(), leaf.NotAfter, true, nil
}
