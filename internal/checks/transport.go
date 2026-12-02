package checks

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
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

// httpOriginOf returns the plaintext HTTP origin to probe for target: scheme
// http, same host. The port is kept only when target is itself http with an
// explicit port; otherwise it is the default (80, omitted).
func httpOriginOf(target string) (string, bool) {
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	host := u.Hostname()
	if strings.Contains(host, ":") { // IPv6 literal
		host = "[" + host + "]"
	}
	if u.Scheme == "http" && u.Port() != "" {
		host += ":" + u.Port()
	}
	return "http://" + host, true
}

// probeMissingHTTPSRedirect issues ONE GET to httpOrigin using client, which
// the caller must configure to not follow redirects and to be time-bounded.
// Only the first hop is judged: a 3xx whose Location is https upgrades
// (missing=false); a 2xx serves content over plaintext (missing=true). A
// transport error or any other status yields ok=false (no claim).
func probeMissingHTTPSRedirect(ctx context.Context, client *http.Client, httpOrigin string) (missing bool, firstHopStatus int, location string, ok bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpOrigin, nil)
	if err != nil {
		return false, 0, "", false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, 0, "", false, err
	}
	defer resp.Body.Close()
	firstHopStatus = resp.StatusCode
	location = resp.Header.Get("Location")
	switch {
	case firstHopStatus >= 200 && firstHopStatus < 300:
		return true, firstHopStatus, location, true, nil
	case firstHopStatus == 301 || firstHopStatus == 302 || firstHopStatus == 303 ||
		firstHopStatus == 307 || firstHopStatus == 308:
		if lu, perr := url.Parse(location); perr == nil && strings.EqualFold(lu.Scheme, "https") {
			return false, firstHopStatus, location, true, nil
		}
	}
	return false, firstHopStatus, location, false, nil
}
