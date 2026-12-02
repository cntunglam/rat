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

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
)

// allCipherSuites returns every cipher suite Go knows (secure and insecure) so
// the probes can handshake with legacy-only servers. Only affects <=TLS 1.2.
func allCipherSuites() []uint16 {
	var ids []uint16
	for _, c := range tls.CipherSuites() {
		ids = append(ids, c.ID)
	}
	for _, c := range tls.InsecureCipherSuites() {
		ids = append(ids, c.ID)
	}
	return ids
}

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
			CipherSuites:       allCipherSuites(),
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
func probeCertValidity(ctx context.Context, hostport string) (problem, subject string, notBefore, notAfter time.Time, ok bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS10,
			CipherSuites:       allCipherSuites(),
			InsecureSkipVerify: true, // posture probe: read the cert, not trust it
		},
	}
	conn, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return "", "", time.Time{}, time.Time{}, false, err
	}
	defer conn.Close()
	tc, isTLS := conn.(*tls.Conn)
	if !isTLS {
		return "", "", time.Time{}, time.Time{}, false, fmt.Errorf("unexpected conn type %T", conn)
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", "", time.Time{}, time.Time{}, false, fmt.Errorf("no peer certificate presented")
	}
	leaf := certs[0]
	now := time.Now()
	switch {
	case leaf.NotAfter.Before(now):
		problem = "expired"
	case leaf.NotBefore.After(now):
		problem = "not-yet-valid"
	}
	return problem, leaf.Subject.String(), leaf.NotBefore, leaf.NotAfter, true, nil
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

type transportGap struct {
	Title, Severity, Consequence, Remediation string
}

var transportGaps = map[string]transportGap{
	"missing-https-redirect": {
		Title:       "Plaintext HTTP is served without redirecting to HTTPS",
		Severity:    "medium",
		Consequence: "Users who reach the site over http:// get content over an unencrypted channel, exposing sessions and data to network attackers and enabling downgrade/MITM.",
		Remediation: "Redirect all http:// requests to https:// (301/308) and send HSTS on the HTTPS origin.",
	},
	"weak-tls-version": {
		Title:       "Server accepts deprecated TLS versions (1.1 or lower)",
		Severity:    "high",
		Consequence: "TLS 1.0/1.1 have known weaknesses and are deprecated; a network attacker may downgrade connections and break confidentiality or integrity.",
		Remediation: "Disable TLS 1.0 and 1.1; allow only TLS 1.2 and TLS 1.3.",
	},
	"tls-cert-expired": {
		Title:       "TLS certificate has expired",
		Severity:    "high",
		Consequence: "Clients cannot validate the server identity; users are trained to click through warnings, which enables MITM, and strict clients fail outright.",
		Remediation: "Renew and deploy a valid certificate, and automate renewal and expiry monitoring.",
	},
	"tls-cert-not-yet-valid": {
		Title:       "TLS certificate is not yet valid",
		Severity:    "high",
		Consequence: "The certificate validity window has not started, so clients reject it or are trained to ignore warnings, enabling MITM.",
		Remediation: "Deploy a certificate whose validity window includes the current time and check server clock accuracy.",
	},
}

func tlsEvidence(endpoint, note string) finding.Evidence {
	return finding.Evidence{
		Request: finding.CapturedRequest{Method: "GET", URL: endpoint},
		Note:    note,
	}
}

func transportFinding(class, endpoint string, ev finding.Evidence) finding.Finding {
	g := transportGaps[class]
	return finding.Finding{
		Title:       g.Title,
		Class:       class,
		Severity:    g.Severity,
		Endpoint:    endpoint,
		Consequence: g.Consequence,
		Remediation: g.Remediation,
		Evidence:    []finding.Evidence{ev},
	}
}

// runTransportSecurity checks transport posture: (production only) plaintext
// HTTP served without an HTTPS redirect, and for https targets a weak TLS
// version and an out-of-window certificate. A finding is emitted only from a
// completed probe that showed the problem; N/A, failed, or budget-exhausted
// probes are skipped silently.
func runTransportSecurity(ctx context.Context, eng *httpengine.Engine, target, accountID string, isProduction bool) ([]finding.Finding, error) {
	var out []finding.Finding

	if isProduction {
		if origin, ok := httpOriginOf(target); ok && eng.TakeRequest() {
			client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			missing, status, _, ok, err := probeMissingHTTPSRedirect(ctx, client, origin)
			if err == nil && ok && missing {
				ev := tlsEvidence(origin, fmt.Sprintf("plaintext GET returned HTTP %d with no redirect to https", status))
				ev.Response = finding.CapturedResponse{Status: status}
				out = append(out, transportFinding("missing-https-redirect", origin, ev))
			}
		}
	}

	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return out, nil
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	hostport := net.JoinHostPort(u.Hostname(), port)
	httpsURL := "https://" + hostport

	if eng.TakeRequest() {
		if v, weak, err := probeTLSVersion(ctx, hostport); err == nil && weak {
			out = append(out, transportFinding("weak-tls-version", httpsURL,
				tlsEvidence(httpsURL, "server completed a handshake negotiating "+tlsVersionName(v))))
		}
	}
	if eng.TakeRequest() {
		if problem, subject, notBefore, notAfter, ok, err := probeCertValidity(ctx, hostport); err == nil && ok && problem != "" {
			class := "tls-cert-expired"
			note := fmt.Sprintf("certificate %q expired at %s", subject, notAfter.UTC().Format(time.RFC3339))
			if problem == "not-yet-valid" {
				class = "tls-cert-not-yet-valid"
				note = fmt.Sprintf("certificate %q is not yet valid (notBefore %s)", subject, notBefore.UTC().Format(time.RFC3339))
			}
			out = append(out, transportFinding(class, httpsURL, tlsEvidence(httpsURL, note)))
		}
	}
	return out, nil
}
