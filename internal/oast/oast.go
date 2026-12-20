// Package oast is a self-contained client for the interactsh OAST
// (out-of-band app-sec testing) collaborator wire protocol. It powers the
// proven SSRF / command-injection / XXE oracles: each injects a uniquely
// marked collaborator URL (or callback host) into the target and proves the
// vulnerability when the collaborator records a DNS or HTTP interaction for
// that marker.
//
// It speaks the interactsh protocol directly with the standard library (no new
// module dependencies): POST /register with a client-generated correlation-id,
// secret-key and an RSA public key; GET /poll with the correlation-id and
// secret-key as query parameters. The registration response's secret-key may
// arrive either in plaintext (self-hosted/simple servers) or RSA-encrypted and
// base64-encoded with the submitted public key (the public interactsh
// servers); both forms are accepted. An optional API token (resolved from the
// environment by the caller, NEVER from a config file) rides as an
// Authorization header.
//
// Collaborator traffic is TOOLING INFRA, like nuclei: it never goes through
// httpengine and never counts against the engagement's target request budget.
// Every registration, poll and hit is audit-logged instead.
//
// SAFETY: the secret key never appears in an error string, a log line or an
// audit event. Transport errors are sanitized because the poll URL embeds the
// secret key as a query parameter (a raw *url.Error would leak it).
//
// FAIL-CLOSED: any transport, registration or poll error is returned to the
// caller; the pipeline treats a failed registration as "no collaborator", so
// no out-of-band check is proposed or run and the in-band checks are
// unaffected.
package oast

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cntunglam/rat/internal/audit"
)

// ErrTimeout is the typed "no interaction observed" outcome of WaitForHits:
// the wait window elapsed with polls succeeding but no hit for any of the
// requested markers. It is NOT a transport failure — the oracles read it as
// "no signal" (zero finding), while any other error fails closed.
// ErrEncryptedEnvelope is returned when the collaborator answered with its
// RSA/AES interaction envelope instead of plaintext interactions. The OOB
// oracles treat it as "no provable interaction" (fail closed); the operator sees
// a clear reason rather than a silent clean result.
var ErrEncryptedEnvelope = errors.New("oast: collaborator returned an encrypted interaction envelope this build cannot decode; use a server configured to return plaintext interactions")

var ErrTimeout = errors.New("oast: no collaborator interaction within the wait window")

// Defaults applied when Config leaves them zero. They mirror the config-layer
// defaults (config.DefaultOASTPollInterval / DefaultOASTWait).
const (
	DefaultPollInterval = 2 * time.Second
	DefaultWait         = 60 * time.Second

	// requestTimeout bounds a single register/poll HTTP exchange so a hung
	// collaborator cannot stall a phase (the wait window bounds polling overall).
	requestTimeout = 15 * time.Second

	// maxResponseBytes caps a collaborator response body (poll replies list
	// interactions; a hostile/broken server must not blow up memory).
	maxResponseBytes = 4 << 20
)

// Config configures one collaborator registration. Token is the API token for
// token-authenticated servers; callers resolve it from the environment named by
// config oast.api_token_env (a token must never live in a config file or a
// log). HTTPClient is optional (nil = a default client with requestTimeout);
// tests inject the httptest transport. Audit is optional (nil = no events).
type Config struct {
	ServerURL    string
	Token        string
	PollInterval time.Duration
	Wait         time.Duration
	HTTPClient   *http.Client
	Audit        audit.Sink
}

// Hit is one collaborator interaction matched to a payload marker.
type Hit struct {
	// Type is the interaction kind: "dns" or "http".
	Type string
	// Marker is the unique payload marker the interaction carries (the first
	// DNS label of the interacted hostname).
	Marker string
	// Detail is the raw interaction locator: the DNS subdomain or the HTTP
	// endpoint/raw-request head. It never contains the secret key.
	Detail string
}

// Collaborator is the out-of-band proof channel the injection oracles use. A
// nil Collaborator means "not configured": the OOB oracles are not proposed
// and their tools fail closed. *Client is the production implementation;
// tests script fakes.
type Collaborator interface {
	// NewMarker returns a fresh unique payload marker (a DNS-safe random
	// label). Each injected payload carries its own marker so a hit identifies
	// exactly which probe fired.
	NewMarker() (string, error)
	// PayloadURL returns the full collaborator callback URL for a marker
	// (scheme://<marker>.<correlation-id>.<server-host>/).
	PayloadURL(marker string) (string, error)
	// CallbackHost returns the bare collaborator hostname for a marker
	// (<marker>.<correlation-id>.<server-host>), for DNS-only callbacks such
	// as a ping payload.
	CallbackHost(marker string) (string, error)
	// WaitForHits polls the collaborator until an interaction for one of the
	// markers arrives (returning it), the wait window elapses (ErrTimeout) or
	// a poll fails (that error, fail-closed).
	WaitForHits(ctx context.Context, markers []string) (Hit, error)
	// ServerURL is the configured collaborator server base URL (also what
	// nuclei's -interactsh-url receives).
	ServerURL() string
}

// WindowWaiter is an optional Collaborator extension that waits for an
// interaction using a CALLER-SUPPLIED window instead of the configured one. A
// caller that runs many probes in a row (the injection sweep) uses a short
// window per probe so the whole phase is bounded — N probes cost N×window
// instead of N×configured-wait — while every probe still gets a fair wait.
type WindowWaiter interface {
	WaitForHitsWithin(ctx context.Context, markers []string, window time.Duration) (Hit, error)
}

// Client is a registered interactsh collaboration. The zero value is not
// usable; build one with Register.
type Client struct {
	serverURL     string // normalized base URL (no trailing slash)
	scheme        string
	host          string // server host[:port] the payload hostnames extend
	baseHost      string // server hostname without the port
	correlationID string
	secretKey     string // NEVER logged, NEVER in an error string
	token         string
	pollInterval  time.Duration
	wait          time.Duration
	http          *http.Client
	audit         audit.Sink
}

// compile-time proof the production client satisfies the oracle seam.
var _ Collaborator = (*Client)(nil)

// registration mirrors the interactsh /register wire messages.
type registration struct {
	PublicKey     string `json:"public-key"`
	SecretKey     string `json:"secret-key"`
	CorrelationID string `json:"correlation-id"`
}

// registrationResponse accepts every /register reply shape seen in the wild:
// the reference servers answer {"message":"registration successful"} only (the
// client already generated the correlation id and secret key), while simple and
// self-hosted servers echo both back (optionally with the secret RSA-encrypted).
type registrationResponse struct {
	Status        bool   `json:"status"`
	Message       string `json:"message"`
	CorrelationID string `json:"correlation-id"`
	SecretKey     string `json:"secret-key"`
	// Aliases: some deployments answer with id/secret.
	ID     string `json:"id"`
	Secret string `json:"secret"`
}

// pollResponse mirrors the interactsh /poll wire message. Only the fields the
// oracles need are decoded; unknown fields are ignored.
type pollResponse struct {
	// Data/AESKey carry the reference servers' encrypted interaction envelope
	// (AES ciphertext + RSA-wrapped key). This build does not decrypt it; seeing
	// Data without plaintext interactions yields ErrEncryptedEnvelope.
	Data   string `json:"data"`
	AESKey string `json:"aes_key"`

	DNS []struct {
		Type      string `json:"type"`
		Subdomain string `json:"subdomain"`
	} `json:"dns"`
	HTTP []struct {
		Endpoint   string `json:"endpoint"`
		RawRequest string `json:"raw_request"`
	} `json:"http"`
	SMTP []struct {
		Endpoint string `json:"endpoint"`
	} `json:"smtp"`
}

// Register generates a correlation-id/secret-key pair plus an RSA key pair,
// registers them with the collaborator and returns the ready client. It is
// fail-closed: any URL, transport, status or protocol error returns a nil
// client and an error that never contains the secret key or the token.
func Register(ctx context.Context, cfg Config) (*Client, error) {
	base, err := parseServerURL(cfg.ServerURL)
	if err != nil {
		return nil, err
	}
	c := &Client{
		serverURL:    base.String(),
		scheme:       base.Scheme,
		host:         base.Host,
		baseHost:     base.Hostname(),
		token:        cfg.Token,
		pollInterval: cfg.PollInterval,
		wait:         cfg.Wait,
		http:         cfg.HTTPClient,
		audit:        cfg.Audit,
	}
	if c.pollInterval <= 0 {
		c.pollInterval = DefaultPollInterval
	}
	if c.wait <= 0 {
		c.wait = DefaultWait
	}
	if c.http == nil {
		c.http = &http.Client{Timeout: requestTimeout}
	}
	cid, err := randomToken(8)
	if err != nil {
		return nil, fmt.Errorf("oast: generate correlation id: %w", err)
	}
	secret, err := randomToken(16)
	if err != nil {
		return nil, fmt.Errorf("oast: generate secret key: %w", err)
	}
	c.correlationID, c.secretKey = cid, secret

	pubPEM, priv, err := rsaKeyPair()
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(registration{PublicKey: base64.StdEncoding.EncodeToString([]byte(pubPEM)), SecretKey: secret, CorrelationID: cid})
	if err != nil {
		return nil, fmt.Errorf("oast: encode registration: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.serverURL+"/register", strings.NewReader(string(body)))
	if err != nil {
		return nil, fmt.Errorf("oast: build registration request: %w", sanitize(err))
	}
	req.Header.Set("Content-Type", "application/json")
	c.authorize(req)
	resp, err := c.http.Do(req)
	if err != nil {
		c.log(ctx, "register", "error")
		return nil, fmt.Errorf("oast: register at %s: %w", c.serverURL, sanitize(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		c.log(ctx, "register", "error")
		return nil, fmt.Errorf("oast: register at %s: read response: %w", c.serverURL, sanitize(err))
	}
	if resp.StatusCode != http.StatusOK {
		c.log(ctx, "register", "error")
		// The body is NEVER quoted: a broken server could echo the secret key.
		return nil, fmt.Errorf("oast: register at %s: server returned status %d", c.serverURL, resp.StatusCode)
	}
	var rr registrationResponse
	if err := json.Unmarshal(raw, &rr); err != nil {
		c.log(ctx, "register", "error")
		return nil, fmt.Errorf("oast: register at %s: malformed registration response", c.serverURL)
	}
	if rr.CorrelationID == "" {
		rr.CorrelationID = rr.ID
	}
	if rr.SecretKey == "" {
		rr.SecretKey = rr.Secret
	}
	// A reply that echoes neither value must be an explicit success message:
	// the reference interactsh servers answer {"message":"registration
	// successful"} and expect the client to keep the id/secret it generated.
	echoed := rr.CorrelationID != "" && rr.SecretKey != ""
	successMessage := strings.Contains(strings.ToLower(rr.Message), "success") || rr.Status
	if !echoed && !successMessage {
		c.log(ctx, "register", "error")
		return nil, fmt.Errorf("oast: register at %s: malformed registration response", c.serverURL)
	}
	if !echoed {
		c.log(ctx, "register", "ok")
		return c, nil
	}
	// The real interactsh servers return the secret key RSA-encrypted (base64)
	// with the public key submitted above; simple/self-hosted servers echo it in
	// plaintext. Accept the plaintext echo, otherwise decrypt.
	if rr.SecretKey != secret {
		dec, derr := rsaDecrypt(priv, rr.SecretKey)
		if derr != nil {
			c.log(ctx, "register", "error")
			return nil, fmt.Errorf("oast: register at %s: cannot decode the returned secret key: %w", c.serverURL, derr)
		}
		c.secretKey = dec
	}
	c.correlationID = rr.CorrelationID
	c.log(ctx, "register", "ok")
	return c, nil
}

// ServerURL implements Collaborator.
func (c *Client) ServerURL() string { return c.serverURL }

// CorrelationID is the registration's correlation id. It is not a secret (it
// rides in every payload hostname); the secret key is never exposed.
func (c *Client) CorrelationID() string { return c.correlationID }

// BaseHost is the collaborator server's hostname (no port). The checks-layer
// payload builders run it through their hardcoded internal/metadata refusal
// list before emitting any collaborator payload.
func (c *Client) BaseHost() string { return c.baseHost }

// NewMarker implements Collaborator: a 16-hex-char DNS-safe random label.
func (c *Client) NewMarker() (string, error) { return randomToken(8) }

// PayloadURL implements Collaborator.
func (c *Client) PayloadURL(marker string) (string, error) {
	if err := validMarker(marker); err != nil {
		return "", err
	}
	return c.scheme + "://" + marker + "." + c.correlationID + "." + c.host + "/", nil
}

// CallbackHost implements Collaborator (no port: DNS interactions resolve
// against the collaborator domain regardless of its HTTP port).
func (c *Client) CallbackHost(marker string) (string, error) {
	if err := validMarker(marker); err != nil {
		return "", err
	}
	return marker + "." + c.correlationID + "." + c.baseHost, nil
}

// WaitForHits implements Collaborator. It polls immediately, then every
// poll interval until the wait window elapses. The first interaction matching
// one of the markers wins; a hit is audit-logged. ErrTimeout means the window
// elapsed with no matching interaction (polls succeeded); any other error is a
// transport/protocol failure and fails closed.
// WaitForHitsWithin implements WindowWaiter; the configured wait is unchanged
// for every other caller. A window at or above the configured wait delegates
// unchanged; a shorter one bounds the call, and our own expiry is reported as
// ErrTimeout so callers keep the "no interaction" contract (a caller-ctx
// cancellation still surfaces as that ctx error).
func (c *Client) WaitForHitsWithin(ctx context.Context, markers []string, window time.Duration) (Hit, error) {
	if window <= 0 || window >= c.wait {
		return c.WaitForHits(ctx, markers)
	}
	ctxW, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	hit, err := c.WaitForHits(ctxW, markers)
	if err != nil && errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		return Hit{}, ErrTimeout
	}
	return hit, err
}

func (c *Client) WaitForHits(ctx context.Context, markers []string) (Hit, error) {
	if len(markers) == 0 {
		return Hit{}, ErrTimeout
	}
	want := make(map[string]bool, len(markers))
	for _, m := range markers {
		want[strings.ToLower(m)] = true
	}
	deadline := time.Now().Add(c.wait)
	for {
		hits, err := c.poll(ctx)
		if err != nil {
			return Hit{}, err
		}
		for _, h := range hits {
			if want[strings.ToLower(h.Marker)] {
				c.logDetail(ctx, "hit", "ok", h.Type+" interaction for marker "+h.Marker)
				return h, nil
			}
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return Hit{}, ErrTimeout
		}
		delay := c.pollInterval
		if delay > remaining {
			delay = remaining
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return Hit{}, ctx.Err()
		case <-t.C:
		}
	}
}

// poll performs ONE /poll exchange and converts every interaction into a Hit.
// The secret key rides as a query parameter, so transport errors are sanitized
// before they can reach an error string.
func (c *Client) poll(ctx context.Context) ([]Hit, error) {
	// Reference interactsh polls with ?id=<correlation-id>&secret=<secret-key>
	// (verified live: correlation-id/secret-key answers 400 "no id specified").
	pollURL := c.serverURL + "/poll?id=" + url.QueryEscape(c.correlationID) +
		"&secret=" + url.QueryEscape(c.secretKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
	if err != nil {
		c.log(ctx, "poll", "error")
		return nil, errors.New("oast: build poll request failed")
	}
	c.authorize(req)
	resp, err := c.http.Do(req)
	if err != nil {
		c.log(ctx, "poll", "error")
		return nil, fmt.Errorf("oast: poll %s: %w", c.serverURL, sanitize(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		c.log(ctx, "poll", "error")
		return nil, fmt.Errorf("oast: poll %s: read response: %w", c.serverURL, sanitize(err))
	}
	if resp.StatusCode != http.StatusOK {
		c.log(ctx, "poll", "error")
		// The body is NEVER quoted (it could embed the secret key or its query).
		return nil, fmt.Errorf("oast: poll %s: server returned status %d", c.serverURL, resp.StatusCode)
	}
	var pr pollResponse
	if err := json.Unmarshal(raw, &pr); err != nil {
		c.log(ctx, "poll", "error")
		return nil, fmt.Errorf("oast: poll %s: malformed response", c.serverURL)
	}
	if pr.Data != "" && len(pr.DNS) == 0 && len(pr.HTTP) == 0 && len(pr.SMTP) == 0 {
		// The reference servers wrap interactions in an RSA-protected envelope
		// ({"data":...,"aes_key":...}) instead of the plaintext dns/http/smtp
		// arrays. Reporting zero hits here would read as "no interaction", so
		// surface the limitation explicitly: an OOB proof cannot be established
		// from this server, and the caller fails closed (concern, not finding).
		c.log(ctx, "poll", "error")
		return nil, ErrEncryptedEnvelope
	}
	var hits []Hit
	for _, d := range pr.DNS {
		if m := markerOf(d.Subdomain); m != "" {
			hits = append(hits, Hit{Type: "dns", Marker: m, Detail: d.Subdomain})
		}
	}
	for _, h := range pr.HTTP {
		detail := h.Endpoint
		if detail == "" {
			detail = firstLine(h.RawRequest)
		}
		if m := markerOfHTTP(h.Endpoint, h.RawRequest); m != "" {
			hits = append(hits, Hit{Type: "http", Marker: m, Detail: detail})
		}
	}
	c.logDetail(ctx, "poll", "ok", fmt.Sprintf("interactions=%d", len(hits)))
	return hits, nil
}

// markerOf extracts the payload marker from an interacted DNS subdomain: the
// interactsh server reports "<marker>.<correlation-id>", so the first label is
// the marker.
func markerOf(subdomain string) string {
	s := strings.ToLower(strings.TrimSpace(subdomain))
	if s == "" {
		return ""
	}
	return s[:strings.IndexByte(s+".", '.')]
}

// markerOfHTTP extracts the payload marker from an HTTP interaction: the
// endpoint or the raw request's Host carries "<marker>.<correlation-id>.<server>".
func markerOfHTTP(endpoint, rawRequest string) string {
	for _, src := range []string{endpoint, rawRequest} {
		for _, tok := range strings.FieldsFunc(src, func(r rune) bool {
			return r == '/' || r == ':' || r == ' ' || r == '?' || r == '#' || r == '\r' || r == '\n' || r == '\t'
		}) {
			if m := markerOf(tok); m != "" && strings.Count(tok, ".") >= 2 {
				return m
			}
		}
	}
	return ""
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// validMarker guards payload construction: a marker must be a single DNS-safe
// label (lowercase alphanumerics/hyphen, no dots), so a caller can never steer
// extra hostnames into a collaborator payload.
func validMarker(marker string) error {
	if marker == "" {
		return errors.New("oast: empty payload marker")
	}
	for _, r := range marker {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r == '-') {
			return fmt.Errorf("oast: payload marker is not a DNS-safe label")
		}
	}
	return nil
}

// parseServerURL validates the collaborator base URL: absolute, with a host.
// (The config layer additionally requires https:// for engagement configs; the
// client stays scheme-neutral so a self-hosted or test collaborator works.)
func parseServerURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("oast: invalid collaborator server_url %q: want an absolute http(s) URL", raw)
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawQuery, u.Fragment, u.User = "", "", nil
	return u, nil
}

// authorize attaches the API token (when configured) as an Authorization header.
func (c *Client) authorize(req *http.Request) {
	if c.token != "" {
		req.Header.Set("Authorization", c.token)
	}
}

// sanitize strips the request URL from a transport error before it can reach an
// error string: the poll URL embeds the secret key as a query parameter, and a
// raw *url.Error would leak it. The underlying cause (without the URL) is kept.
func sanitize(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

// log emits one "oast" audit event (register/poll/hit). It never records the
// secret key, the token, or interaction payloads beyond the short detail.
func (c *Client) log(ctx context.Context, action, outcome string) {
	c.logDetail(ctx, action, outcome, "")
}

func (c *Client) logDetail(ctx context.Context, action, outcome, detail string) {
	if c.audit == nil {
		return
	}
	sp, ok := audit.SpanFrom(ctx)
	if !ok {
		sp = audit.Span{ID: audit.NewSpanID(), Phase: "unknown"}
	}
	c.audit.Log(audit.Event{
		Phase: sp.Phase, Kind: "oast", SpanID: sp.ID, ParentID: sp.ParentID,
		Target: c.serverURL, Summary: "oast " + action, Detail: detail, Outcome: outcome,
	})
}

// randomToken returns n random bytes as lowercase hex (a DNS-safe label).
func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// rsaKeyPair generates the 2048-bit registration key pair and returns the
// public key as a PEM PKIX block. The wire form is base64(PEM): interactsh
// base64-decodes the "public-key" field and then PEM-parses the result, so a
// raw PEM block is rejected ("illegal base64 data at input byte 0").
func rsaKeyPair() (pubPEM string, priv *rsa.PrivateKey, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", nil, fmt.Errorf("oast: generate registration key pair: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", nil, fmt.Errorf("oast: encode registration public key: %w", err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return string(block), key, nil
}

// rsaDecrypt decodes a base64, RSA-PKCS1v15-encrypted secret key returned by
// the registration response. The error never quotes the ciphertext.
func rsaDecrypt(priv *rsa.PrivateKey, encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", errors.New("not base64")
	}
	dec, err := rsa.DecryptPKCS1v15(rand.Reader, priv, raw)
	if err != nil {
		return "", errors.New("not an RSA-encrypted secret")
	}
	return string(dec), nil
}
