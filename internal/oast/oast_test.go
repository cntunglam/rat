package oast

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/cntunglam/rat/internal/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the PR-3 test row C1: the self-contained interactsh-wire
// client against a FAKE interactsh server (httptest) — register, poll-with-hit,
// poll-timeout, server 5xx, malformed poll JSON, and the secret-key hygiene
// invariant (errors and audit events never contain the secret key).

// fakeInteractsh is a hermetic stand-in for an interactsh server: it accepts
// /register and /poll, records what it saw, and serves interactions the test
// queues via QueueDNS / QueueHTTP.
type fakeInteractsh struct {
	mu sync.Mutex

	// behavior knobs
	registerStatus int    // 0 => 200
	registerBody   string // non-empty => respond with this raw body (malformed cases)
	pollStatus     int    // 0 => 200
	pollBody       string // non-empty => respond with this raw body (malformed JSON)
	encryptSecret  bool   // RSA-encrypt the returned secret key like the public servers

	// recorded wire traffic
	registered     []registration
	pollQueries    []map[string][]string
	authHeaders    []string
	registeredKeys map[string]*rsa.PublicKey

	// queued interactions served by /poll (drained once served)
	dns  []fakeDNS
	http []fakeHTTP
}

type fakeDNS struct {
	Subdomain string `json:"subdomain"`
	Type      string `json:"type"`
}

type fakeHTTP struct {
	Endpoint   string `json:"endpoint"`
	RawRequest string `json:"raw_request"`
}

func newFakeInteractsh(t *testing.T) (*fakeInteractsh, *httptest.Server) {
	t.Helper()
	f := &fakeInteractsh{registeredKeys: map[string]*rsa.PublicKey{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeInteractsh) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if auth := r.Header.Get("Authorization"); auth != "" {
		f.authHeaders = append(f.authHeaders, auth)
	}
	switch {
	case r.URL.Path == "/register":
		var reg registration
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &reg); err != nil {
			http.Error(w, "bad registration", http.StatusBadRequest)
			return
		}
		f.registered = append(f.registered, reg)
		if raw, derr := base64.StdEncoding.DecodeString(reg.PublicKey); derr == nil {
			if block, _ := pem.Decode(raw); block != nil {
				if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
					f.registeredKeys[reg.CorrelationID] = pub.(*rsa.PublicKey)
				}
			}
		}
		status := f.registerStatus
		if status == 0 {
			status = http.StatusOK
		}
		if f.registerBody != "" {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(f.registerBody))
			return
		}
		secret := reg.SecretKey
		if f.encryptSecret {
			pub := f.registeredKeys[reg.CorrelationID]
			if pub == nil {
				http.Error(w, "no public key", http.StatusBadRequest)
				return
			}
			enc, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte(reg.SecretKey))
			if err != nil {
				http.Error(w, "encrypt failed", http.StatusInternalServerError)
				return
			}
			secret = base64.StdEncoding.EncodeToString(enc)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(registrationResponse{Status: status == http.StatusOK, CorrelationID: reg.CorrelationID, SecretKey: secret})
	case r.URL.Path == "/poll":
		f.pollQueries = append(f.pollQueries, r.URL.Query())
		status := f.pollStatus
		if status == 0 {
			status = http.StatusOK
		}
		if f.pollBody != "" {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(f.pollBody))
			return
		}
		resp := pollResponse{}
		for _, d := range f.dns {
			resp.DNS = append(resp.DNS, struct {
				Type      string `json:"type"`
				Subdomain string `json:"subdomain"`
			}{Type: d.Type, Subdomain: d.Subdomain})
		}
		for _, h := range f.http {
			resp.HTTP = append(resp.HTTP, struct {
				Endpoint   string `json:"endpoint"`
				RawRequest string `json:"raw_request"`
			}{Endpoint: h.Endpoint, RawRequest: h.RawRequest})
		}
		f.dns, f.http = nil, nil // drained: each interaction is served once
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(resp)
	default:
		http.NotFound(w, r)
	}
}

// QueueDNS queues a DNS interaction for marker under correlation-id cid.
func (f *fakeInteractsh) QueueDNS(cid, marker string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dns = append(f.dns, fakeDNS{Subdomain: marker + "." + cid, Type: "A"})
}

// QueueHTTP queues an HTTP interaction whose endpoint embeds marker.cid.host.
func (f *fakeInteractsh) QueueHTTP(cid, marker, host string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	full := marker + "." + cid + "." + host
	f.http = append(f.http, fakeHTTP{
		Endpoint:   "http://" + full + "/some/path",
		RawRequest: "GET /some/path HTTP/1.1\r\nHost: " + full + "\r\n\r\n",
	})
}

func (f *fakeInteractsh) registrations() []registration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]registration(nil), f.registered...)
}

func (f *fakeInteractsh) pollCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pollQueries)
}

// secretOf returns the secret key the client submitted at registration.
func (f *fakeInteractsh) secretOf(t *testing.T) string {
	t.Helper()
	regs := f.registrations()
	require.Len(t, regs, 1, "exactly one registration must reach the fake server")
	require.NotEmpty(t, regs[0].SecretKey)
	return regs[0].SecretKey
}

func testConfig(url string) Config {
	return Config{ServerURL: url, PollInterval: 10 * time.Millisecond, Wait: 150 * time.Millisecond}
}

func TestRegister_ParsesCorrelationAndSecret(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	c, err := Register(context.Background(), testConfig(srv.URL))
	require.NoError(t, err)
	require.NotNil(t, c)

	regs := f.registrations()
	require.Len(t, regs, 1)
	assert.NotEmpty(t, regs[0].CorrelationID)
	assert.NotEmpty(t, regs[0].SecretKey)
	decoded, derr := base64.StdEncoding.DecodeString(regs[0].PublicKey)
	require.NoError(t, derr, "the public key field must be base64 (interactsh decodes then PEM-parses)")
	assert.Contains(t, string(decoded), "BEGIN PUBLIC KEY")
	assert.Equal(t, regs[0].CorrelationID, c.CorrelationID())
	// The plaintext-echo server: the client keeps the submitted secret.
	assert.Equal(t, regs[0].SecretKey, c.secretKey)
	assert.Equal(t, srv.URL, c.ServerURL())
}

func TestRegister_DecryptsEncryptedSecret(t *testing.T) {
	// The public interactsh servers return the secret key RSA-encrypted with
	// the submitted public key; the client must decrypt it (wire compatibility).
	f, srv := newFakeInteractsh(t)
	f.encryptSecret = true
	c, err := Register(context.Background(), testConfig(srv.URL))
	require.NoError(t, err)
	assert.Equal(t, f.secretOf(t), c.secretKey, "the decrypted secret must equal the submitted secret")
}

func TestRegister_SendsTokenAsAuthorizationHeader(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	cfg := testConfig(srv.URL)
	cfg.Token = "tok-from-env"
	c, err := Register(context.Background(), cfg)
	require.NoError(t, err)
	require.NotNil(t, c)
	f.mu.Lock()
	headers := append([]string(nil), f.authHeaders...)
	f.mu.Unlock()
	assert.Equal(t, []string{"tok-from-env"}, headers, "register must carry the token")

	// Polls carry it too.
	_, _ = c.WaitForHits(context.Background(), []string{"m1"})
	f.mu.Lock()
	defer f.mu.Unlock()
	assert.Greater(t, len(f.authHeaders), 1, "poll must carry the token")
	for _, h := range f.authHeaders {
		assert.Equal(t, "tok-from-env", h)
	}
}

func TestRegister_FailClosedOn5xx(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	f.registerStatus = http.StatusInternalServerError
	c, err := Register(context.Background(), testConfig(srv.URL))
	assert.Nil(t, c, "a 5xx registration must fail closed")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "500")
}

func TestRegister_FailClosedOnMalformedResponse(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	// Neither an echo nor an explicit success: a broken/unknown reply shape.
	f.registerBody = `{"foo":"bar"}`
	c, err := Register(context.Background(), testConfig(srv.URL))
	assert.Nil(t, c)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "malformed registration response")
}

func TestRegister_FailClosedOnTransportError(t *testing.T) {
	// A server that is unreachable (closed listener) must fail closed.
	_, srv := newFakeInteractsh(t)
	url := srv.URL
	srv.Close()
	c, err := Register(context.Background(), testConfig(url))
	assert.Nil(t, c)
	require.Error(t, err, "a transport failure must fail closed")
	assert.Contains(t, err.Error(), "oast: register")
}

func TestRegister_RejectsInvalidServerURL(t *testing.T) {
	for _, raw := range []string{"", "oast.example.com", "ftp://oast.example.com", "://x"} {
		c, err := Register(context.Background(), testConfig(raw))
		assert.Nil(t, c)
		require.Error(t, err, "server_url %q must be refused", raw)
		assert.Contains(t, err.Error(), "invalid collaborator server_url")
	}
}

func TestWaitForHits_DNSAndHTTPHits(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	c, err := Register(context.Background(), testConfig(srv.URL))
	require.NoError(t, err)

	// A DNS hit for marker m1 and an HTTP hit for marker m2 are both returned
	// with their type and marker.
	f.QueueDNS(c.CorrelationID(), "m1")
	f.QueueHTTP(c.CorrelationID(), "m2", "oast.test")

	h1, err := c.WaitForHits(context.Background(), []string{"m1"})
	require.NoError(t, err)
	assert.Equal(t, "dns", h1.Type)
	assert.Equal(t, "m1", h1.Marker)
	assert.Equal(t, "m1."+c.CorrelationID(), h1.Detail)

	f.QueueHTTP(c.CorrelationID(), "m2", "oast.test")
	h2, err := c.WaitForHits(context.Background(), []string{"other", "m2"})
	require.NoError(t, err)
	assert.Equal(t, "http", h2.Type)
	assert.Equal(t, "m2", h2.Marker)
	assert.NotEmpty(t, h2.Detail)
}

func TestWaitForHits_TimeoutIsTyped(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	cfg := testConfig(srv.URL)
	cfg.Wait = 60 * time.Millisecond
	c, err := Register(context.Background(), cfg)
	require.NoError(t, err)

	_, err = c.WaitForHits(context.Background(), []string{"nomatch"})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrTimeout, "an elapsed wait window with successful polls is the typed ErrTimeout")
	assert.GreaterOrEqual(t, f.pollCount(), 2, "the window must have polled more than once")
}

func TestWaitForHits_Poll5xxFailsClosed(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	c, err := Register(context.Background(), testConfig(srv.URL))
	require.NoError(t, err)
	f.mu.Lock()
	f.pollStatus = http.StatusBadGateway
	f.mu.Unlock()

	_, err = c.WaitForHits(context.Background(), []string{"m1"})
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrTimeout, "a 5xx poll is a transport failure, not a timeout")
	assert.Contains(t, err.Error(), "502")
}

func TestWaitForHits_MalformedPollJSONFailsClosed(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	c, err := Register(context.Background(), testConfig(srv.URL))
	require.NoError(t, err)
	f.mu.Lock()
	f.pollBody = `{"dns": [broken`
	f.mu.Unlock()

	_, err = c.WaitForHits(context.Background(), []string{"m1"})
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrTimeout)
	assert.Contains(t, err.Error(), "malformed response")
}

func TestErrors_NeverContainSecretKey(t *testing.T) {
	// Across every failure mode (register 5xx, poll 5xx, malformed poll,
	// transport failure) the error strings must never embed the secret key:
	// the poll URL carries it as a query parameter, so a raw *url.Error would
	// leak it.
	t.Run("poll-5xx", func(t *testing.T) {
		f, srv := newFakeInteractsh(t)
		c, err := Register(context.Background(), testConfig(srv.URL))
		require.NoError(t, err)
		secret := f.secretOf(t)
		f.mu.Lock()
		f.pollStatus = http.StatusInternalServerError
		f.mu.Unlock()
		_, err = c.WaitForHits(context.Background(), []string{"m1"})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), secret)
	})
	t.Run("poll-transport", func(t *testing.T) {
		f, srv := newFakeInteractsh(t)
		c, err := Register(context.Background(), testConfig(srv.URL))
		require.NoError(t, err)
		secret := f.secretOf(t)
		srv.Close() // the poll now hits a dead listener: a transport error
		_, err = c.WaitForHits(context.Background(), []string{"m1"})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), secret, "the sanitized transport error must not carry the poll URL")
		assert.NotContains(t, err.Error(), "secret-key=", "no query parameter may leak")
	})
}

// sinkAudit records audit events for the register/poll/hit assertions.
type sinkAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *sinkAudit) Log(e audit.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
}

func (s *sinkAudit) all() []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.Event(nil), s.events...)
}

func TestAudit_RegisterPollHitEvents(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	sink := &sinkAudit{}
	cfg := testConfig(srv.URL)
	cfg.Audit = sink
	c, err := Register(context.Background(), cfg)
	require.NoError(t, err)

	marker, err := c.NewMarker()
	require.NoError(t, err)
	f.QueueDNS(c.CorrelationID(), marker)
	hit, err := c.WaitForHits(context.Background(), []string{marker})
	require.NoError(t, err)
	require.Equal(t, marker, hit.Marker)

	events := sink.all()
	var sawRegister, sawPoll, sawHit bool
	secret := f.secretOf(t)
	for _, e := range events {
		assert.Equal(t, "oast", e.Kind)
		switch e.Summary {
		case "oast register":
			sawRegister = true
		case "oast poll":
			sawPoll = true
		case "oast hit":
			sawHit = true
			assert.Contains(t, e.Detail, marker)
			assert.Contains(t, e.Detail, "dns")
		}
		// The secret key must appear in NO audit field.
		for _, field := range []string{e.Target, e.Summary, e.Detail, e.Outcome} {
			assert.NotContains(t, field, secret)
		}
	}
	assert.True(t, sawRegister, "a register event must be logged")
	assert.True(t, sawPoll, "poll events must be logged")
	assert.True(t, sawHit, "a hit event must be logged")
}

func TestPayloadURLAndCallbackHost(t *testing.T) {
	_, srv := newFakeInteractsh(t)
	c, err := Register(context.Background(), testConfig(srv.URL))
	require.NoError(t, err)

	marker, err := c.NewMarker()
	require.NoError(t, err)
	assert.Len(t, marker, 16)

	payload, err := c.PayloadURL(marker)
	require.NoError(t, err)
	assert.Equal(t, "http://"+marker+"."+c.CorrelationID()+"."+c.host+"/", payload)

	host, err := c.CallbackHost(marker)
	require.NoError(t, err)
	assert.Equal(t, marker+"."+c.CorrelationID()+"."+c.BaseHost(), host)

	// A marker that is not a DNS-safe label is refused (no extra hostnames can
	// be steered into a payload).
	_, err = c.PayloadURL("evil.example.com/x")
	assert.Error(t, err)
	_, err = c.CallbackHost("")
	assert.Error(t, err)
}

// The reference interactsh servers answer {"message":"registration successful"}
// only — no correlation-id/secret-key echo. The client keeps the values it
// generated and treats the reply as success (verified live against oast.pro).
func TestRegister_AcceptsReferenceMessageOnlyReply(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	f.registerBody = `{"message":"registration successful"}`
	c, err := Register(context.Background(), testConfig(srv.URL))
	require.NoError(t, err)
	require.NotNil(t, c)
	// The id/secret the client generated are used for polling.
	assert.NotEmpty(t, c.CorrelationID())
	assert.NotEmpty(t, c.secretKey)
}

// A bare success status (no message, no echo) is also accepted.
func TestRegister_AcceptsStatusOnlyReply(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	f.registerBody = `{"status":true}`
	c, err := Register(context.Background(), testConfig(srv.URL))
	require.NoError(t, err)
	assert.NotNil(t, c)
}

// The poll query parameters are id/secret (reference interactsh), verified live
// against oast.pro: correlation-id/secret-key answers 400 "no id specified".
func TestPoll_UsesIdAndSecretQueryParameters(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	c, err := Register(context.Background(), testConfig(srv.URL))
	require.NoError(t, err)
	_, err = c.WaitForHits(context.Background(), []string{"abc123"})
	require.ErrorIs(t, err, ErrTimeout)
	require.NotEmpty(t, f.pollQueries)
	q := f.pollQueries[0]
	assert.NotEmpty(t, q["id"], "poll must send id=<correlation-id>")
	assert.NotEmpty(t, q["secret"], "poll must send secret=<secret-key>")
}

// A reply carrying the reference servers' encrypted envelope (data + aes_key)
// must surface ErrEncryptedEnvelope instead of reading as "no interaction".
func TestPoll_EncryptedEnvelopeIsReportedNotSilent(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	f.pollBody = `{"data":"Zm9v","extra":null,"aes_key":"YmFy"}`
	c, err := Register(context.Background(), testConfig(srv.URL))
	require.NoError(t, err)
	_, err = c.WaitForHits(context.Background(), []string{"abc123"})
	require.ErrorIs(t, err, ErrEncryptedEnvelope)
}

// WaitForHitsWithin bounds one call by the caller's window: our own expiry is
// reported as ErrTimeout (the "no interaction" contract), not a ctx error.
func TestWaitForHitsWithin_BoundedWindow(t *testing.T) {
	f, srv := newFakeInteractsh(t)
	f.pollBody = `{"dns":[],"http":[],"smtp":[]}`
	c, err := Register(context.Background(), testConfig(srv.URL))
	require.NoError(t, err)

	start := time.Now()
	hit, err := c.WaitForHitsWithin(context.Background(), []string{"abc123"}, 150*time.Millisecond)
	require.ErrorIs(t, err, ErrTimeout)
	assert.Empty(t, hit.Marker)
	assert.Less(t, time.Since(start), 2*time.Second, "the caller's short window must bound the wait")

	// A window at or above the configured wait keeps the normal behaviour.
	f.pollBody = "" // back to queue-built responses
	f.QueueDNS(c.CorrelationID(), "abc123")
	hit, err = c.WaitForHitsWithin(context.Background(), []string{"abc123"}, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, "abc123", hit.Marker)
}
