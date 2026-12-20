package checks

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/oast"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers PR-3 test row C3: the SSRF oracle. (a) a server that
// fetches the param URL proves a verified High finding through the
// collaborator (DNS+HTTP hits); (b) a server that ignores the param never
// yields a finding; (c) the payload builder refuses internal/link-local/
// metadata addresses — hardcoded and exhaustively tested.

// C3(a): the vulnerable server "fetches" the injected collaborator URL (the
// hermetic stand-in for a real fetch is recording the interaction on the fake
// collaborator); the oracle must return a verified High ssrf finding with the
// correlation evidence.
func TestCheckSSRF_CollaboratorHitVerifiesHigh(t *testing.T) {
	col := newFakeCollaborator()
	var probes int
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		probes++
		fetched := r.URL.Query().Get("url")
		if strings.Contains(fetched, ".corr.oast.test") {
			// The server-side fetch resolves DNS and then issues the HTTP GET:
			// both interactions land on the collaborator for the same marker.
			if m := fakeMarkerOf(fetched); m != "" {
				col.simulate("dns", m)
				col.simulate("http", m)
			}
		}
		_, _ = w.Write([]byte("fetched ok"))
	})

	f, err := CheckSSRF(context.Background(), eng, col, base+"/fetch?url=http%3A%2F%2Fexample.com", "url", "")
	require.NoError(t, err)
	assert.Equal(t, ClassSSRF, f.Class)
	assert.Equal(t, "ssrf", f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.False(t, f.Unverified, "a collaborator hit is deterministic proof")
	assert.Equal(t, base+"/fetch?url=http%3A%2F%2Fexample.com", f.Endpoint)
	assert.NotEmpty(t, f.Consequence)
	assert.NotEmpty(t, f.Remediation)

	require.Len(t, f.Evidence, 1)
	ev := f.Evidence[0]
	assert.Equal(t, 1, probes, "exactly ONE GET probe is sent")
	assert.Contains(t, ev.Request.URL, ".corr.oast.test", "the probe carries the collaborator callback URL")
	assert.Contains(t, ev.Note, "dns", "the evidence names the interaction type")
	assert.Regexp(t, `marker m\d{7}`, ev.Note, "the evidence carries the correlation marker")

	// The first matching interaction (dns) wins deterministically.
	require.Len(t, col.waitCalls, 1)
	assert.Len(t, col.waitCalls[0], 1, "the wait covers exactly this probe's marker")
}

// An HTTP-only hit proves the finding equally (a DNS-blocked target still
// fetches the URL).
func TestCheckSSRF_HTTPHitVerifies(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if m := fakeMarkerOf(r.URL.Query().Get("target")); m != "" {
			col.simulate("http", m)
		}
		_, _ = w.Write([]byte("ok"))
	})
	f, err := CheckSSRF(context.Background(), eng, col, base+"/proxy?target=x", "target", "")
	require.NoError(t, err)
	require.Equal(t, ClassSSRF, f.Class)
	require.Len(t, f.Evidence, 1)
	assert.Contains(t, f.Evidence[0].Note, "http interaction")
}

// C3(b): a server that ignores the parameter never yields a finding — the wait
// window elapses with no interaction and the oracle reports NO signal (zero
// Finding, nil error), never a concern-grade guess.
func TestCheckSSRF_IgnoringServerNoFinding(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("static page, param ignored"))
	})
	f, err := CheckSSRF(context.Background(), eng, col, base+"/page?url=x", "url", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "no interaction means no finding")
	assert.Empty(t, f.Title)
	assert.Empty(t, f.Evidence)
	assert.Equal(t, 1, col.waits(), "the collaborator was polled through its wait window")
}

// A collaborator transport failure fails closed: an error, never a finding.
func TestCheckSSRF_CollaboratorFailureFailsClosed(t *testing.T) {
	col := newFakeCollaborator()
	col.waitErr = errors.New("oast: poll https://oast.test: server returned status 502")
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	f, err := CheckSSRF(context.Background(), eng, col, base+"/fetch?url=x", "url", "")
	require.Error(t, err)
	assert.Equal(t, "", f.Class)
	assert.Empty(t, f.Evidence)
}

// A nil collaborator is a hard error (the tool layer skips before reaching
// here; the oracle never guesses).
func TestCheckSSRF_NilCollaboratorErrors(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {})
	f, err := CheckSSRF(context.Background(), eng, nil, base+"/fetch?url=x", "url", "")
	require.Error(t, err)
	assert.Equal(t, "", f.Class)
}

// An empty param is refused.
func TestCheckSSRF_RequiresParam(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {})
	_, err := CheckSSRF(context.Background(), eng, col, base+"/fetch", "", "")
	require.Error(t, err)
}

// The authenticated variant rides the PR-1 plumbing: a non-empty accountID
// sends the probe with that account's credentials.
func TestCheckSSRF_AccountProbeCarriesCredentials(t *testing.T) {
	col := newFakeCollaborator()
	var auth string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if m := fakeMarkerOf(r.URL.Query().Get("url")); m != "" {
			col.simulate("http", m)
		}
		_, _ = w.Write([]byte("ok"))
	})
	f, err := CheckSSRF(context.Background(), eng, col, base+"/fetch?url=x", "url", "alice")
	require.NoError(t, err)
	assert.Equal(t, ClassSSRF, f.Class)
	assert.Equal(t, "Bearer a", auth, "the probe must carry alice's credential")
	assert.Contains(t, f.Evidence[0].Note, `probe sent as account "alice"`)
}

// An auth failure on the probe surfaces wrapped as httpengine.ErrAuthFailed so
// the dispatch layer can retry as the primary account.
func TestCheckSSRF_AuthFailureSurfacesForRetry(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	f, err := CheckSSRF(context.Background(), eng, col, base+"/fetch?url=x", "url", "")
	require.Error(t, err)
	assert.True(t, errors.Is(err, httpengine.ErrAuthFailed))
	assert.Equal(t, "", f.Class)
	assert.Equal(t, 0, col.waits(), "no collaborator wait after an auth failure")
}

// C3(c): the payload builder's hardcoded refusal list — internal, link-local,
// loopback, metadata and decorated forms are refused; public collaborator
// hosts are allowed. Exhaustive table.
func TestRefusedPayloadHost_InternalRangesRefused(t *testing.T) {
	refused := []string{
		// link-local / cloud metadata
		"169.254.169.254", "169.254.0.1", "169.254.255.255",
		// RFC1918
		"10.0.0.1", "10.255.255.255", "192.168.0.1", "192.168.255.255",
		"172.16.0.1", "172.31.255.255",
		// loopback
		"127.0.0.1", "127.1.2.3", "127.255.255.255", "localhost",
		// unspecified + CGNAT (incl. Alibaba metadata 100.100.100.200)
		"0.0.0.0", "0.1.2.3", "100.64.0.1", "100.100.100.200", "100.127.255.255",
		// IPv6 loopback / ULA / link-local
		"::1", "fc00::1", "fd12:3456::1", "fe80::1",
		// IPv4-mapped IPv6 forms
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:192.168.1.1",
		// metadata hostnames
		"metadata", "metadata.google.internal", "metadata.goog", "instance-data",
		// decorated / port forms a payload builder could still emit
		"m0000001.corr.127.0.0.1", "m0000001.corr.169.254.169.254",
		"x.10.0.0.1", "[::1]:443", "127.0.0.1:8080", "sub.metadata.google.internal",
		"",
	}
	for _, h := range refused {
		assert.NotEmptyf(t, refusedPayloadHost(h), "host %q must be refused", h)
	}

	allowed := []string{
		"oast.pro", "oast.example.com", "8.8.8.8", "1.1.1.1",
		"172.32.0.1", // just outside 172.16/12
		"11.0.0.1",   // just outside 10/8
		"192.169.0.1", "169.255.0.1", "100.128.0.1", "9.255.255.255",
		"m0000001.corr.oast.test", "abc.def.gh",
		"notlocalhost.example.com", "metadata.example.org", // look-alikes that are NOT the metadata services
		"oast.test:8443",
	}
	for _, h := range allowed {
		assert.Emptyf(t, refusedPayloadHost(h), "host %q must be allowed", h)
	}
}

// The refusal is enforced at payload-BUILD time: a collaborator whose base host
// is internal/link-local/metadata makes every OOB oracle refuse before any
// probe reaches the target.
func TestNewOOBPayload_RefusesInternalCollaborator(t *testing.T) {
	for _, base := range []string{"169.254.169.254", "127.0.0.1", "10.1.2.3", "::1", "metadata.google.internal", "localhost"} {
		col := newFakeCollaborator()
		col.baseHost = base
		_, err := newOOBPayload(col)
		require.Errorf(t, err, "collaborator base %q must be refused", base)
		assert.Contains(t, err.Error(), "refusing to emit an out-of-band payload")
	}

	// CheckSSRF surfaces the refusal as an error and sends ZERO probes.
	col := newFakeCollaborator()
	col.baseHost = "169.254.169.254"
	var probes int
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { probes++ })
	f, err := CheckSSRF(context.Background(), eng, col, base+"/fetch?url=x", "url", "")
	require.Error(t, err)
	assert.Equal(t, "", f.Class)
	assert.Equal(t, 0, probes, "the refusal must precede any probe")
}

// ssrfParamNames covers exactly the documented URL-ish list.
func TestSSRFParamNames(t *testing.T) {
	for _, name := range []string{"url", "uri", "src", "redirect", "next", "dest", "host", "domain",
		"callback", "return", "image", "feed", "proxy", "target", "path"} {
		assert.Truef(t, SSRFParamNames(name), "%q must be a URL-ish SSRF candidate", name)
		assert.Truef(t, SSRFParamNames(strings.ToUpper(name)), "%q match must be case-insensitive", name)
	}
	for _, name := range []string{"q", "id", "page", "cmd", "file", "name"} {
		assert.Falsef(t, SSRFParamNames(name), "%q must NOT be a URL-ish SSRF candidate", name)
	}
}

// The compile-time contract: the production client satisfies the same seam the
// oracles consume.
var _ oast.Collaborator = (*fakeCollaborator)(nil)

// P2 regression (OAST gate): permissive address spellings must be refused as
// payload hosts — decimal, octal, hex, short forms and "::" all resolve to
// internal addresses on real stacks, and an OOB payload must never carry an
// address literal at all (the collaborator is addressed by DNS name).
func TestRefusedPayloadHost_PermissiveEncodings(t *testing.T) {
	for _, host := range []string{
		"2130706433",      // decimal 127.0.0.1
		"0177.0.0.1",      // octal
		"0x7f000001",      // hex
		"0x7f.0.0.1",      // mixed hex labels
		"127.1",           // short form
		"10.1",            // short form
		"169.254.169.254", // metadata
		"::",              // unspecified
		"::1",             // loopback
		"[::]",            // bracketed unspecified
		"0",               // "this" network
		"0.0.0.0",
	} {
		assert.NotEmpty(t, refusedPayloadHost(host), "host %q must be refused as a payload host", host)
	}
	// DNS names (the real collaborator shape) stay allowed.
	for _, host := range []string{
		"abc123.oast.pro",
		"c1a2b3.oast.fun",
		"xyz78.interact.sh",
	} {
		assert.Empty(t, refusedPayloadHost(host), "DNS collaborator host %q must be allowed", host)
	}
}
