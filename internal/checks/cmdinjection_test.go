package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers PR-3 test row C4 at the oracle level: (a) out-of-band
// callback hits via the `;` and `$()` shell variants, (b) the in-band exact
// nonce echo, (c) an input-echoing server (the nonce trap) never yields a
// finding, plus the mutating body/sleep-timing variants. The destructive GATE
// rows (zero probes without allow_destructive + an approved mutating item)
// live at the dispatch level in internal/agent/oast_tools_test.go.

// C4(a): the server "executes" the `; curl <callback>` composition — the
// hermetic stand-in is recording the callback on the fake collaborator. The
// oracle must return a verified critical command-injection finding naming the
// fired variant.
func TestCheckCommandInjection_OOBHitSeparatorVariant(t *testing.T) {
	col := newFakeCollaborator()
	var probes int
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		probes++
		v := r.URL.Query().Get("cmd")
		// A server that runs `...; curl <url>` performs exactly this fetch.
		if strings.Contains(v, "; curl ") {
			if m := fakeMarkerOf(v); m != "" {
				col.simulate("http", m)
			}
		}
		_, _ = w.Write([]byte("ping ok"))
	})
	f, err := CheckCommandInjection(context.Background(), eng, col, base+"/diag?cmd=127.0.0.1", "cmd", "")
	require.NoError(t, err)
	assert.Equal(t, ClassCommandInjection, f.Class)
	assert.Equal(t, "critical", f.Severity)
	assert.False(t, f.Unverified)
	require.Len(t, f.Evidence, 1)
	assert.Contains(t, f.Evidence[0].Note, "separator ;")
	assert.Contains(t, f.Evidence[0].Note, "curl")
	assert.Regexp(t, `marker m\d{7}`, f.Evidence[0].Note)
	// Family sizes are deterministic: 4 in-band echo probes + 12 OOB probes.
	assert.Equal(t, 17, probes, "one metacharacter-free control probe + the 16 OOB probes")
	require.Len(t, col.waitCalls, 1)
	assert.Len(t, col.waitCalls[0], 12, "one wait window covers all 12 OOB markers")
}

// C4(a): the same proof through the `$(...)` command-substitution variant and
// a DNS-only (ping) callback.
func TestCheckCommandInjection_OOBHitSubstAndDNS(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("host")
		// The server evaluates `$(ping -c 1 <hostname>)`: a DNS lookup only.
		if strings.Contains(v, "$(ping -c 1 ") {
			if m := fakeMarkerOf(v); m != "" {
				col.simulate("dns", m)
			}
		}
		_, _ = w.Write([]byte("ok"))
	})
	f, err := CheckCommandInjection(context.Background(), eng, col, base+"/lookup?host=example.com", "host", "")
	require.NoError(t, err)
	require.Equal(t, ClassCommandInjection, f.Class)
	assert.Contains(t, f.Evidence[0].Note, "command substitution $()")
	assert.Contains(t, f.Evidence[0].Note, "ping (dns)")
	assert.Contains(t, f.Evidence[0].Note, "dns interaction")
}

// C4(b): the in-band exact-nonce echo — the server runs `echo <nonce>` and
// prints ONLY the command output. Proof = the nonce appears while the payload
// literal does not; no collaborator wait is even needed.
func TestCheckCommandInjection_InBandExactNonceEcho(t *testing.T) {
	col := newFakeCollaborator()
	echoRe := regexp.MustCompile(`\$\(echo ([0-9a-f]{16})\)`)
	var probes int
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		probes++
		v := r.URL.Query().Get("q")
		if m := echoRe.FindStringSubmatch(v); m != nil {
			fmt.Fprintf(w, "result: %s\n", m[1]) // evaluated: output only, no literal
			return
		}
		_, _ = w.Write([]byte("result: q\n"))
	})
	f, err := CheckCommandInjection(context.Background(), eng, col, base+"/render?q=x", "q", "")
	require.NoError(t, err)
	require.Equal(t, ClassCommandInjection, f.Class)
	assert.Equal(t, "critical", f.Severity)
	assert.Contains(t, f.Evidence[0].Note, "exact nonce")
	assert.Equal(t, 4, probes, "one no-metacharacter control probe, then the $(echo) syntax (third variant) proves and returns")
	assert.Equal(t, 0, col.waits(), "an in-band proof never waits on the collaborator")
}

// C4(c): a server that merely echoes its input (the nonce trap) is NEVER
// flagged: the reflected payload literal embeds the nonce, and no callback is
// ever performed.
func TestCheckCommandInjection_EchoServerNoFinding(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		// Reflect the raw parameter back — including every payload literal.
		fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("cmd"))
	})
	f, err := CheckCommandInjection(context.Background(), eng, col, base+"/search?cmd=ls", "cmd", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "an echoing server must never produce a finding")
	assert.Empty(t, f.Evidence)
}

// The mutating BODY path proves through the same collaborator family: the
// server "executes" a `| wget <callback>` composition from a POST field.
func TestCheckCommandInjectionBody_OOBHit(t *testing.T) {
	col := newFakeCollaborator()
	var methods []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		v := r.PostFormValue("file") // decoded body field
		if strings.Contains(v, "| wget ") {
			if m := fakeMarkerOf(v); m != "" {
				col.simulate("http", m)
			}
		}
		_, _ = w.Write([]byte("ok"))
	})
	f, err := CheckCommandInjectionBody(context.Background(), eng, col, base+"/convert", "file", "POST", "")
	require.NoError(t, err)
	require.Equal(t, ClassCommandInjection, f.Class)
	assert.Equal(t, "critical", f.Severity)
	assert.Contains(t, f.Evidence[0].Note, "pipe |")
	assert.Contains(t, f.Evidence[0].Note, "wget")
	assert.Contains(t, f.Evidence[0].Request.Body, "file=", "the payload rides the urlencoded body field")
	for _, m := range methods {
		assert.Equal(t, "POST", m, "the body path must use the endpoint's mutating method")
	}
}

// The sleep-timing variant (mutating path only): two timing baselines, a
// `sleep` payload whose elapsed time exceeds the baselines by the configured
// minimum excess, REPRODUCED once. A vulnerable server that really sleeps is
// reported (high); probe counts stay bounded.
func TestCheckCommandInjectionBody_SleepTiming(t *testing.T) {
	// Shrink the timing constants for the test (production: sleep 8, excess 6).
	oldSleep, oldExcess := cmdiSleepSeconds, cmdiSleepMinExcessSeconds
	cmdiSleepSeconds, cmdiSleepMinExcessSeconds = 2, 1
	t.Cleanup(func() { cmdiSleepSeconds, cmdiSleepMinExcessSeconds = oldSleep, oldExcess })

	sleepRe := regexp.MustCompile(`sleep (\d+)`)
	t.Run("vulnerable", func(t *testing.T) {
		col := newFakeCollaborator()
		var slowProbes int
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			if m := sleepRe.FindStringSubmatch(r.PostFormValue("job")); m != nil {
				slowProbes++
				secs, _ := strconv.Atoi(m[1])
				time.Sleep(time.Duration(secs) * time.Second)
			}
			_, _ = w.Write([]byte("ok"))
		})
		f, err := CheckCommandInjectionBody(context.Background(), eng, col, base+"/task", "job", "POST", "")
		require.NoError(t, err)
		require.Equal(t, ClassCommandInjection, f.Class)
		assert.Equal(t, "high", f.Severity, "time-based proof reports high")
		assert.Contains(t, f.Evidence[0].Note, "reproduced")
		assert.Equal(t, 2, slowProbes, "exactly one slow probe plus its reproduction")
	})
	t.Run("healthy", func(t *testing.T) {
		col := newFakeCollaborator()
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok")) // ignores the body: no delay, no callback
		})
		f, err := CheckCommandInjectionBody(context.Background(), eng, col, base+"/task", "job", "POST", "")
		require.NoError(t, err)
		assert.Equal(t, "", f.Class, "a healthy server must never produce a timing finding")
	})
	t.Run("single slow response is not proof", func(t *testing.T) {
		col := newFakeCollaborator()
		var sleeps int
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			// Sleep on the FIRST sleep-payload only: the reproduction stays fast,
			// so the differential must NOT be reported (latency, not proof).
			if strings.Contains(r.PostFormValue("job"), "sleep ") && sleeps == 0 {
				sleeps++
				time.Sleep(2 * time.Second)
			}
			_, _ = w.Write([]byte("ok"))
		})
		f, err := CheckCommandInjectionBody(context.Background(), eng, col, base+"/task", "job", "POST", "")
		require.NoError(t, err)
		assert.Equal(t, "", f.Class, "an unreproduced delay is latency, not proof")
	})
}

// A nil collaborator is a hard error and the GET path sends zero probes.
func TestCheckCommandInjection_RequiresCollaborator(t *testing.T) {
	var probes int
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { probes++ })
	f, err := CheckCommandInjection(context.Background(), eng, nil, base+"/diag?cmd=x", "cmd", "")
	require.Error(t, err)
	assert.Equal(t, "", f.Class)
	assert.Equal(t, 0, probes)
}

// An empty param is refused.
func TestCheckCommandInjection_RequiresParam(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {})
	_, err := CheckCommandInjection(context.Background(), eng, col, base+"/diag", "", "")
	require.Error(t, err)
}

// A collaborator transport failure while waiting fails closed (error, no finding).
func TestCheckCommandInjection_CollaboratorFailureFailsClosed(t *testing.T) {
	col := newFakeCollaborator()
	col.waitErr = fmt.Errorf("oast: poll: server returned status 500")
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	f, err := CheckCommandInjection(context.Background(), eng, col, base+"/diag?cmd=x", "cmd", "")
	require.Error(t, err)
	assert.Equal(t, "", f.Class)
}

// The authenticated variant rides the PR-1 plumbing.
func TestCheckCommandInjection_AccountProbeCarriesCredentials(t *testing.T) {
	col := newFakeCollaborator()
	var auth string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if auth == "" {
			auth = r.Header.Get("Authorization")
		}
		v := r.URL.Query().Get("cmd")
		if strings.Contains(v, "; curl ") {
			if m := fakeMarkerOf(v); m != "" {
				col.simulate("http", m)
			}
		}
		_, _ = w.Write([]byte("ok"))
	})
	f, err := CheckCommandInjection(context.Background(), eng, col, base+"/diag?cmd=x", "cmd", "bob")
	require.NoError(t, err)
	require.Equal(t, ClassCommandInjection, f.Class)
	assert.Equal(t, "Bearer b", auth)
	assert.Contains(t, f.Evidence[0].Note, `probe sent as account "bob"`)
}

// P1 regression (OAST gate): a server that percent-encodes the reflected input
// makes the nonce visible while the payload literal is not — the old in-band
// proof fired a critical finding on a non-vulnerable endpoint. The control
// probe (no metacharacters) reveals this and family 1 stays inconclusive.
func TestCheckCommandInjection_InBandPercentEncodedReflectionNoFinding(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		// Reflected, but URL-encoded: "abc123" survives, "; echo abc123" does not.
		fmt.Fprintf(w, "<p>%s</p>", url.QueryEscape(r.URL.Query().Get("q")))
	})
	f, err := CheckCommandInjection(context.Background(), eng, col, base+"/search?q=ls", "q", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "percent-encoded reflection must never be read as command execution")
	assert.Empty(t, f.Evidence)
}

// P1 regression: the same trap with metacharacters stripped instead of encoded
// (the nonce is alphanumeric, so it survives; the separators do not).
func TestCheckCommandInjection_InBandStrippedMetacharsNoFinding(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		kept := strings.Map(func(rr rune) rune {
			if (rr >= 'a' && rr <= 'z') || (rr >= 'A' && rr <= 'Z') || (rr >= '0' && rr <= '9') || rr == ' ' {
				return rr
			}
			return -1
		}, v)
		fmt.Fprintf(w, "<p>%s</p>", kept)
	})
	f, err := CheckCommandInjection(context.Background(), eng, col, base+"/search?q=ls", "q", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "metacharacter stripping must never be read as command execution")
	assert.Empty(t, f.Evidence)
}

// The control probe costs exactly one request on the in-band path, and a
// genuine executing endpoint still proves afterward.
func TestCheckCommandInjection_InBandControlProbePrecedesProof(t *testing.T) {
	col := newFakeCollaborator()
	echoRe := regexp.MustCompile(`\$\(echo ([0-9a-f]{16})\)`)
	var controlSeen bool
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		if v == "ls" {
			return
		}
		if !strings.ContainsAny(v, ";|`$") {
			controlSeen = true // the metacharacter-free control arrives first
			return
		}
		if m := echoRe.FindStringSubmatch(v); m != nil {
			fmt.Fprintf(w, "out: %s\n", m[1])
		}
	})
	f, err := CheckCommandInjection(context.Background(), eng, col, base+"/ping?q=ls", "q", "")
	require.NoError(t, err)
	assert.True(t, controlSeen, "the control probe must be sent before the metacharacter variants")
	require.Equal(t, ClassCommandInjection, f.Class, "a genuinely executing endpoint still proves")
}
