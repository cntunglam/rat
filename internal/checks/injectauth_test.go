package checks

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the authenticated-injection plumbing of the nine
// account-aware check funcs (PR-1 test rows A1, A2, A5):
//   - A1: every probe of every check carries the named account's credentials.
//   - A2: the anonymous default (accountID == "") is byte-identical to the
//     pre-account behavior — pinned by golden request sequences recorded from
//     the pre-change code.
//   - A5: a finding from an authenticated probe records the acting identity in
//     its evidence notes while the captured request/response bytes stay raw.

// injectionRun runs one of the nine account-aware injection checks against a
// per-check URL under base, acting as accountID.
type injectionRun func(ctx context.Context, eng *httpengine.Engine, base, accountID string)

// injectionCheckRuns enumerates the nine account-aware checks with the same
// probe URLs the golden sequences were recorded with.
var injectionCheckRuns = []struct {
	name string
	run  injectionRun
}{
	{"CheckSQLi", func(ctx context.Context, eng *httpengine.Engine, base, acct string) {
		_, _ = CheckSQLi(ctx, eng, base+"/item?id=1", "id", acct)
	}},
	{"CheckSQLiBody", func(ctx context.Context, eng *httpengine.Engine, base, acct string) {
		_, _ = CheckSQLiBody(ctx, eng, base+"/session", "user", "POST", acct)
	}},
	{"CheckReflectedXSS", func(ctx context.Context, eng *httpengine.Engine, base, acct string) {
		_, _ = CheckReflectedXSS(ctx, eng, base+"/page?q=x", "q", acct)
	}},
	{"CheckSSTI", func(ctx context.Context, eng *httpengine.Engine, base, acct string) {
		_, _ = CheckSSTI(ctx, eng, base+"/greet?name=x", "name", acct)
	}},
	{"CheckSSTIBody", func(ctx context.Context, eng *httpengine.Engine, base, acct string) {
		_, _ = CheckSSTIBody(ctx, eng, base+"/search", "q", "POST", acct)
	}},
	{"CheckNoSQLi", func(ctx context.Context, eng *httpengine.Engine, base, acct string) {
		_, _ = CheckNoSQLi(ctx, eng, base+"/users?id=1", "id", acct)
	}},
	{"CheckNoSQLiBody", func(ctx context.Context, eng *httpengine.Engine, base, acct string) {
		_, _ = CheckNoSQLiBody(ctx, eng, base+"/session", "user", "POST", acct)
	}},
	{"CheckCRLF", func(ctx context.Context, eng *httpengine.Engine, base, acct string) {
		_, _ = CheckCRLF(ctx, eng, base+"/page?lang=en", "lang", acct)
	}},
	{"CheckOpenRedirect", func(ctx context.Context, eng *httpengine.Engine, base, acct string) {
		_, _ = CheckOpenRedirect(ctx, eng, base+"/go?url=x", "url", acct)
	}},
}

// recordRequests returns a static-200 handler that appends one wire-faithful
// line per request (raw request URI, request headers that matter for identity,
// raw body) to lines.
func recordRequests(lines *[]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		*lines = append(*lines, fmt.Sprintf("%s %s ct=%q auth=%q cookie=%q body=%q",
			r.Method, r.RequestURI, r.Header.Get("Content-Type"), r.Header.Get("Authorization"), r.Header.Get("Cookie"), string(body)))
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}
}

// goldenNormalize replaces ONLY the per-run random tokens (XSS tag nonce,
// CRLF nonce, open-redirect marker host, SSTI factors) with placeholders: they
// are re-drawn on every run by design, everything else in a request line must
// match byte-for-byte.
var goldenNormalize = []func(string) string{
	func(s string) string { return regexp.MustCompile(`xss[0-9a-f]{16}`).ReplaceAllString(s, "xss{HEX}") },
	func(s string) string {
		return regexp.MustCompile(`ratunion[0-9a-f]{16}`).ReplaceAllString(s, "ratunion{HEX}")
	},
	func(s string) string {
		return regexp.MustCompile(`(X-Aipentest-CRLF%3A\+)[0-9a-f]{16}`).ReplaceAllString(s, "${1}{HEX}")
	},
	func(s string) string {
		return regexp.MustCompile(`[0-9a-f]{16}\.aipentest\.example`).ReplaceAllString(s, "{HEX}.aipentest.example")
	},
	func(s string) string { return regexp.MustCompile(`\d+%2A\d+`).ReplaceAllString(s, "N%2AN") },
}

func normalizeMarkers(s string) string {
	for _, n := range goldenNormalize {
		s = n(s)
	}
	return s
}

// goldenAnonymousSequences pins the EXACT request sequence each check sends
// when accountID == "". Its identity-bearing shape was recorded from the
// pre-account (main @ 9b6c3c1) code against the same static-200 server; the
// payload families added since (the numeric boolean and UNION SQLi families, the
// SSTI dialects, the open-redirect variants) EXTEND the sequences, and every
// extension must keep the properties this golden protects: no credential header,
// no cookie, the exact wire encoding, the same method and body shape — modulo the
// per-run random markers. Any other drift in the anonymous default (a missing
// probe, a changed encoding, a leaked credential) fails this golden.
var goldenAnonymousSequences = map[string][]string{
	"CheckSQLi": {
		`GET /item?id=1 ct="" auth="" cookie="" body=""`,
		`GET /item?id=1%27 ct="" auth="" cookie="" body=""`,
		`GET /item?id=1 ct="" auth="" cookie="" body=""`,
		`GET /item?id=1%2B0 ct="" auth="" cookie="" body=""`,
		`GET /item?id=1+AND+1%3D1 ct="" auth="" cookie="" body=""`,
		`GET /item?id=1+AND+1%3D2 ct="" auth="" cookie="" body=""`,
		`GET /item?id=1%27+AND+%271%27%3D%271 ct="" auth="" cookie="" body=""`,
		`GET /item?id=1%27+AND+%271%27%3D%272 ct="" auth="" cookie="" body=""`,
		`GET /item?id=1+UNION+SELECT+%27ratunion{HEX}%27+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1%27+UNION+SELECT+%27ratunion{HEX}%27+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1+UNION+SELECT+%27ratunion{HEX}%27%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL+--+ ct="" auth="" cookie="" body=""`,
		`GET /item?id=1%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL+--+ ct="" auth="" cookie="" body=""`,
	},
	"CheckSQLiBody": {
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user="`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=%27"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user="`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=%27+AND+%271%27%3D%271"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=%27+AND+%271%27%3D%272"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=%2B0"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=+AND+1%3D1"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=+AND+1%3D2"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=%27+UNION+SELECT+%27ratunion{HEX}%27+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=+UNION+SELECT+%27ratunion{HEX}%27+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=+UNION+SELECT+%27ratunion{HEX}%27%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=%27+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL+--+"`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user=+UNION+SELECT+%27ratunion{HEX}%27%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL%2CNULL+--+"`,
	},
	"CheckReflectedXSS": {
		`GET /page?q=x ct="" auth="" cookie="" body=""`,
		`GET /page?q=%22%3E%3Cxss{HEX}%3E ct="" auth="" cookie="" body=""`,
	},
	"CheckSSTI": {
		`GET /greet?name=x ct="" auth="" cookie="" body=""`,
		`GET /greet?name=%24%7BN%2AN%7D ct="" auth="" cookie="" body=""`,
		`GET /greet?name=%7B%7BN%2AN%7D%7D ct="" auth="" cookie="" body=""`,
		`GET /greet?name=%3C%25%3D+N%2AN+%25%3E ct="" auth="" cookie="" body=""`,
		`GET /greet?name=%23%7BN%2AN%7D ct="" auth="" cookie="" body=""`,
		`GET /greet?name=%7BN%2AN%7D ct="" auth="" cookie="" body=""`,
		`GET /greet?name=%2A%7BN%2AN%7D ct="" auth="" cookie="" body=""`,
		`GET /greet?name=%7B%7B7%2A%277%27%7D%7D ct="" auth="" cookie="" body=""`,
	},
	"CheckSSTIBody": {
		`POST /search ct="application/x-www-form-urlencoded" auth="" cookie="" body="q="`,
		`POST /search ct="application/x-www-form-urlencoded" auth="" cookie="" body="q=%24%7BN%2AN%7D"`,
		`POST /search ct="application/x-www-form-urlencoded" auth="" cookie="" body="q=%7B%7BN%2AN%7D%7D"`,
		`POST /search ct="application/x-www-form-urlencoded" auth="" cookie="" body="q=%3C%25%3D+N%2AN+%25%3E"`,
		`POST /search ct="application/x-www-form-urlencoded" auth="" cookie="" body="q=%23%7BN%2AN%7D"`,
		`POST /search ct="application/x-www-form-urlencoded" auth="" cookie="" body="q=%7BN%2AN%7D"`,
		`POST /search ct="application/x-www-form-urlencoded" auth="" cookie="" body="q=%2A%7BN%2AN%7D"`,
		`POST /search ct="application/x-www-form-urlencoded" auth="" cookie="" body="q=%7B%7B7%2A%277%27%7D%7D"`,
	},
	"CheckNoSQLi": {
		`GET /users?id=1 ct="" auth="" cookie="" body=""`,
		`GET /users?id=1 ct="" auth="" cookie="" body=""`,
		`GET /users?id%5B%24eq%5D=1 ct="" auth="" cookie="" body=""`,
		`GET /users?id%5B%24ne%5D=1 ct="" auth="" cookie="" body=""`,
	},
	"CheckNoSQLiBody": {
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user="`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user="`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user%5B%24eq%5D="`,
		`POST /session ct="application/x-www-form-urlencoded" auth="" cookie="" body="user%5B%24ne%5D="`,
	},
	"CheckCRLF": {
		`GET /page?lang=en ct="" auth="" cookie="" body=""`,
		`GET /page?lang=en%0D%0AX-Aipentest-CRLF%3A+{HEX} ct="" auth="" cookie="" body=""`,
	},
	"CheckOpenRedirect": {
		`GET /go?url=https%3A%2F%2F{HEX}.aipentest.example%2F ct="" auth="" cookie="" body=""`,
		`GET /go?url=%2F%2F{HEX}.aipentest.example%2F ct="" auth="" cookie="" body=""`,
		`GET /go?url=https%3A%2F{HEX}.aipentest.example%2F ct="" auth="" cookie="" body=""`,
		`GET /go?url=https%3A%5C%2F%5C%2F{HEX}.aipentest.example%2F ct="" auth="" cookie="" body=""`,
	},
}

// A2: the anonymous default is byte-identical to the pre-change behavior.
func TestInjectionChecks_AnonymousRequestSequenceGolden(t *testing.T) {
	for _, tc := range injectionCheckRuns {
		t.Run(tc.name, func(t *testing.T) {
			var lines []string
			eng, base := engineFor(t, recordRequests(&lines))
			tc.run(context.Background(), eng, base, "")
			got := make([]string, 0, len(lines))
			for _, l := range lines {
				got = append(got, normalizeMarkers(l))
			}
			assert.Equal(t, goldenAnonymousSequences[tc.name], got,
				`accountID=="" must reproduce the pre-account request sequence byte-for-byte (modulo per-run random markers), with no credential headers`)
		})
	}
}

// A1: with accountID set, EVERY probe of EVERY check carries that account's
// Authorization header (per-account: alice → "Bearer a", bob → "Bearer b").
func TestInjectionChecks_AccountProbesCarryAccountAuth(t *testing.T) {
	for _, tc := range injectionCheckRuns {
		t.Run(tc.name, func(t *testing.T) {
			for _, acct := range []struct{ id, want string }{{"alice", "Bearer a"}, {"bob", "Bearer b"}} {
				var lines []string
				eng, base := engineFor(t, recordRequests(&lines))
				tc.run(context.Background(), eng, base, acct.id)
				require.NotEmpty(t, lines, "%s must send at least one probe", tc.name)
				for _, l := range lines {
					assert.Contains(t, l, `auth="`+acct.want+`"`,
						"every %s probe as account %s must carry that account's Authorization header (line: %s)", tc.name, acct.id, l)
				}
			}
		})
	}
}

// The value-returning checks surface a baseline auth failure as a wrapped
// httpengine.ErrAuthFailed so the tool dispatch layer can decide to retry as a
// configured account; the oracle itself never retries.
func TestValueChecks_AnonymousAuthFailureSurfacesErrAuthFailed(t *testing.T) {
	cases := []struct {
		name string
		run  func(ctx context.Context, eng *httpengine.Engine, base string) (string, error)
	}{
		{"CheckSSTI", func(ctx context.Context, eng *httpengine.Engine, base string) (string, error) {
			f, err := CheckSSTI(ctx, eng, base+"/greet?name=x", "name", "")
			return f.Class, err
		}},
		{"CheckSSTIBody", func(ctx context.Context, eng *httpengine.Engine, base string) (string, error) {
			f, err := CheckSSTIBody(ctx, eng, base+"/search", "q", "POST", "")
			return f.Class, err
		}},
		{"CheckNoSQLi", func(ctx context.Context, eng *httpengine.Engine, base string) (string, error) {
			f, err := CheckNoSQLi(ctx, eng, base+"/users?id=1", "id", "")
			return f.Class, err
		}},
		{"CheckNoSQLiBody", func(ctx context.Context, eng *httpengine.Engine, base string) (string, error) {
			f, err := CheckNoSQLiBody(ctx, eng, base+"/session", "user", "POST", "")
			return f.Class, err
		}},
		{"CheckCRLF", func(ctx context.Context, eng *httpengine.Engine, base string) (string, error) {
			f, err := CheckCRLF(ctx, eng, base+"/page?lang=en", "lang", "")
			return f.Class, err
		}},
		{"CheckOpenRedirect", func(ctx context.Context, eng *httpengine.Engine, base string) (string, error) {
			f, err := CheckOpenRedirect(ctx, eng, base+"/go?url=x", "url", "")
			return f.Class, err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			})
			class, err := tc.run(context.Background(), eng, base)
			require.Error(t, err, "a 401 baseline must surface as an error the dispatch layer can retry on")
			assert.ErrorIs(t, err, httpengine.ErrAuthFailed)
			assert.Equal(t, "", class, "no finding may be produced from an auth-failed baseline")
		})
	}
}

// A5: a finding from an authenticated probe records the acting identity in its
// evidence notes (`as account "alice"`); the captured request bytes stay raw
// (the Authorization header the engine sent is preserved in the evidence).
func TestSQLi_AccountIdentityNotedInFindingEvidence(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer a" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.Contains(r.URL.Query().Get("id"), "'") {
			_, _ = w.Write([]byte(`Error: You have an error in your SQL syntax near "'"`))
			return
		}
		_, _ = w.Write([]byte("<p>item 1</p>"))
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/item?id=1", "id", "alice")
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "sql-injection", f.Class)
	require.NotEmpty(t, f.Evidence)
	for _, ev := range f.Evidence {
		assert.Contains(t, ev.Note, `as account "alice"`, "the finding must record the acting identity")
		assert.Equal(t, "Bearer a", ev.Request.Headers["Authorization"], "the evidence stays raw")
	}
}

// A5 (value-returning family): same identity note on an open-redirect finding
// produced by an authenticated probe.
func TestOpenRedirect_AccountIdentityNotedInFindingEvidence(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer p" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, r.URL.Query().Get("url"), http.StatusFound)
	})
	f, err := CheckOpenRedirect(context.Background(), eng, base+"/go?url=x", "url", "pro")
	require.NoError(t, err)
	assert.Equal(t, "open-redirect", f.Class)
	require.Len(t, f.Evidence, 1)
	assert.Contains(t, f.Evidence[0].Note, `as account "pro"`)
	assert.Equal(t, "Bearer p", f.Evidence[0].Request.Headers["Authorization"], "the evidence stays raw")
}

// A5 (negative half): an anonymous finding carries NO identity note and no
// credential header in its evidence — the note only appears for account probes.
func TestSQLi_AnonymousFindingHasNoIdentityNote(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("id"), "'") {
			_, _ = w.Write([]byte(`Error: You have an error in your SQL syntax near "'"`))
			return
		}
		_, _ = w.Write([]byte("<p>item 1</p>"))
	})
	f, err := CheckSQLi(context.Background(), eng, base+"/item?id=1", "id", "")
	require.NoError(t, err)
	require.NotNil(t, f)
	require.NotEmpty(t, f.Evidence)
	for _, ev := range f.Evidence {
		assert.NotContains(t, ev.Note, "as account", "an anonymous finding must not carry an identity note")
		assert.NotContains(t, ev.Request.Headers["Authorization"], "Bearer", "an anonymous probe sends no credentials")
	}
}
