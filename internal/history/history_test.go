package history

import (
	"testing"
	"time"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/techfp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func open(t *testing.T) *History {
	h, err := Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { h.Close() })
	return h
}

func TestHistory_AppendRoundTrips(t *testing.T) {
	h := open(t)
	profiles := map[string]techfp.TechProfile{"app.example.com": {
		Host: "app.example.com", Server: "nginx", Frameworks: []string{"django"},
		Confidence: map[string]int{"django": 90}}}
	fs := []finding.Finding{{Title: "Debug on", Class: "misconfig", Severity: "high",
		Endpoint: "https://app.example.com/debug", Verification: "verified", Active: true}}
	require.NoError(t, h.Append(Engagement{Name: "e1", Target: "https://app.example.com",
		Started: time.Unix(1700000000, 0), Outcome: "completed"}, profiles, fs))

	var name, target, outcome string
	require.NoError(t, h.db.QueryRow(`SELECT name,target,outcome FROM engagements`).Scan(&name, &target, &outcome))
	assert.Equal(t, []string{"e1", "https://app.example.com", "completed"}, []string{name, target, outcome})

	var server, fw, conf string
	require.NoError(t, h.db.QueryRow(`SELECT server,frameworks,confidence FROM tech_profiles`).Scan(&server, &fw, &conf))
	assert.Equal(t, "nginx", server)
	assert.Equal(t, "django", fw)
	assert.Equal(t, "django=90", conf)

	var class, ep, ver string
	var active int
	require.NoError(t, h.db.QueryRow(`SELECT class,endpoint,verification,active FROM findings`).Scan(&class, &ep, &ver, &active))
	assert.Equal(t, "misconfig", class)
	assert.Equal(t, "https://app.example.com/debug", ep)
	assert.Equal(t, "verified", ver)
	assert.Equal(t, 1, active)
}

func TestHistory_MasksSecretValues(t *testing.T) {
	h := open(t)
	const raw = "sk-LIVE-9f8e7d6c5b4a"
	const bearer = "eyJhbGciOiJIUzI1NiJ9.rawbearerpayload"
	f := finding.Finding{
		Title: "Leaked api_key=" + raw, Class: "info-leak", Severity: "high",
		Endpoint:    "https://x.example.com/cfg?token=" + raw,
		Consequence: "password: hunter2secret exposed",
		Evidence: []finding.Evidence{{
			Request:  finding.CapturedRequest{Method: "GET", URL: "https://x.example.com/", Headers: map[string]string{"Authorization": "Bearer " + bearer}},
			Response: finding.CapturedResponse{Status: 200, Body: `{"secret":"` + raw + `"}`},
			Note:     "leaked via api_key=" + raw,
		}},
	}
	require.NoError(t, h.Append(Engagement{Name: "e", Target: "t", Outcome: "o"}, nil, []finding.Finding{f}))

	var title, ep, cons, ev string
	require.NoError(t, h.db.QueryRow(`SELECT title,endpoint,consequence,evidence FROM findings`).Scan(&title, &ep, &cons, &ev))
	all := title + ep + cons + ev
	for _, s := range []string{raw, bearer, "hunter2secret"} {
		assert.NotContains(t, all, s)
	}
	assert.Contains(t, title, "[REDACTED]")
	assert.Contains(t, ev, "[REDACTED]")
}

// C2: a Cookie / Set-Cookie session credential is masked by NAME (llm.Redact's
// value regexes miss `sessionid=...`), so the raw session value never reaches a
// durable history row. history.db is the first durable store to persist
// account-authenticated evidence, so this is the credibility/security seam.
func TestHistory_MasksSessionCookies(t *testing.T) {
	h := open(t)
	const session = "sessionid=SECRETVAL-abc123"
	const setCookie = "PHPSESSID=OTHERSECRET-9z; Path=/; HttpOnly"
	f := finding.Finding{
		Title: "Auth-gated resource", Class: "broken-access-control", Severity: "high",
		Endpoint: "https://x.example.com/account",
		Evidence: []finding.Evidence{{
			Request:  finding.CapturedRequest{Method: "GET", URL: "https://x.example.com/account", Headers: map[string]string{"Cookie": session}},
			Response: finding.CapturedResponse{Status: 200, Headers: map[string]string{"Set-Cookie": setCookie}},
		}},
	}
	require.NoError(t, h.Append(Engagement{Name: "e", Target: "t", Outcome: "o"}, nil, []finding.Finding{f}))

	var ev string
	require.NoError(t, h.db.QueryRow(`SELECT evidence FROM findings`).Scan(&ev))
	for _, s := range []string{"SECRETVAL-abc123", "OTHERSECRET-9z"} {
		assert.NotContains(t, ev, s, "a raw session credential must never be stored")
	}
	assert.Contains(t, ev, "[REDACTED]")
}

// C2: a secrets-exposure finding's evidence body IS a secrets file whose
// APP_KEY=/DATABASE_URL= values llm.Redact does not mask. The durable row must
// store a marker instead of the raw body, so neither value is persisted.
func TestHistory_MasksSecretsFileBody(t *testing.T) {
	h := open(t)
	const appKey = "base64:9f8e7d6c5b4aSECRET"
	const dbURL = "postgres://admin:hunter2secret@db.internal/app"
	f := finding.Finding{
		Title: "Exposed .env file", Class: "exposed-secret", Severity: "critical",
		Endpoint: "https://x.example.com/.env",
		Evidence: []finding.Evidence{{
			Request:  finding.CapturedRequest{Method: "GET", URL: "https://x.example.com/.env"},
			Response: finding.CapturedResponse{Status: 200, Body: "APP_KEY=" + appKey + "\nDATABASE_URL=" + dbURL + "\n"},
		}},
	}
	require.NoError(t, h.Append(Engagement{Name: "e", Target: "t", Outcome: "o"}, nil, []finding.Finding{f}))

	var ev string
	require.NoError(t, h.db.QueryRow(`SELECT evidence FROM findings`).Scan(&ev))
	for _, s := range []string{appKey, dbURL, "hunter2secret"} {
		assert.NotContains(t, ev, s, "a secrets-file value must never be stored")
	}
	assert.Contains(t, ev, "[REDACTED secrets-file body]")
}

// A spring /actuator/env dump (exposed-config) and a .git/config (exposed-vcs)
// are secrets-bearing bodies with unusually-keyed values that llm.Redact's narrow
// key regexes miss, so the durable row must store the marker, not a masked body.
func TestHistory_MasksConfigAndVCSBodies(t *testing.T) {
	cases := []struct {
		name, class, body, leak string
	}{
		{"actuator-env", "exposed-config",
			`{"myCustomCreds":"supersecretvalue123","db.conn":"host=db pass=unkeyedpw99"}`, "unkeyedpw99"},
		{"git-config", "exposed-vcs",
			"[remote \"origin\"]\n\turl = https://ci:gittoken123abc@github.com/acme/app\n", "gittoken123abc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := open(t)
			f := finding.Finding{
				Title: "Exposed " + tc.class, Class: tc.class, Severity: "high",
				Endpoint: "https://x.example.com/probe",
				Evidence: []finding.Evidence{{
					Request:  finding.CapturedRequest{Method: "GET", URL: "https://x.example.com/probe"},
					Response: finding.CapturedResponse{Status: 200, Body: tc.body},
				}},
			}
			require.NoError(t, h.Append(Engagement{Name: "e", Target: "t", Outcome: "o"}, nil, []finding.Finding{f}))
			var ev string
			require.NoError(t, h.db.QueryRow(`SELECT evidence FROM findings`).Scan(&ev))
			assert.NotContains(t, ev, tc.leak, "an unusually-keyed secret in a %s body must never be stored", tc.class)
			assert.Contains(t, ev, "[REDACTED secrets-file body]")
		})
	}
}
