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
