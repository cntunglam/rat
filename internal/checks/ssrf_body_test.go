package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A server that "fetches" the URL found in a body field proves SSRF through the
// body oracle — the shape Juice Shop and most modern APIs use.
func TestCheckSSRFBody_ProvesFormEncodedField(t *testing.T) {
	col := newFakeCollaborator()
	var seenBody string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		seenBody = r.PostForm.Get("imageUrl")
		// The "fetch" is the interaction the collaborator will report.
		if m := markerFromURL(seenBody); m != "" {
			col.simulate("http", m)
		}
		w.WriteHeader(http.StatusOK)
	})
	f, err := CheckSSRFBody(context.Background(), eng, col, base+"/profile/image/url", "imageUrl", "POST", "")
	require.NoError(t, err)
	require.Equal(t, ClassSSRF, f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.False(t, f.Unverified, "an out-of-band hit is a deterministic proof")
	assert.Contains(t, f.Evidence[0].Note, "imageUrl")
	assert.Contains(t, f.Title, "body field")
}

// The JSON encoding is attempted too, so a JSON-only API is reachable.
func TestCheckSSRFBody_ProvesJSONField(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if m := markerFromURL(body["callbackUrl"]); m != "" {
				col.simulate("dns", m)
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	f, err := CheckSSRFBody(context.Background(), eng, col, base+"/api/hooks", "callbackUrl", "POST", "")
	require.NoError(t, err)
	require.Equal(t, ClassSSRF, f.Class)
	assert.Contains(t, f.Evidence[0].Note, "json")
}

// No interaction is no signal — never a finding, never an error.
func TestCheckSSRFBody_NoInteractionIsNoFinding(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	f, err := CheckSSRFBody(context.Background(), eng, col, base+"/api/x", "url", "POST", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class)
}

// A GET method cannot carry a body: refused before any probe.
func TestCheckSSRFBody_RefusesGET(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { t.Fatal("no probe may be sent") })
	_, err := CheckSSRFBody(context.Background(), eng, col, base+"/api/x", "url", "GET", "")
	require.Error(t, err)
}

// A nil collaborator fails closed with zero probes.
func TestCheckSSRFBody_RequiresCollaborator(t *testing.T) {
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) { t.Fatal("no probe may be sent") })
	_, err := CheckSSRFBody(context.Background(), eng, nil, base+"/api/x", "url", "POST", "")
	require.Error(t, err)
}

// markerFromURL pulls the collaborator marker out of an injected payload URL of
// the form http://<marker>.<correlation-id>.<host>/.
func markerFromURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	raw = strings.TrimPrefix(strings.TrimPrefix(raw, "http://"), "https://")
	host := raw
	if i := strings.IndexAny(host, "/:"); i >= 0 {
		host = host[:i]
	}
	if i := strings.Index(host, "."); i > 0 {
		return host[:i]
	}
	return ""
}
