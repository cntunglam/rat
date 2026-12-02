package checks

import (
	"testing"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/recon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubresourceHost(t *testing.T) {
	cases := map[string]string{
		"https://cdn.x/a.js":      "cdn.x",
		"HTTPS://CDN.X/a.js":      "cdn.x",
		"//cdn.x/a.js":            "cdn.x",
		"https://cdn.x:8443/a.js": "cdn.x:8443", // non-default port kept
		"https://cdn.x:443/a.js":  "cdn.x",      // default port dropped
		"http://cdn.x:80/a.js":    "cdn.x",      // default port dropped
		"https://cdn.x./a.js":     "cdn.x",      // trailing-dot FQDN
		"/local.js":               "",
		"local.js":                "",
		"data:text/js,alert(1)":   "",
		"blob:https://app.test/u": "",
		"":                        "",
	}
	for in, want := range cases {
		assert.Equal(t, want, subresourceHost(in), "subresourceHost(%q)", in)
	}
}

func TestSRIFindings(t *testing.T) {
	s := recon.Surface{Signals: map[string]recon.HostSignals{
		"app.test": {Subresources: []recon.Subresource{
			{URL: "https://cdn.x/a.js", Kind: "script", HasIntegrity: false},        // finding
			{URL: "https://cdn.x/b.js", Kind: "script", HasIntegrity: true},         // has integrity -> clean
			{URL: "/local.js", Kind: "script", HasIntegrity: false},                 // relative -> same-origin
			{URL: "https://app.test/x.js", Kind: "script", HasIntegrity: false},     // same host -> clean
			{URL: "https://app.test:443/y.js", Kind: "script", HasIntegrity: false}, // same host, default port -> clean
			{URL: "https://cdn.x/s.css", Kind: "stylesheet", HasIntegrity: false},   // finding
			{URL: "https://cdn.x/t.css", Kind: "stylesheet", HasIntegrity: true},    // has integrity -> clean
			{URL: "//cdn.x/proto.js", Kind: "script", HasIntegrity: false},          // finding (protocol-relative)
		}},
	}}
	fs := SRIFindings(s)

	gotEndpoints := map[string]finding.Finding{}
	for _, f := range fs {
		assert.Equal(t, SRICheckID, f.Class)
		assert.Equal(t, "medium", f.Severity)
		assert.False(t, f.Unverified, "SRI findings are deterministic (Unverified=false)")
		assert.NotEmpty(t, f.Evidence)
		gotEndpoints[f.Endpoint] = f
	}
	assert.Len(t, fs, 3)
	assert.Contains(t, gotEndpoints, "https://cdn.x/a.js")
	assert.Contains(t, gotEndpoints, "https://cdn.x/s.css")
	assert.Contains(t, gotEndpoints, "//cdn.x/proto.js")
	assert.NotContains(t, gotEndpoints, "https://cdn.x/b.js")
	assert.NotContains(t, gotEndpoints, "/local.js")
	assert.NotContains(t, gotEndpoints, "https://app.test/x.js")
	assert.NotContains(t, gotEndpoints, "https://app.test:443/y.js")
}

func TestSRIFindings_Empty(t *testing.T) {
	assert.Empty(t, SRIFindings(recon.Surface{}))
}

// TestSRIFindings_DeterministicHostOrder pins SRI-M3: findings are emitted in a
// stable (host-sorted) order regardless of Go's randomized map iteration, so the
// report and evidence notes do not reorder between runs.
func TestSRIFindings_DeterministicHostOrder(t *testing.T) {
	sub := []recon.Subresource{{URL: "https://cdn.x/a.js", Kind: "script", HasIntegrity: false}}
	s := recon.Surface{Signals: map[string]recon.HostSignals{
		"c.test": {Subresources: sub},
		"a.test": {Subresources: sub},
		"b.test": {Subresources: sub},
	}}
	var want []string
	for _, f := range SRIFindings(s) {
		want = append(want, f.Evidence[0].Note)
	}
	require.Len(t, want, 3)
	for i := 0; i < 20; i++ {
		var got []string
		for _, f := range SRIFindings(s) {
			got = append(got, f.Evidence[0].Note)
		}
		require.Equal(t, want, got, "finding order must be stable across runs")
	}
	// And specifically host-sorted: a.test before b.test before c.test.
	assert.Contains(t, want[0], "a.test")
	assert.Contains(t, want[1], "b.test")
	assert.Contains(t, want[2], "c.test")
}
