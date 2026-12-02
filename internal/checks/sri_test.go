package checks

import (
	"testing"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/recon"
	"github.com/stretchr/testify/assert"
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
