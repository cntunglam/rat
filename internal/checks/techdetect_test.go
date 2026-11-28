package checks

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/lamcao/aipentest/internal/toolexec"
)

const (
	techNginx = `{"template-id":"tech-detect","info":{"name":"Wappalyzer Technology Detection","severity":"info"},"matcher-name":"nginx","host":"a.test","matched-at":"http://a.test:8080/"}`
	techPHP   = `{"template-id":"tech-detect","info":{"name":"Wappalyzer Technology Detection","severity":"info"},"matcher-name":"php","matched-at":"http://a.test:8080/index.php"}`
	techDupe  = `{"template-id":"tech-detect","matcher-name":"nginx","matched-at":"http://a.test:8080/x"}`
	techOff   = `{"template-id":"tech-detect","matcher-name":"apache","matched-at":"http://evil.test/"}`
)

func TestRunTechDetect_ParsesTechnologies(t *testing.T) {
	r := fakeNuclei(techNginx + "\nnot json\n" + techPHP + "\n" + techDupe + "\n" + techOff + "\n")
	got, skipped, err := RunTechDetect(context.Background(), r, nucleiPolicy(), []string{"http://a.test:8080"})
	require.NoError(t, err)
	assert.False(t, skipped)
	assert.Equal(t, map[string][]string{"a.test:8080": {"nginx", "php"}}, got)
}

func TestRunTechDetect_SkipsWhenNucleiAbsent(t *testing.T) {
	r := &toolexec.FakeRunner{Avail: map[string]bool{}}
	got, skipped, err := RunTechDetect(context.Background(), r, nucleiPolicy(), []string{"http://a.test"})
	require.NoError(t, err)
	assert.True(t, skipped)
	assert.Nil(t, got)
	assert.Empty(t, r.Calls)
}

func TestRunTechDetect_UsesGETScopeNotPOSTGate(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"a.test"}}, config.PolicyConfig{ReadOnly: true})
	require.False(t, pol.Check("POST", "http://a.test").Allowed)
	r := fakeNuclei(techNginx + "\n")
	got, skipped, err := RunTechDetect(context.Background(), r, pol, []string{"http://a.test:8080", "http://out.test"})
	require.NoError(t, err)
	assert.False(t, skipped)
	assert.Equal(t, []string{"nginx"}, got["a.test:8080"])
	require.Len(t, r.Calls, 1)
	args := r.Calls[0]
	assert.Contains(t, args, "-tags")
	assert.Contains(t, args, "tech")
	assert.Contains(t, args, "-no-interactsh")
	assert.Contains(t, args, "-disable-redirects")
	assert.Contains(t, args, "http://a.test:8080")
	assert.NotContains(t, args, "http://out.test")
	assert.NotContains(t, args, "-exclude-tags") // not the exploit-template set
}

func TestRunTechDetect_FallsBackToTemplateID(t *testing.T) {
	r := fakeNuclei(`{"template-id":"nginx-detect","matched-at":"http://a.test/"}` + "\n" +
		`{"template-id":"tech-detect","matched-at":"http://a.test/"}` + "\n")
	got, _, err := RunTechDetect(context.Background(), r, nucleiPolicy(), []string{"http://a.test"})
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"a.test": {"nginx"}}, got)
}

func TestRunTechDetect_NoInScopeTargetsSkips(t *testing.T) {
	r := fakeNuclei("")
	got, skipped, err := RunTechDetect(context.Background(), r, nucleiPolicy(), []string{"http://out.test"})
	require.NoError(t, err)
	assert.True(t, skipped)
	assert.Nil(t, got)
	assert.Empty(t, r.Calls)
}
