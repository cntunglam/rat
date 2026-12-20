package checks

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/kb"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/techfp"
	"github.com/cntunglam/rat/internal/toolexec"
)

const nucleiCVE = `{"template-id":"CVE-2021-1234","info":{"name":"Some CVE","severity":"high","description":"bad","classification":{"cve-id":["CVE-2021-1234"]}},"type":"http","host":"http://a.test","matched-at":"http://a.test/vuln","matcher-status":true}`
const nucleiMisconfig = `{"template-id":"exposed-config","info":{"name":"Exposed config","severity":"medium"},"matched-at":"http://a.test/.env"}`

func nucleiPolicy() *policy.Engine {
	return policy.New(config.Scope{InScope: []string{"a.test"}}, config.PolicyConfig{})
}

func fakeNuclei(out string) *toolexec.FakeRunner {
	return &toolexec.FakeRunner{
		Avail:  map[string]bool{"nuclei": true},
		Stdout: map[string][]byte{"nuclei": []byte(out)},
	}
}

func TestRunNuclei_ParsesCveAndMisconfig(t *testing.T) {
	r := fakeNuclei(nucleiCVE + "\n" + nucleiMisconfig + "\n")
	fs, skipped, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
	require.NoError(t, err)
	assert.False(t, skipped)
	require.Len(t, fs, 2)
	assert.Equal(t, "cve", fs[0].Class)
	assert.Equal(t, "high", fs[0].Severity)
	assert.Equal(t, "http://a.test/vuln#CVE-2021-1234", fs[0].Endpoint)
	assert.Equal(t, "Some CVE", fs[0].Title)
	assert.Equal(t, "misconfig", fs[1].Class)
	assert.Equal(t, "medium", fs[1].Severity)
	assert.Equal(t, "http://a.test/.env#exposed-config", fs[1].Endpoint)
	require.Len(t, fs[0].Evidence, 1)
	assert.Equal(t, nucleiCVE, fs[0].Evidence[0].Response.Body)
	assert.Contains(t, fs[0].Evidence[0].Note, "CVE-2021-1234")
	assert.NotEmpty(t, fs[1].Consequence)
	assert.NotEmpty(t, fs[1].Remediation)
}

func TestRunNuclei_SkipsWhenNucleiAbsent(t *testing.T) {
	r := &toolexec.FakeRunner{Avail: map[string]bool{}}
	fs, skipped, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
	require.NoError(t, err)
	assert.True(t, skipped)
	assert.Nil(t, fs)
	assert.Empty(t, r.Calls)
}

func TestRunNuclei_RefusesOutOfScopeTarget(t *testing.T) {
	r := fakeNuclei(nucleiCVE)
	fs, skipped, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test", "http://b.test"}, nil, nil, "")
	require.NoError(t, err)
	assert.False(t, skipped)
	assert.NotEmpty(t, fs)
	require.Len(t, r.Calls, 1)
	assert.NotContains(t, strings.Join(r.Calls[0], " "), "b.test")
	assert.Contains(t, strings.Join(r.Calls[0], " "), "http://a.test")
}

func TestRunNuclei_PassesNonDestructiveExcludeTags(t *testing.T) {
	r := fakeNuclei("")
	_, _, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
	require.NoError(t, err)
	require.Len(t, r.Calls, 1)
	args := r.Calls[0]
	i := indexOf(args, "-exclude-tags")
	require.GreaterOrEqual(t, i, 0)
	assert.Equal(t, "dos,intrusive,fuzzing", args[i+1])
	assert.Contains(t, args, "-jsonl")
	assert.Contains(t, args, "-silent")
	assert.Contains(t, args, "-disable-update-check")
}

func TestRunNuclei_MalformedLineIgnored(t *testing.T) {
	r := fakeNuclei("not json\n\n" + nucleiMisconfig + "\n{broken\n")
	fs, _, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
	require.NoError(t, err)
	require.Len(t, fs, 1)
	assert.Equal(t, "misconfig", fs[0].Class)
}

func TestRunNuclei_SkipsWhenNoInScopeTargets(t *testing.T) {
	r := fakeNuclei(nucleiCVE)
	fs, skipped, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://b.test"}, nil, nil, "")
	require.NoError(t, err)
	assert.True(t, skipped)
	assert.Nil(t, fs)
	assert.Empty(t, r.Calls)
}

func TestRunNuclei_NonZeroExitWithOutputStillParsed(t *testing.T) {
	r := fakeNuclei(nucleiCVE)
	r.Errs = map[string]error{"nuclei": errors.New("exit status 1")}
	fs, _, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
	require.NoError(t, err)
	assert.Len(t, fs, 1)
}

func TestRunNuclei_ErrorWithNoOutputIsReturned(t *testing.T) {
	r := fakeNuclei("")
	r.Errs = map[string]error{"nuclei": errors.New("boom")}
	_, skipped, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
	assert.Error(t, err)
	assert.False(t, skipped)
}

func indexOf(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}

func TestRunNuclei_DropsOffScopeMatchedAt(t *testing.T) {
	off := `{"template-id":"CVE-2020-1","info":{"name":"Off","severity":"high"},"matched-at":"http://b.test/x"}`
	nonURL := `{"template-id":"tcp-thing","info":{"name":"Net","severity":"low"},"matched-at":"b.test:22"}`
	empty := `{"template-id":"nothing","info":{"name":"E","severity":"low"}}`
	r := fakeNuclei(off + "\n" + nonURL + "\n" + empty + "\n" + nucleiMisconfig + "\n")
	fs, _, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
	require.NoError(t, err)
	require.Len(t, fs, 1)
	assert.Equal(t, "http://a.test/.env#exposed-config", fs[0].Endpoint)
}

func TestRunNuclei_EmptyCveIDNotCve(t *testing.T) {
	for _, cid := range []string{`[]`, `""`, `[""]`} {
		line := `{"template-id":"exposed-x","info":{"name":"X","severity":"low","classification":{"cve-id":` + cid + `}},"matched-at":"http://a.test/x"}`
		fs, _, err := RunNuclei(context.Background(), fakeNuclei(line), nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
		require.NoError(t, err)
		require.Len(t, fs, 1)
		assert.Equal(t, "misconfig", fs[0].Class, cid)
	}
}

func TestRunNuclei_SeverityNormalized(t *testing.T) {
	for in, want := range map[string]string{"HIGH": "high", "unknown": "info", "": "info", "Critical": "critical"} {
		line := `{"template-id":"t","info":{"name":"X","severity":"` + in + `"},"matched-at":"http://a.test/x"}`
		fs, _, err := RunNuclei(context.Background(), fakeNuclei(line), nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
		require.NoError(t, err)
		require.Len(t, fs, 1)
		assert.Equal(t, want, fs[0].Severity, in)
	}
}

func TestRunNuclei_DisablesOASTRedirectsAndRateLimits(t *testing.T) {
	r := fakeNuclei("")
	_, _, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
	require.NoError(t, err)
	require.Len(t, r.Calls, 1)
	args := r.Calls[0]
	assert.Contains(t, args, "-no-interactsh")
	assert.Contains(t, args, "-disable-redirects")
	i := indexOf(args, "-rate-limit")
	require.GreaterOrEqual(t, i, 0)
	assert.Equal(t, "50", args[i+1])
}

func TestRunNuclei_SkippedWhenReadOnly(t *testing.T) {
	pol := policy.New(config.Scope{InScope: []string{"a.test"}}, config.PolicyConfig{ReadOnly: true})
	r := fakeNuclei(nucleiCVE)
	fs, skipped, err := RunNuclei(context.Background(), r, pol, []string{"http://a.test"}, nil, nil, "")
	require.NoError(t, err)
	assert.True(t, skipped)
	assert.Nil(t, fs)
	for _, c := range r.Calls {
		assert.NotEqual(t, "nuclei", c[0])
	}
}

func TestRunNuclei_NilPolicySkipped(t *testing.T) {
	r := fakeNuclei(nucleiCVE)
	fs, skipped, err := RunNuclei(context.Background(), r, nil, []string{"http://a.test"}, nil, nil, "")
	require.NoError(t, err)
	assert.True(t, skipped)
	assert.Nil(t, fs)
	assert.Empty(t, r.Calls)
}

func TestRunNuclei_SameClassSameURLDistinctTemplatesStayDistinct(t *testing.T) {
	a := `{"template-id":"tpl-a","info":{"name":"A","severity":"low"},"matched-at":"http://a.test/"}`
	b := `{"template-id":"tpl-b","info":{"name":"B","severity":"low"},"matched-at":"http://a.test/"}`
	fs, _, err := RunNuclei(context.Background(), fakeNuclei(a+"\n"+b+"\n"), nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
	require.NoError(t, err)
	require.Len(t, fs, 2)
	assert.NotEqual(t, fs[0].Endpoint, fs[1].Endpoint)
	st := finding.NewStore()
	for _, f := range fs {
		st.Add(context.Background(), f)
	}
	assert.Len(t, st.List(), 2)
}

var baselineNucleiArgs = []string{"-jsonl", "-silent", "-disable-update-check", "-exclude-tags", "dos,intrusive,fuzzing",
	"-no-interactsh", "-disable-redirects", "-rate-limit", "50"}

func wpProfile(conf int) map[string]techfp.TechProfile {
	return map[string]techfp.TechProfile{"a.test": {Host: "a.test", CMS: []string{"wordpress"}, Confidence: map[string]int{"wordpress": conf}}}
}

func testKB(t *testing.T) *kb.KB {
	t.Helper()
	k, err := kb.OpenMemory()
	require.NoError(t, err)
	t.Cleanup(func() { k.Close() })
	return k
}

func excludeVal(t *testing.T, args []string) []string {
	t.Helper()
	i := indexOf(args, "-exclude-tags")
	require.GreaterOrEqual(t, i, 0)
	return strings.Split(args[i+1], ",")
}

func TestTargetedArgs_ExcludesPeerStacksWhenConfident(t *testing.T) {
	args := targetedNucleiArgs(baselineNucleiArgs, "http://a.test", wpProfile(90), testKB(t))
	ex := excludeVal(t, args)
	assert.Subset(t, ex, []string{"dos", "intrusive", "fuzzing", "drupal", "joomla", "magento"})
	assert.NotContains(t, ex, "wordpress")
	assert.NotContains(t, ex, "wp-plugin")
	assert.NotContains(t, args, "-tags")
	assert.Equal(t, []string{"-target", "http://a.test"}, args[len(args)-2:])
}

func TestTargetedArgs_NeverExcludesDetectedOrUngrouped(t *testing.T) {
	p := map[string]techfp.TechProfile{"a.test": {
		CMS: []string{"wordpress"}, BackendLangs: []string{"php"}, Frameworks: []string{"spring"}, Server: "nginx",
		Confidence: map[string]int{"wordpress": 90, "php": 90, "spring": 90, "nginx": 90},
	}}
	ex := excludeVal(t, targetedNucleiArgs(baselineNucleiArgs, "http://a.test", p, testKB(t)))
	for _, never := range []string{"wordpress", "wp-plugin", "php", "spring", "springboot", "nginx", "apache", "django"} {
		assert.NotContains(t, ex, never)
	}
	assert.Contains(t, ex, "drupal")
	assert.Contains(t, ex, "dotnet")
}

func TestTargetedArgs_LowConfidenceDoesNotNarrow(t *testing.T) {
	want := append(append([]string{}, baselineNucleiArgs...), "-target", "http://a.test")
	for name, p := range map[string]map[string]techfp.TechProfile{
		"nil": nil, "empty": {}, "low": wpProfile(10), "noconf": {"a.test": {CMS: []string{"wordpress"}}},
	} {
		assert.Equal(t, want, targetedNucleiArgs(baselineNucleiArgs, "http://a.test", p, testKB(t)), name)
	}
	assert.Equal(t, want, targetedNucleiArgs(baselineNucleiArgs, "http://a.test", wpProfile(90), nil))
}

func TestRunNuclei_NilProfileUnchanged(t *testing.T) {
	r := fakeNuclei("")
	_, _, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
	require.NoError(t, err)
	require.Len(t, r.Calls, 1)
	assert.Equal(t, append(append([]string{"nuclei"}, baselineNucleiArgs...), "-target", "http://a.test"), r.Calls[0])
}

func TestRunNuclei_NarrowedIsSingleRun(t *testing.T) {
	r := fakeNuclei("")
	_, _, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test"}, wpProfile(90), testKB(t), "")
	require.NoError(t, err)
	require.Len(t, r.Calls, 1)
	assert.Contains(t, excludeVal(t, r.Calls[0]), "drupal")
	assert.NotContains(t, r.Calls[0], "-tags")
}

func TestTargetedArgs_WeakPeerEvidenceIsNeverExcluded(t *testing.T) {
	wpDrupal := map[string]techfp.TechProfile{"a.test": {
		CMS: []string{"wordpress", "drupal"}, Confidence: map[string]int{"wordpress": 90, "drupal": 30},
	}}
	ex := excludeVal(t, targetedNucleiArgs(baselineNucleiArgs, "http://a.test", wpDrupal, testKB(t)))
	assert.NotContains(t, ex, "drupal")
	assert.Contains(t, ex, "joomla")

	mixed := map[string]techfp.TechProfile{"a.test": {
		BackendLangs: []string{"php", "java"}, Frameworks: []string{"spring"},
		Confidence: map[string]int{"php": 90, "spring": 20, "java": 20},
	}}
	ex = excludeVal(t, targetedNucleiArgs(baselineNucleiArgs, "http://a.test", mixed, testKB(t)))
	assert.NotContains(t, ex, "java")
	assert.NotContains(t, ex, "spring")
	assert.Contains(t, ex, "dotnet")
}

func TestTargetedArgs_HostMatchCaseInsensitive(t *testing.T) {
	p := map[string]techfp.TechProfile{"A.Test": {CMS: []string{"wordpress"}, Confidence: map[string]int{"wordpress": 90}}}
	ex := excludeVal(t, targetedNucleiArgs(baselineNucleiArgs, "http://a.test", p, testKB(t)))
	assert.Contains(t, ex, "drupal")
}

// ---- PR-3 row C7: nuclei interactsh wiring ----

// Unconfigured: the arg list keeps the historical -no-interactsh EXACTLY (same
// flags in the same order), so callbacks never reach a public third party.
func TestRunNuclei_NoOASTKeepsNoInteractsh(t *testing.T) {
	r := fakeNuclei("")
	_, _, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test"}, nil, nil, "")
	require.NoError(t, err)
	require.Len(t, r.Calls, 1)
	args := r.Calls[0]
	want := []string{"nuclei", "-jsonl", "-silent", "-disable-update-check", "-exclude-tags", "dos,intrusive,fuzzing",
		"-no-interactsh", "-disable-redirects", "-rate-limit", "50", "-target", "http://a.test"}
	assert.Equal(t, want, args, "the unconfigured arg sequence must be byte-identical to the historical one")
	assert.NotContains(t, args, "-interactsh-url")
}

// Configured: -no-interactsh is REPLACED by -interactsh-url <server_url> in the
// same position; every other flag is unchanged.
func TestRunNuclei_OASTConfiguredUsesInteractshURL(t *testing.T) {
	r := fakeNuclei("")
	_, _, err := RunNuclei(context.Background(), r, nucleiPolicy(), []string{"http://a.test"}, nil, nil, "https://oast.example.com")
	require.NoError(t, err)
	require.Len(t, r.Calls, 1)
	args := r.Calls[0]
	want := []string{"nuclei", "-jsonl", "-silent", "-disable-update-check", "-exclude-tags", "dos,intrusive,fuzzing",
		"-interactsh-url", "https://oast.example.com", "-disable-redirects", "-rate-limit", "50", "-target", "http://a.test"}
	assert.Equal(t, want, args)
	assert.NotContains(t, args, "-no-interactsh")
}
