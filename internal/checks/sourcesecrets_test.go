package checks

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/toolexec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const gitleaksAWS = `[{"RuleID":"aws-access-token","Description":"AWS Access Token","File":"config/prod.env","StartLine":12,"Secret":"AKIAIOSFODNN7EXAMPLE"}]`
const truffleAWS = `{"DetectorName":"AWS","Raw":"AKIAIOSFODNN7EXAMPLE","SourceMetadata":{"Data":{"Filesystem":{"file":"config/prod.env"}}}}`
const truffleOther = `{"DetectorName":"Slack","Raw":"xoxb-other-secret","SourceMetadata":{"Data":{"Filesystem":{"file":"app/cfg.yml"}}}}`

func fake(avail map[string]bool, out map[string]string) *toolexec.FakeRunner {
	so := map[string][]byte{}
	for k, v := range out {
		so[k] = []byte(v)
	}
	return &toolexec.FakeRunner{Avail: avail, Stdout: so}
}

func TestScanSourceSecrets_ParsesGitleaksAndTrufflehog(t *testing.T) {
	r := fake(map[string]bool{"gitleaks": true, "trufflehog": true},
		map[string]string{"gitleaks": gitleaksAWS, "trufflehog": truffleOther + "\n"})
	fs, skipped, err := ScanSourceSecrets(context.Background(), r, "/repo")
	require.NoError(t, err)
	assert.False(t, skipped)
	require.Len(t, fs, 2)
	byEP := map[string]string{}
	for _, f := range fs {
		assert.Equal(t, "exposed-secret-source", f.Class)
		assert.Equal(t, "high", f.Severity)
		require.Len(t, f.Evidence, 1)
		byEP[f.Endpoint] = f.Evidence[0].Response.Body
		assert.NotContains(t, f.Endpoint, f.Evidence[0].Response.Body)
	}
	assert.Equal(t, "AKIAIOSFODNN7EXAMPLE", byEP["config/prod.env#L12"])
	var other string
	for ep, b := range byEP {
		if b == "xoxb-other-secret" {
			other = ep
		}
	}
	assert.True(t, strings.HasPrefix(other, "app/cfg.yml#"))
}

func TestScanSourceSecrets_MergesDuplicateAcrossTools(t *testing.T) {
	r := fake(map[string]bool{"gitleaks": true, "trufflehog": true},
		map[string]string{"gitleaks": gitleaksAWS, "trufflehog": truffleAWS})
	fs, _, err := ScanSourceSecrets(context.Background(), r, "/repo")
	require.NoError(t, err)
	assert.Len(t, fs, 1)
}

func TestScanSourceSecrets_SkipsWhenNoRepo(t *testing.T) {
	r := fake(map[string]bool{"gitleaks": true}, nil)
	fs, skipped, err := ScanSourceSecrets(context.Background(), r, "")
	require.NoError(t, err)
	assert.True(t, skipped)
	assert.Nil(t, fs)
	assert.Empty(t, r.Calls)
}

func TestScanSourceSecrets_SkipsWhenNeitherToolInstalled(t *testing.T) {
	r := fake(map[string]bool{}, nil)
	_, skipped, err := ScanSourceSecrets(context.Background(), r, "/repo")
	require.NoError(t, err)
	assert.True(t, skipped)
	assert.Empty(t, r.Calls)
}

func TestScanSourceSecrets_TrufflehogInvokedWithNoVerification(t *testing.T) {
	r := fake(map[string]bool{"trufflehog": true}, map[string]string{"trufflehog": truffleAWS})
	_, _, err := ScanSourceSecrets(context.Background(), r, "/repo")
	require.NoError(t, err)
	require.Len(t, r.Calls, 1)
	assert.Equal(t, []string{"trufflehog", "filesystem", "/repo", "--json", "--no-verification"}, r.Calls[0])
}

func TestScanSourceSecrets_GitleaksUsesDirSubcommand(t *testing.T) {
	r := fake(map[string]bool{"gitleaks": true}, map[string]string{"gitleaks": gitleaksAWS})
	_, _, err := ScanSourceSecrets(context.Background(), r, "/repo")
	require.NoError(t, err)
	require.Len(t, r.Calls, 1)
	assert.Equal(t, []string{"gitleaks", "dir", "/repo", "--report-format", "json", "--report-path", "-", "--no-banner"}, r.Calls[0])
}

func TestScanSourceSecrets_MalformedOutputIgnored(t *testing.T) {
	r := fake(map[string]bool{"gitleaks": true, "trufflehog": true},
		map[string]string{"gitleaks": "not json", "trufflehog": "garbage\n\n{broken\n"})
	fs, skipped, err := ScanSourceSecrets(context.Background(), r, "/repo")
	assert.NoError(t, err)
	assert.False(t, skipped)
	assert.Empty(t, fs)
}

func TestScanSourceSecrets_OnlyOneToolAvailable(t *testing.T) {
	r := fake(map[string]bool{"gitleaks": true}, map[string]string{"gitleaks": gitleaksAWS})
	fs, _, err := ScanSourceSecrets(context.Background(), r, "/repo")
	require.NoError(t, err)
	assert.Len(t, fs, 1)
	require.Len(t, r.Calls, 1)
	assert.Equal(t, "gitleaks", r.Calls[0][0])
}

func TestScanSourceSecrets_FailedToolNoOutputReturnsError(t *testing.T) {
	r := fake(map[string]bool{"gitleaks": true}, nil)
	r.Errs = map[string]error{"gitleaks": errors.New("boom")}
	_, _, err := ScanSourceSecrets(context.Background(), r, "/repo")
	assert.Error(t, err)
}

func TestScanSourceSecrets_GitleaksNonZeroExitWithOutputStillReturned(t *testing.T) {
	r := fake(map[string]bool{"gitleaks": true}, map[string]string{"gitleaks": gitleaksAWS})
	r.Errs = map[string]error{"gitleaks": errors.New("exit status 1")}
	fs, _, err := ScanSourceSecrets(context.Background(), r, "/repo")
	require.NoError(t, err)
	assert.Len(t, fs, 1)
}

func TestScanSourceSecrets_NormalizesAbsolutePathsForMerge(t *testing.T) {
	abs := `{"DetectorName":"AWS","Raw":"AKIAIOSFODNN7EXAMPLE","SourceMetadata":{"Data":{"Filesystem":{"file":"/repo/config/prod.env"}}}}`
	r := fake(map[string]bool{"gitleaks": true, "trufflehog": true},
		map[string]string{"gitleaks": gitleaksAWS, "trufflehog": abs})
	fs, _, err := ScanSourceSecrets(context.Background(), r, "/repo")
	require.NoError(t, err)
	require.Len(t, fs, 1)
	assert.Contains(t, fs[0].Endpoint, "config/prod.env")
	assert.NotContains(t, fs[0].Endpoint, "/repo/")
}
