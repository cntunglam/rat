package toolexec

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var _ Runner = (*ExecRunner)(nil)
var _ Runner = (*FakeRunner)(nil)

func TestExecRunner_AvailableTrueForRealBinary(t *testing.T) {
	assert.True(t, NewExecRunner().Available("sh"))
}

func TestExecRunner_AvailableFalseForMissing(t *testing.T) {
	assert.False(t, NewExecRunner().Available("definitely-not-a-real-binary-xyz123"))
}

func TestExecRunner_RunCapturesStdout(t *testing.T) {
	out, errOut, err := NewExecRunner().Run(context.Background(), "sh", "-c", "printf hi")
	require.NoError(t, err)
	assert.Contains(t, string(out), "hi")
	assert.Empty(t, errOut)
}

func TestExecRunner_RunCapturesNonZeroExit(t *testing.T) {
	out, errOut, err := NewExecRunner().Run(context.Background(), "sh", "-c", "printf o; printf e >&2; exit 3")
	require.Error(t, err)
	assert.Equal(t, "o", string(out))
	assert.Equal(t, "e", string(errOut))
}

func TestFakeRunner_RecordsCallsAndReturnsCanned(t *testing.T) {
	boom := errors.New("boom")
	f := &FakeRunner{
		Avail:  map[string]bool{"nuclei": true},
		Stdout: map[string][]byte{"nuclei": []byte("out")},
		Stderr: map[string][]byte{"nuclei": []byte("err")},
		Errs:   map[string]error{"nuclei": boom},
	}
	assert.True(t, f.Available("nuclei"))
	assert.False(t, f.Available("gitleaks"))
	out, e, err := f.Run(context.Background(), "nuclei", "-u", "x")
	assert.Equal(t, "out", string(out))
	assert.Equal(t, "err", string(e))
	assert.Equal(t, boom, err)
	assert.Equal(t, [][]string{{"nuclei", "-u", "x"}}, f.Calls)
}
