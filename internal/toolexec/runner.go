// Package toolexec abstracts running external command-line tools so they can
// be stubbed in tests.
package toolexec

import (
	"bytes"
	"context"
	"os/exec"
)

// Runner runs external tools and reports whether they are installed.
type Runner interface {
	Available(name string) bool
	Run(ctx context.Context, name string, args ...string) (stdout []byte, stderr []byte, err error)
}

// ExecRunner is the os/exec-backed Runner.
type ExecRunner struct{}

// NewExecRunner returns a Runner backed by os/exec.
func NewExecRunner() *ExecRunner { return &ExecRunner{} }

// Available reports whether name resolves on PATH.
func (*ExecRunner) Available(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// Run executes name with args. On a non-zero exit the *exec.ExitError is
// returned alongside whatever stdout/stderr was captured.
func (*ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}
