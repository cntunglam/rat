package browserrecon

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// SecretSource retrieves an out-of-band secret that a passwordless login flow
// needs, such as the token from an emailed magic link or an OTP code. forEmail
// is the account the secret was sent to (used in prompt text); hint describes
// what to paste (e.g. "magic link or token", "OTP code").
type SecretSource interface {
	Fetch(ctx context.Context, forEmail, hint string) (string, error)
}

// SecretSourced is an optional Browser extension that carries the SecretSource
// a passwordless login flow uses to obtain an emailed link or OTP code.
type SecretSourced interface {
	SecretSource() SecretSource
}

// secretSourceFrom returns the SecretSource carried by b, or nil when b is not
// SecretSourced or carries none.
func secretSourceFrom(b Browser) SecretSource {
	if s, ok := b.(SecretSourced); ok {
		return s.SecretSource()
	}
	return nil
}

// NewOperatorSecretSource builds a SecretSource that prompts the human operator
// to paste the secret: it reads lines from in and writes the prompt to out, and
// a timeout <=0 leaves only ctx to bound each wait.
func NewOperatorSecretSource(in io.Reader, out io.Writer, timeout time.Duration) SecretSource {
	return newOperatorSource(in, out, timeout)
}

// maxSecretLine bounds a pasted line so an oversized paste fails cleanly rather
// than consuming unbounded memory; it is generous enough for long magic-link
// tokens.
const maxSecretLine = 1 << 20 // 1 MiB

// operatorSource pauses and asks the human operator to paste the secret. The
// prompt is written to out (kept off stdout). A single reader goroutine, started
// on the first Fetch, owns in for the life of the source, so repeated Fetch
// calls never run concurrent reads over the same reader. Fetch calls are
// serialized; a line pasted after a Fetch gave up (ctx cancel or timeout) is
// delivered to the next Fetch.
type operatorSource struct {
	out     io.Writer
	timeout time.Duration // how long to wait for the paste; <=0 means no timeout

	mu    sync.Mutex // serializes Fetch so lines are consumed by one caller at a time
	once  sync.Once
	in    io.Reader
	lines chan lineResult
}

type lineResult struct {
	line string
	err  error
}

// newOperatorSource builds an operatorSource reading from in and prompting on
// out. A timeout <=0 disables the deadline, leaving only ctx to bound the wait.
func newOperatorSource(in io.Reader, out io.Writer, timeout time.Duration) *operatorSource {
	return &operatorSource{in: in, out: out, timeout: timeout, lines: make(chan lineResult, 1)}
}

// readLoop scans in one line at a time, forwarding each to lines. It is the sole
// reader of in. On EOF or a scan error it forwards that terminal result and
// closes lines, so every later Fetch observes the closed channel and returns at
// once rather than blocking on input that will never come. It stays parked in
// Scan while the operator has pasted nothing, which is one goroutine for the
// source's lifetime (it is released when in is closed).
func (s *operatorSource) readLoop() {
	defer close(s.lines)
	scanner := bufio.NewScanner(s.in)
	scanner.Buffer(make([]byte, 0, 64*1024), maxSecretLine)
	for scanner.Scan() {
		s.lines <- lineResult{line: scanner.Text()}
	}
	if err := scanner.Err(); err != nil {
		s.lines <- lineResult{err: err}
		return
	}
	s.lines <- lineResult{err: errors.New("no secret provided")}
}

// Fetch prompts the operator and returns the trimmed line they paste. A
// cancelled ctx or an elapsed timeout returns promptly; the single reader
// goroutine stays blocked on the read until in yields a line or is closed. The
// pasted value is never logged and never appears in a returned error.
func (s *operatorSource) Fetch(ctx context.Context, forEmail, hint string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.once.Do(func() { go s.readLoop() })

	fmt.Fprintf(s.out, "Paste the %s sent to %s, then press Enter: ", hint, forEmail)

	var timeout <-chan time.Time
	if s.timeout > 0 {
		t := time.NewTimer(s.timeout)
		defer t.Stop()
		timeout = t.C
	}

	select {
	case <-ctx.Done():
		return "", fmt.Errorf("waiting for operator secret: %w", ctx.Err())
	case <-timeout:
		return "", fmt.Errorf("timed out after %s waiting for operator secret", s.timeout)
	case r := <-s.lines:
		if r.err != nil {
			return "", r.err
		}
		value := strings.TrimSpace(r.line)
		if value == "" {
			return "", errors.New("no secret provided")
		}
		return value, nil
	}
}
