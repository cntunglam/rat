package browserrecon

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

// fetchResult carries the outcome of a Fetch call made on a background
// goroutine, so a test can assert Fetch returns within a time bound.
type fetchResult struct {
	value string
	err   error
}

// runFetch invokes Fetch on a goroutine and returns a channel that receives
// the result once, letting the caller bound how long it is willing to wait.
func runFetch(s *operatorSource, ctx context.Context, forEmail, hint string) <-chan fetchResult {
	ch := make(chan fetchResult, 1)
	go func() {
		v, err := s.Fetch(ctx, forEmail, hint)
		ch <- fetchResult{value: v, err: err}
	}()
	return ch
}

func TestOperatorSourceFetchTrimsValue(t *testing.T) {
	out := &strings.Builder{}
	s := newOperatorSource(strings.NewReader("  abc123\n"), out, 0)

	got, err := s.Fetch(context.Background(), "user@example.com", "OTP code")
	if err != nil {
		t.Fatalf("Fetch returned error: %v", err)
	}
	if got != "abc123" {
		t.Fatalf("got %q, want %q", got, "abc123")
	}
}

func TestOperatorSourceFetchBlankIsError(t *testing.T) {
	for _, in := range []string{"\n", "   \n", "\t  \n", ""} {
		out := &strings.Builder{}
		s := newOperatorSource(strings.NewReader(in), out, 0)

		got, err := s.Fetch(context.Background(), "user@example.com", "OTP code")
		if err == nil {
			t.Fatalf("input %q: expected error, got value %q", in, got)
		}
	}
}

func TestOperatorSourceFetchPromptNamesEmailAndHint(t *testing.T) {
	out := &strings.Builder{}
	s := newOperatorSource(strings.NewReader("token\n"), out, 0)

	if _, err := s.Fetch(context.Background(), "alice@example.com", "magic link or token"); err != nil {
		t.Fatalf("Fetch returned error: %v", err)
	}
	prompt := out.String()
	if !strings.Contains(prompt, "alice@example.com") {
		t.Fatalf("prompt %q does not name the email", prompt)
	}
	if !strings.Contains(prompt, "magic link or token") {
		t.Fatalf("prompt %q does not name the hint", prompt)
	}
}

func TestOperatorSourceFetchCancelledContextReturnsPromptly(t *testing.T) {
	// A reader that never yields a line, so only ctx can end the wait.
	pr, pw := io.Pipe()
	defer pw.Close()
	out := &strings.Builder{}
	s := newOperatorSource(pr, out, 0)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled before the read begins

	res := runFetch(s, ctx, "user@example.com", "OTP code")
	select {
	case r := <-res:
		if r.err == nil {
			t.Fatalf("expected error on cancelled context, got value %q", r.value)
		}
	case <-time.After(time.Second):
		t.Fatal("Fetch did not return promptly on cancelled context")
	}
}

func TestOperatorSourceFetchCancelDuringWaitReturnsPromptly(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	out := &strings.Builder{}
	s := newOperatorSource(pr, out, 0)

	ctx, cancel := context.WithCancel(context.Background())
	res := runFetch(s, ctx, "user@example.com", "OTP code")

	time.AfterFunc(20*time.Millisecond, cancel)
	select {
	case r := <-res:
		if r.err == nil {
			t.Fatalf("expected error on cancelled context, got value %q", r.value)
		}
	case <-time.After(time.Second):
		t.Fatal("Fetch did not return promptly after context cancel")
	}
}

func TestOperatorSourceFetchTimeoutReturnsPromptly(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	out := &strings.Builder{}
	s := newOperatorSource(pr, out, 50*time.Millisecond)

	start := time.Now()
	res := runFetch(s, context.Background(), "user@example.com", "OTP code")
	select {
	case r := <-res:
		if r.err == nil {
			t.Fatalf("expected timeout error, got value %q", r.value)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("timeout returned too slowly: %s", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("Fetch did not return promptly on timeout")
	}
}

func TestOperatorSourceFetchAfterInputEndsReturnsPromptly(t *testing.T) {
	out := &strings.Builder{}
	s := newOperatorSource(strings.NewReader("tok\n"), out, 0)

	if got, err := s.Fetch(context.Background(), "user@example.com", "OTP code"); err != nil || got != "tok" {
		t.Fatalf("first Fetch: got %q err %v, want \"tok\" nil", got, err)
	}
	// Once input is exhausted, further Fetches must return promptly even with no
	// timeout and no ctx deadline (the reader goroutine is gone; the channel is
	// closed). The second observes the terminal result, the third a closed channel.
	for i := 2; i <= 3; i++ {
		select {
		case r := <-runFetch(s, context.Background(), "user@example.com", "OTP code"):
			if r.err == nil {
				t.Fatalf("Fetch #%d: expected error after input ended, got value %q", i, r.value)
			}
		case <-time.After(time.Second):
			t.Fatalf("Fetch #%d hung after input ended", i)
		}
	}
}

// *FakeBrowser and *rodBrowser carry a SecretSource via the SecretSourced
// extension, so secretSourceFrom can retrieve it.
var (
	_ SecretSourced = (*FakeBrowser)(nil)
	_ SecretSourced = (*rodBrowser)(nil)
)

func TestSecretSourceFromReturnsCarriedSource(t *testing.T) {
	src := newOperatorSource(strings.NewReader(""), &strings.Builder{}, 0)
	b := &FakeBrowser{Secrets: src}
	if got := secretSourceFrom(b); got != src {
		t.Fatalf("secretSourceFrom = %v, want the carried source %v", got, src)
	}
}

func TestSecretSourceFromNilWhenUnset(t *testing.T) {
	if got := secretSourceFrom(&FakeBrowser{}); got != nil {
		t.Fatalf("secretSourceFrom = %v, want nil when no source is carried", got)
	}
}

func TestSecretSourceFromNilWhenNotSourced(t *testing.T) {
	if got := secretSourceFrom(plainBrowser{}); got != nil {
		t.Fatalf("secretSourceFrom = %v, want nil for a browser that is not SecretSourced", got)
	}
}

func TestNewOperatorSecretSourceFetchReadsReader(t *testing.T) {
	s := NewOperatorSecretSource(strings.NewReader("tok\n"), &strings.Builder{}, 0)
	if s == nil {
		t.Fatal("NewOperatorSecretSource returned nil")
	}
	got, err := s.Fetch(context.Background(), "user@example.com", "OTP code")
	if err != nil {
		t.Fatalf("Fetch returned error: %v", err)
	}
	if got != "tok" {
		t.Fatalf("got %q, want %q", got, "tok")
	}
}

func TestOperatorSourceFetchSecretNeverInError(t *testing.T) {
	// Drive a real error with the secret in play: an over-length line that
	// exceeds the scan buffer fails with ErrTooLong. The returned error must
	// describe the condition, never echo the pasted content.
	const secret = "supersecret-token-xyz"
	oversized := secret + strings.Repeat("A", maxSecretLine+1)
	out := &strings.Builder{}
	s := newOperatorSource(strings.NewReader(oversized), out, 0)

	got, err := s.Fetch(context.Background(), "user@example.com", "OTP code")
	if err == nil {
		t.Fatalf("expected an error for an over-length line, got value of %d bytes", len(got))
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked the secret: %v", err)
	}
}
