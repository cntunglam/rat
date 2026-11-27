package llm

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedact_MasksBearerToken(t *testing.T) {
	got := Redact("Authorization: Bearer eyJhbGciOi.abc-def_123")
	require.Contains(t, got, "Bearer [REDACTED]")
	require.NotContains(t, got, "eyJhbGciOi")
}

func TestRedact_MasksApiKeyAssignment(t *testing.T) {
	got := Redact("config api_key=AKIAABCDEFGH12345 done")
	require.Contains(t, got, "api_key=[REDACTED]")
	require.NotContains(t, got, "AKIA")
	got = Redact(`"secret": "hunter2"`)
	require.NotContains(t, got, "hunter2")
}

func TestRedact_MasksEmail(t *testing.T) {
	got := Redact("contact alice.smith+x@example.co.uk now")
	require.NotContains(t, got, "alice")
	require.Contains(t, got, "[REDACTED]")
}

func TestRedact_LeavesOrdinaryTextUnchanged(t *testing.T) {
	s := "The server responded with HTTP 200 and a login form."
	require.Equal(t, s, Redact(s))
}
