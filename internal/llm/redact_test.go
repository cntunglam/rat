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

func TestRedact_WiderKeyNames(t *testing.T) {
	for _, in := range []string{
		"secret_key=s3cr3tvalue", "AWS_SECRET_ACCESS_KEY=wJalrXUtn", "SECRET_KEY=djangoval",
		"private_key=pk123", "access_key=ak123", "password=hunter2", "passwd=hunter2", "pwd=hunter2",
		`{"password": "hunter2"}`,
	} {
		got := Redact(in)
		require.Contains(t, got, "[REDACTED]", in)
		for _, leak := range []string{"s3cr3tvalue", "wJalrXUtn", "djangoval", "pk123", "ak123", "hunter2"} {
			require.NotContains(t, got, leak, in)
		}
	}
}

func TestRedact_AuthorizationSchemes(t *testing.T) {
	got := Redact("Authorization: token ghp_abc123")
	require.NotContains(t, got, "ghp_abc123")
	got = Redact("Authorization: Basic dXNlcjpwYXNz")
	require.NotContains(t, got, "dXNlcjpwYXNz")
	require.Contains(t, got, "Authorization: Basic [REDACTED]")
}

func TestRedact_QuotedAndPunctuatedValues(t *testing.T) {
	got := Redact(`api_key="foo bar" next`)
	require.NotContains(t, got, "foo")
	require.NotContains(t, got, "bar")
	require.Contains(t, got, "next")
	got = Redact(`secret='a b c'`)
	require.NotContains(t, got, "b c")
	require.NotContains(t, Redact("token=abc;def"), "def")
	require.NotContains(t, Redact("token=ab,cd"), "cd")
	require.NotContains(t, Redact(`api_key="foo bar`), "bar")
}

func TestRedact_MultipleSecretsInOneString(t *testing.T) {
	got := Redact("password=p1 Bearer tok2 mail bob@x.io secret_key=\"s 3\" end")
	for _, leak := range []string{"p1", "tok2", "bob", "s 3"} {
		require.NotContains(t, got, leak)
	}
	require.Contains(t, got, "end")
}

func TestRedactURL_StripsQueryAndUserinfo(t *testing.T) {
	got := RedactURL("https://u:p@h.example/reset/x?token=abc#frag")
	require.Equal(t, "https://h.example/reset/x", got)
	require.NotContains(t, got, "token")
	require.NotContains(t, got, "u:p@")
	require.NotContains(t, got, "frag")
}

func TestRedactURL_NonURLStripsTail(t *testing.T) {
	got := RedactURL("not a url?token=abc")
	require.NotContains(t, got, "abc")
	require.NotContains(t, got, "token")
	require.Equal(t, "not a url", got)
}

// TestRedact_BareBasicToken closes the pre-existing gap where a Basic/Token
// credential with no "Authorization:" prefix (reflected in a body, or carried by
// a non-Authorization header passed through Redact) reached the provider, while a
// bare Bearer token was already masked. A credential-shaped value is masked;
// ordinary prose and a WWW-Authenticate challenge are not mangled.
func TestRedact_BareBasicToken(t *testing.T) {
	require.Equal(t, "Basic [REDACTED]", Redact("Basic dXNlcjpwYXNzd29yZA=="))
	require.Equal(t, "Token [REDACTED]", Redact("Token aGVsbG8xMjM0NQ"))
	require.NotContains(t, Redact("the value was Basic dXNlcjpwYXNz here"), "dXNlcjpwYXNz")
	// prose / challenge text (no credential-shaped value) is left intact
	require.Equal(t, "Basic authentication is required", Redact("Basic authentication is required"))
	require.Equal(t, `WWW-Authenticate: Basic realm="corp"`, Redact(`WWW-Authenticate: Basic realm="corp"`))
	// the keyed Authorization form still collapses to one [REDACTED]
	require.Equal(t, "Authorization: Basic [REDACTED]", Redact("Authorization: Basic dXNlcjpwdw=="))
	// Title-case prose is left intact (a single leading capital is not a signal)
	require.Equal(t, "Basic Authentication required", Redact("Basic Authentication required"))
	require.Equal(t, "Token Endpoint", Redact("Token Endpoint"))
	require.Equal(t, "Basic Settings", Redact("Basic Settings"))
	// the scheme/credential must be on one line: a newline ends the scheme match,
	// so the following header name is not swallowed
	require.Equal(t, "X: Basic\nContent-Type: text/html", Redact("X: Basic\nContent-Type: text/html"))
}

// An Authorization value is masked whole (only the scheme word survives): a
// token whose characters fall outside the bearer value regex's class — e.g. a
// Laravel Sanctum "1|plaintext" pipe token — must not leak its tail.
func TestRedactHeaderValue_AuthorizationMaskedWhole(t *testing.T) {
	require.Equal(t, "Bearer [REDACTED]", RedactHeaderValue("Authorization", "Bearer 1|PlaintextSecret"))
	require.Equal(t, "Bearer [REDACTED]", RedactHeaderValue("authorization", "Bearer 1|PlaintextSecret"))
	require.Equal(t, "Basic [REDACTED]", RedactHeaderValue("Proxy-Authorization", "Basic dXNlcjpw|ss"))
	// A value with no scheme word is masked whole.
	require.Equal(t, "[REDACTED]", RedactHeaderValue("Authorization", "1|PlaintextSecret"))
	// Ordinary tokens keep the same shape as before.
	require.Equal(t, "Bearer [REDACTED]", RedactHeaderValue("Authorization", "Bearer sekrit.jwt.value"))
	// Idempotent: re-masking an already-masked value is stable.
	require.Equal(t, "Bearer [REDACTED]", RedactHeaderValue("Authorization", "Bearer [REDACTED]"))
}
