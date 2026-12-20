package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestLoginSpec_YAML(t *testing.T) {
	var e Engagement
	require.NoError(t, yaml.Unmarshal([]byte("browser_login:\n  url: https://x.test/login\n  username: u\n  password: p\n  user_field: '#u'\n"), &e))
	require.Equal(t, LoginSpec{URL: "https://x.test/login", Username: "u", Password: "p", UserField: "#u"}, e.BrowserLogin)
}

func TestPasswordResetFlow_YAML(t *testing.T) {
	// A password_reset_flow block decodes its URL and field selectors.
	var e Engagement
	require.NoError(t, yaml.Unmarshal([]byte("password_reset_flow:\n  url: https://x.test/forgot\n  email_field: '#email'\n  submit_field: '#go'\n"), &e))
	require.Equal(t, PasswordResetFlow{URL: "https://x.test/forgot", EmailField: "#email", SubmitField: "#go"}, e.PasswordResetFlow)
}

func TestPasswordResetFlow_OmittedIsZero(t *testing.T) {
	// An omitted password_reset_flow block yields a zero-value spec (URL==""),
	// which the reset rate-limit check reads as "no reset flow configured".
	var e Engagement
	require.NoError(t, yaml.Unmarshal([]byte("name: x\n"), &e))
	require.Equal(t, PasswordResetFlow{}, e.PasswordResetFlow)
	require.Empty(t, e.PasswordResetFlow.URL)
}

func TestLoad_RegistrationFlow(t *testing.T) {
	// A registration_flow block round-trips through Load (KnownFields(true) is on,
	// so the yaml tags must match exactly or the whole config fails to parse).
	e, err := Load("testdata/registration_flow.yaml")
	require.NoError(t, err)
	require.Equal(t, RegistrationFlow{
		URL:           "https://staging.example.com/register",
		IdentityField: "#email",
		Fields: []RegistrationField{
			{Selector: "#password", Value: "Passw0rd!benign"},
			{Selector: "#confirm", Value: "Passw0rd!benign"},
		},
		SubmitField: "#signup",
	}, e.RegistrationFlow)

	// An omitted registration_flow block yields a zero-value spec (URL==""), which
	// the registration rate-limit check reads as "no registration flow configured".
	noneLoaded, err := Load("testdata/valid.yaml")
	require.NoError(t, err)
	require.Equal(t, RegistrationFlow{}, noneLoaded.RegistrationFlow)
	require.Empty(t, noneLoaded.RegistrationFlow.URL)
}

func TestLoginSpec_NeverPrintsCredentials(t *testing.T) {
	e := Engagement{BrowserLogin: LoginSpec{URL: "https://x.test/login", Username: "alice-user", Password: "hunter2-pw"}}
	for _, s := range []string{fmt.Sprintf("%v", e), fmt.Sprintf("%+v", e), fmt.Sprintf("%#v", e), fmt.Sprint(e.BrowserLogin)} {
		require.NotContains(t, s, "hunter2-pw")
		require.NotContains(t, s, "alice-user")
	}
}

func TestLoad_Valid(t *testing.T) {
	e, err := Load("testdata/valid.yaml")
	require.NoError(t, err)
	require.Len(t, e.Accounts, 2)
	require.Equal(t, []string{"staging.example.com"}, e.Scope.InScope)
}

func TestLoad_RejectsFewerThanTwoAccounts(t *testing.T) {
	_, err := Load("testdata/one_account.yaml")
	require.ErrorContains(t, err, "at least 2 accounts")
}

func TestLoad_RejectsMissingScope(t *testing.T) {
	_, err := Load("testdata/no_scope.yaml")
	require.ErrorContains(t, err, "in_scope")
}

func TestLoad_RejectsMissingAuthorizationAck(t *testing.T) {
	_, err := Load("testdata/no_ack.yaml")
	require.ErrorContains(t, err, "authorization_ack")
}

func TestLoad_RejectsNonPositiveMaxRequests(t *testing.T) {
	_, err := Load("testdata/zero_budget.yaml")
	require.ErrorContains(t, err, "max_requests")
}

func TestLoad_RejectsMalformedCIDR(t *testing.T) {
	// A scope entry that looks like an IP/CIDR (slash, IP-alphabet chars) but
	// parses as neither an IP nor a CIDR (bits > 32) must be rejected at load.
	_, err := Load("testdata/malformed_cidr.yaml")
	require.ErrorContains(t, err, "not a valid IP or CIDR")
}

func TestLoad_RejectsUnknownKey(t *testing.T) {
	_, err := Load("testdata/unknown_key.yaml")
	require.Error(t, err)
}

func TestLoad_OpenAICompatibleRequiresBaseURL(t *testing.T) {
	_, err := Load("testdata/openai_no_base_url.yaml")
	require.ErrorContains(t, err, "base_url")
}

func TestLoad_OpenAICompatibleWithBaseURLOK(t *testing.T) {
	e, err := Load("testdata/openai_with_base_url.yaml")
	require.NoError(t, err)
	require.Equal(t, "http://localhost:11434/v1", e.Provider.BaseURL)
	require.Equal(t, "LOCAL_LLM_KEY", e.Provider.APIKeyEnv)
	require.Equal(t, 4096, e.Provider.MaxTokens)
}

func TestLoad_AnthropicIgnoresBaseURL(t *testing.T) {
	e, err := Load("testdata/valid.yaml")
	require.NoError(t, err)
	require.Equal(t, "anthropic", e.Provider.Name)
	require.Empty(t, e.Provider.BaseURL)
}

func TestValidate_ModelVerifierRequiresModel(t *testing.T) {
	base := func() *Engagement {
		return &Engagement{
			Provider:         ProviderConfig{Name: ProviderAnthropic},
			Targets:          []string{"https://host"},
			Accounts:         []Account{{ID: "a"}, {ID: "b"}},
			Scope:            Scope{InScope: []string{"host"}},
			AuthorizationAck: true,
			Budgets:          Budgets{MaxRequests: 1},
			Verifier:         "model",
		}
	}
	// verifier: "model" with no verifier_model name is rejected.
	err := base().validate()
	require.ErrorContains(t, err, "verifier_model")

	// With a verifier_model name present it validates.
	e := base()
	e.VerifierModel = ProviderConfig{Name: ProviderAnthropic, Model: "m"}
	require.NoError(t, e.validate())
}

func TestConfig_AuditLogDefaultsTrue(t *testing.T) {
	// A config that omits audit_log resolves to true (the audit log is on by
	// default): a bool's zero value is false, so this proves the Load-time seed.
	e, err := Load("testdata/valid.yaml")
	require.NoError(t, err)
	require.True(t, e.AuditLog, "an omitted audit_log key must resolve to true")

	// An explicit audit_log: false overwrites the seeded default.
	off, err := Load("testdata/audit_off.yaml")
	require.NoError(t, err)
	require.False(t, off.AuditLog, "audit_log: false must disable the audit log")
}

func TestConfig_InjectionConcernsDefaultsTrue(t *testing.T) {
	// An omitted injection_concerns key resolves to true (the passive concern
	// surfacer is on by default): a bool's zero value is false, so this proves the
	// Load-time seed. The confidence floor defaults to 0.5 when unset.
	e, err := Load("testdata/valid.yaml")
	require.NoError(t, err)
	require.True(t, e.InjectionConcerns, "an omitted injection_concerns key must resolve to true")
	require.Equal(t, DefaultInjectionConcernFloor, e.InjectionConcernFloor, "an unset floor must default to 0.5")

	// An explicit injection_concerns: false overwrites the seeded default.
	off, err := Load("testdata/injection_concerns_off.yaml")
	require.NoError(t, err)
	require.False(t, off.InjectionConcerns, "injection_concerns: false must disable the surfacer")
}

func TestConfig_RateLimitAttemptsDefault(t *testing.T) {
	// A config that does not set rate_limit_attempts defaults to 12.
	e, err := Load("testdata/valid.yaml")
	require.NoError(t, err)
	require.Equal(t, DefaultRateLimitAttempts, e.RateLimitAttempts)
	require.Equal(t, 12, e.RateLimitAttempts, "the default must be 12")
}

func TestConfig_AllowDestructiveDefaultsFalse(t *testing.T) {
	e, err := Load("testdata/valid.yaml")
	require.NoError(t, err)
	require.False(t, e.AllowDestructive, "an omitted allow_destructive key must resolve to false")
}

func TestConfig_DestructiveRejectedOnProduction(t *testing.T) {
	_, err := Load("testdata/destructive_prod.yaml")
	require.Error(t, err)
	require.Contains(t, err.Error(), "allow_destructive")
	require.Contains(t, err.Error(), "is_production")
}

func TestConfig_DestructiveOkNonProduction(t *testing.T) {
	e, err := Load("testdata/destructive_nonprod.yaml")
	require.NoError(t, err)
	require.True(t, e.AllowDestructive)
}

func TestLoad_MaxLoopbacksDefaultsTo3(t *testing.T) {
	// A config that does not set max_loopbacks defaults to 3.
	e, err := Load("testdata/valid.yaml")
	require.NoError(t, err)
	require.Equal(t, 3, e.MaxLoopbacks)
	// The verifier defaults to human when unset.
	require.Equal(t, "human", e.Verifier)
}

// TestValidate_RejectsWhitespaceOnlyBaseURL proves M8: a whitespace-only
// base_url for the openai-compatible provider is rejected with the clean
// validation message, not treated as a usable local endpoint.
func TestValidate_RejectsWhitespaceOnlyBaseURL(t *testing.T) {
	e := &Engagement{
		Provider:         ProviderConfig{Name: ProviderOpenAICompatible, BaseURL: "   \t "},
		Accounts:         []Account{{ID: "a"}, {ID: "b"}},
		Scope:            Scope{InScope: []string{"host"}},
		AuthorizationAck: true,
		Budgets:          Budgets{MaxRequests: 1},
	}
	err := e.validate()
	require.ErrorContains(t, err, "base_url")
}

// targetsBase is a minimal otherwise-valid engagement for the targets rules.
func targetsBase(targets ...string) *Engagement {
	return &Engagement{
		Provider:         ProviderConfig{Name: ProviderAnthropic},
		Targets:          targets,
		Accounts:         []Account{{ID: "a"}, {ID: "b"}},
		Scope:            Scope{InScope: []string{"app.example.com"}},
		AuthorizationAck: true,
		Budgets:          Budgets{MaxRequests: 1},
	}
}

// An engagement with no targets runs a full priced LLM scan that sends zero
// requests and reports "0 findings" — a false-clean trap that must be refused
// at Load.
func TestValidate_RequiresAtLeastOneTarget(t *testing.T) {
	require.ErrorContains(t, targetsBase().validate(), "at least one")
}

// A scheme-less host (denied by the policy engine on every fetch) or any
// non-absolute http(s) URL is a config error, not a silent no-op run.
func TestValidate_RejectsNonAbsoluteTargets(t *testing.T) {
	for _, bad := range []string{"app.example.com", "/relative/path", "ftp://app.example.com", "http://", "   "} {
		require.ErrorContains(t, targetsBase(bad).validate(), "absolute http(s) URL", bad)
	}
}

func TestValidate_AcceptsAbsoluteHTTPTargets(t *testing.T) {
	require.NoError(t, targetsBase("https://app.example.com", "http://127.0.0.1:3000/").validate())
}

// writeEngagement renders a loadable YAML engagement for the given targets.
func writeEngagement(t *testing.T, targets ...string) string {
	t.Helper()
	list := ""
	for _, v := range targets {
		list += "\n  - " + fmt.Sprintf("%q", v)
	}
	body := "name: targets-test\ntargets:" + list +
		"\nscope:\n  in_scope:\n    - app.example.com" +
		"\naccounts:\n  - {id: a, role: user, bearer_token: x}\n  - {id: b, role: user, bearer_token: y}" +
		"\nauthorization_ack: true\nbudgets:\n  max_requests: 10\n"
	p := filepath.Join(t.TempDir(), "e.yaml")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func TestValidTarget(t *testing.T) {
	require.NoError(t, ValidTarget("https://app.example.com"))
	require.NoError(t, ValidTarget("http://127.0.0.1:3000/"))
	require.NoError(t, ValidTarget("  https://app.example.com  "), "surrounding whitespace is tolerated")
	for _, bad := range []string{"", "   ", "app.example.com", "/relative/path", "ftp://app.example.com", "http://"} {
		require.ErrorContains(t, ValidTarget(bad), "absolute http(s) URL", bad)
	}
}

// A whitespace-padded target must not survive Load: the policy engine refuses
// every request to the untrimmed string.
func TestLoad_TrimsTargetWhitespace(t *testing.T) {
	p := writeEngagement(t, "  https://app.example.com/x  ")
	e, err := Load(p)
	require.NoError(t, err)
	assert.Equal(t, []string{"https://app.example.com/x"}, e.Targets)
}

func TestLoad_RejectsInvalidTargets(t *testing.T) {
	_, err := Load(writeEngagement(t, "app.example.com"))
	require.ErrorContains(t, err, "absolute http(s) URL")
}

func TestBootstrap_PromptableDefaults(t *testing.T) {
	e := Bootstrap()
	require.True(t, e.Promptable)
	require.Empty(t, e.Targets)
	require.Empty(t, e.Scope.InScope)
	require.Empty(t, e.Accounts)
	require.Equal(t, 400, e.Budgets.MaxRequests)
	require.Equal(t, 20*time.Minute, e.Budgets.MaxDuration)
	require.Equal(t, 600000, e.Budgets.MaxTokens)
	require.False(t, e.IsProduction)
	require.True(t, e.RefuseOnProduction)
	require.NotEmpty(t, e.OutputDir)
}

func TestLoginSpec_PasswordlessFields_YAML(t *testing.T) {
	// The passwordless fields round-trip through YAML with their exact tags.
	var e Engagement
	y := "browser_login:\n" +
		"  url: https://x.test/login\n" +
		"  method: magic_link\n" +
		"  email_field: '#email'\n" +
		"  request_submit_field: '#send'\n" +
		"  verify_url_pattern: 'https://x.test/auth/magic-login/verify?token={code}'\n" +
		"  code_field: '#otp'\n" +
		"  code_submit_field: '#verify'\n"
	require.NoError(t, yaml.Unmarshal([]byte(y), &e))
	require.Equal(t, LoginSpec{
		URL:                "https://x.test/login",
		Method:             LoginMethodMagicLink,
		EmailField:         "#email",
		RequestSubmitField: "#send",
		VerifyURLPattern:   "https://x.test/auth/magic-login/verify?token={code}",
		CodeField:          "#otp",
		CodeSubmitField:    "#verify",
	}, e.BrowserLogin)
}

func browserLoginBase(login LoginSpec) *Engagement {
	return &Engagement{
		Provider:         ProviderConfig{Name: ProviderAnthropic},
		Targets:          []string{"https://x.test"},
		Accounts:         []Account{{ID: "a"}, {ID: "b"}},
		Scope:            Scope{InScope: []string{"host"}},
		AuthorizationAck: true,
		Budgets:          Budgets{MaxRequests: 1},
		BrowserLogin:     login,
	}
}

func TestValidate_BrowserLogin_PasswordDefault(t *testing.T) {
	// An empty method defaults to password and requires none of the new fields.
	require.NoError(t, browserLoginBase(LoginSpec{URL: "https://x.test/login", Username: "u", Password: "p"}).validate())
	// An explicit password method also validates with nothing extra.
	require.NoError(t, browserLoginBase(LoginSpec{URL: "https://x.test/login", Method: LoginMethodPassword}).validate())
}

func TestValidate_BrowserLogin_MagicLink(t *testing.T) {
	// A complete magic_link spec (no email field needed; found heuristically) validates.
	require.NoError(t, browserLoginBase(LoginSpec{
		URL:              "https://x.test/login",
		Method:           LoginMethodMagicLink,
		VerifyURLPattern: "https://x.test/verify?token={code}",
	}).validate())

	// verify_url_pattern is optional: omitting it is valid and means the operator
	// pastes the full magic link at login time.
	require.NoError(t, browserLoginBase(LoginSpec{URL: "https://x.test/login", Method: LoginMethodMagicLink}).validate())
}

func TestValidate_BrowserLogin_OTP(t *testing.T) {
	// A complete otp spec (code_field present) validates.
	require.NoError(t, browserLoginBase(LoginSpec{
		URL:       "https://x.test/login",
		Method:    LoginMethodOTP,
		CodeField: "#otp",
	}).validate())

	// Missing code_field is rejected, naming the field and the method.
	err := browserLoginBase(LoginSpec{URL: "https://x.test/login", Method: LoginMethodOTP}).validate()
	require.ErrorContains(t, err, "code_field")
	require.ErrorContains(t, err, "otp")
}

func TestValidate_BrowserLogin_UnknownMethod(t *testing.T) {
	err := browserLoginBase(LoginSpec{URL: "https://x.test/login", Method: "carrier_pigeon"}).validate()
	require.ErrorContains(t, err, "carrier_pigeon")
	// The error guides the operator by naming a valid method.
	require.ErrorContains(t, err, LoginMethodMagicLink)
}

func TestLoad_BrowserLogin_MagicLinkRoundTrip(t *testing.T) {
	// A magic_link block passes through Load (KnownFields(true) is on, so the
	// tags must match exactly), both with verify_url_pattern (bare-token mode)
	// and without it (operator pastes the full link).
	dir := t.TempDir()
	withPath := dir + "/magic_with.yaml"
	withoutPath := dir + "/magic_without.yaml"
	base, err := os.ReadFile("testdata/valid.yaml")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(withPath, append(base, []byte("\nbrowser_login:\n  url: https://x.test/login\n  method: magic_link\n  verify_url_pattern: 'https://x.test/verify?token={code}'\n")...), 0o600))
	require.NoError(t, os.WriteFile(withoutPath, append(base, []byte("\nbrowser_login:\n  url: https://x.test/login\n  method: magic_link\n")...), 0o600))

	e, err := Load(withPath)
	require.NoError(t, err)
	require.Equal(t, LoginMethodMagicLink, e.BrowserLogin.Method)
	require.Equal(t, "https://x.test/verify?token={code}", e.BrowserLogin.VerifyURLPattern)

	e, err = Load(withoutPath)
	require.NoError(t, err)
	require.Equal(t, LoginMethodMagicLink, e.BrowserLogin.Method)
}

func TestLoginSpec_PasswordlessNeverPrintsCredentials(t *testing.T) {
	e := Engagement{BrowserLogin: LoginSpec{
		URL:                "https://x.test/login",
		Username:           "alice-user",
		Password:           "hunter2-pw",
		Method:             LoginMethodMagicLink,
		EmailField:         "#email",
		RequestSubmitField: "#send",
		VerifyURLPattern:   "https://x.test/verify?token={code}",
		CodeField:          "#otp",
		CodeSubmitField:    "#verify",
	}}
	for _, s := range []string{fmt.Sprintf("%v", e), fmt.Sprintf("%+v", e), fmt.Sprintf("%#v", e), fmt.Sprint(e.BrowserLogin)} {
		require.NotContains(t, s, "hunter2-pw")
		require.NotContains(t, s, "alice-user")
		// The non-secret new fields are printed verbatim.
		require.Contains(t, s, "magic_link")
		require.Contains(t, s, "{code}")
	}
}

// ---- OAST collaborator config (PR-3 row C2) ----

func TestLoad_OASTAbsentIsDisabled(t *testing.T) {
	// An omitted oast block leaves the feature OFF: zero value, not enabled, and
	// no defaults are applied (nothing consumes them).
	e, err := Load("testdata/valid.yaml")
	require.NoError(t, err)
	require.Equal(t, OASTConfig{}, e.OAST)
	require.False(t, e.OAST.Enabled())
	require.Zero(t, e.OAST.PollInterval)
	require.Zero(t, e.OAST.Wait)
}

func TestLoad_OASTParsedWithDefaults(t *testing.T) {
	e, err := Load("testdata/oast.yaml")
	require.NoError(t, err)
	require.True(t, e.OAST.Enabled())
	require.Equal(t, "https://oast.example.com", e.OAST.ServerURL)
	require.Equal(t, "RAT_OAST_TOKEN", e.OAST.APITokenEnv)
	require.Equal(t, 5*time.Second, e.OAST.PollInterval)
	require.Equal(t, 90*time.Second, e.OAST.Wait)

	// Unset poll_interval/wait resolve to the documented 2s/60s defaults.
	min, err := Load("testdata/oast_min.yaml")
	require.NoError(t, err)
	require.True(t, min.OAST.Enabled())
	require.Equal(t, DefaultOASTPollInterval, min.OAST.PollInterval)
	require.Equal(t, DefaultOASTWait, min.OAST.Wait)
	require.Equal(t, 2*time.Second, min.OAST.PollInterval)
	require.Equal(t, 60*time.Second, min.OAST.Wait)
}

func TestLoad_OASTRejectsNonHTTPS(t *testing.T) {
	// Validation requires an ABSOLUTE https:// URL; plaintext http is refused at
	// Load (the collaborator receives interaction data and possibly a token).
	_, err := Load("testdata/oast_http.yaml")
	require.Error(t, err)
	require.Contains(t, err.Error(), "oast.server_url")
	require.Contains(t, err.Error(), "https")
}

func TestLoad_OASTRejectsTokenInFile(t *testing.T) {
	// The token is env-only: a `token:` key inside the oast block is an unknown
	// field, and KnownFields(true) rejects the whole config at Load.
	_, err := Load("testdata/oast_token_in_file.yaml")
	require.Error(t, err)
	require.Contains(t, err.Error(), "token")
}

func TestOASTConfig_APITokenFromEnvOnly(t *testing.T) {
	// No api_token_env: no token, no error (anonymous collaborator).
	tok, err := OASTConfig{ServerURL: "https://oast.example.com"}.APIToken()
	require.NoError(t, err)
	require.Empty(t, tok)

	// api_token_env set and exported: the value comes from the environment.
	t.Setenv("RAT_OAST_TOKEN", "tok-value-from-env")
	tok, err = OASTConfig{ServerURL: "https://oast.example.com", APITokenEnv: "RAT_OAST_TOKEN"}.APIToken()
	require.NoError(t, err)
	require.Equal(t, "tok-value-from-env", tok)

	// api_token_env set but UNSET in the environment: an error naming the
	// VARIABLE (never a value) so the caller fails closed.
	tok, err = OASTConfig{ServerURL: "https://oast.example.com", APITokenEnv: "RAT_OAST_TOKEN_MISSING"}.APIToken()
	require.Error(t, err)
	require.Empty(t, tok)
	require.Contains(t, err.Error(), "RAT_OAST_TOKEN_MISSING")
}
