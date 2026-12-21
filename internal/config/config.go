// Package config loads and validates the engagement configuration.
package config

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// MCPAllow is one pre-approved destructive check: an exact class and target.
type MCPAllow struct {
	Class  string `yaml:"class"`
	Target string `yaml:"target"`
}

// Engagement is the full configuration for a single pentest engagement.
type Engagement struct {
	Name               string         `yaml:"name"`
	Targets            []string       `yaml:"targets"`
	Scope              Scope          `yaml:"scope"`
	Accounts           []Account      `yaml:"accounts"`
	Policy             PolicyConfig   `yaml:"policy"`
	Budgets            Budgets        `yaml:"budgets"`
	Provider           ProviderConfig `yaml:"provider"`
	APISpecPath        string         `yaml:"api_spec_path"`
	SourceRepoPath     string         `yaml:"source_repo_path"`
	AuthorizationAck   bool           `yaml:"authorization_ack"`
	IsProduction       bool           `yaml:"is_production"`
	RefuseOnProduction bool           `yaml:"refuse_on_production"`
	// AllowDestructive is the master kill-switch for destructive injection
	// payloads. Default false; it can never be enabled against production.
	AllowDestructive bool   `yaml:"allow_destructive"`
	OutputDir        string `yaml:"output_dir"`

	// Promptable marks an in-memory bootstrap engagement (rat mcp with no config
	// file). Runtime-only: never read from YAML. Validation is deferred until the
	// operator supplies targets/scope/accounts via prompts.
	Promptable bool `yaml:"-"`

	// MCPAllowlist pre-approves specific destructive (class,target) checks for
	// the MCP server, skipping the interactive elicitation. Server-launch config
	// only (the MCP client can never set it). Empty = nothing pre-approved.
	MCPAllowlist []MCPAllow `yaml:"mcp_allowlist,omitempty"`

	// BrowserLogin optionally drives a login form in the recon browser to
	// capture an authenticated session. Credentials are never logged.
	BrowserLogin LoginSpec `yaml:"browser_login,omitempty"`

	// PasswordResetFlow optionally tells the execute-phase password-reset
	// rate-limit check how to reach and fill the "forgot password" form. It
	// carries no credentials (just a URL and field selectors), so no masking is
	// needed. A zero value (URL == "") means no reset flow is configured and the
	// check no-ops; the replay count reuses RateLimitAttempts.
	PasswordResetFlow PasswordResetFlow `yaml:"password_reset_flow,omitempty"`

	// RegistrationFlow optionally tells the execute-phase registration
	// rate-limit check how to reach and fill the sign-up form. It carries no
	// credentials (just a URL, field selectors and benign field values; an
	// operator may use ${VAR} in a Fields value for a secret, expanded at capture
	// time like login creds), so no masking is needed. A zero value (URL == "")
	// means no registration flow is configured and the check no-ops; the replay
	// count reuses RateLimitAttempts. The duplicate identity value is NOT
	// configured here — it is forced to BrowserLogin.Username at runtime.
	RegistrationFlow RegistrationFlow `yaml:"registration_flow,omitempty"`

	// BrowserRecon turns on the opt-in headless-browser recon pass in discover
	// (default false). It is off by default because it accepts a known scope
	// residual (WebSocket/preconnect cannot be interceptor-gated). ChromePath is
	// an explicit Chrome/Chromium binary path; when empty the binary is
	// discovered on the local machine.
	BrowserRecon bool   `yaml:"browser_recon"`
	ChromePath   string `yaml:"chrome_path,omitempty"`

	// Network reconnaissance options. EnableCT additionally queries
	// certificate transparency for subdomains; FullPortScan sweeps all TCP
	// ports; UDPScan adds a (privileged) UDP scan.
	EnableCT     bool `yaml:"enable_ct"`
	FullPortScan bool `yaml:"full_port_scan"`
	UDPScan      bool `yaml:"udp_scan"`

	// Phased-engagement gate configuration. Verifier selects the gate used
	// between phases: "human" (default) keeps an operator in the loop, "model"
	// uses the big-model ModelVerifier (full autonomy). VerifierModel is the
	// provider for that model gate (required when Verifier=="model"). MaxLoopbacks
	// bounds verify-gate loop-backs (default 3 when zero). AllowModelApprovedMutations
	// lets the model gate approve mutating tests; without it the gate refuses them
	// regardless of the model's answer. AutoApproveSafe is reserved for a future
	// non-interactive safe-item approval shortcut.
	Verifier                    string         `yaml:"verifier"`
	VerifierModel               ProviderConfig `yaml:"verifier_model"`
	AutoApproveSafe             bool           `yaml:"auto_approve_safe"`
	MaxLoopbacks                int            `yaml:"max_loopbacks"`
	AllowModelApprovedMutations bool           `yaml:"allow_model_approved_mutations"`

	// AuditLog turns on the per-workspace SQLite audit log (<workspace>/audit.db).
	// It DEFAULTS TO TRUE: Load seeds the field true before decoding so an omitted
	// key stays on, while an explicit `audit_log: false` reverts to today's
	// behavior (no audit.db). A bool's zero value is false, so the default cannot
	// live in applyDefaults — it is seeded in Load before the YAML overwrites it.
	AuditLog bool `yaml:"audit_log"`

	// InjectionConcerns turns on the passive command-injection / XXE "concern"
	// surfacer in discover: a deterministic signal pass over the recon surface
	// plus ONE bounded LLM call that writes a rationale + confidence per
	// candidate. No injection payload is ever sent; survivors are recorded as
	// Unverified review candidates (Verification="concern"). It DEFAULTS TO TRUE
	// and is seeded in Load like audit_log (a bool's zero value is false, so the
	// default cannot live in applyDefaults); `injection_concerns: false` opts out.
	InjectionConcerns bool `yaml:"injection_concerns"`
	// InjectionConcernFloor is the minimum model confidence (0..1) a concern
	// candidate must clear to be recorded. Zero (or unset) resolves to 0.5 in
	// applyDefaults; the surfacer also treats any value <= 0 as 0.5 defensively.
	InjectionConcernFloor float64 `yaml:"injection_concern_floor"`

	// RateLimitAttempts is the number of failed-login attempts the execute-phase
	// test_rate_limit check replays against the configured login page to probe for
	// a missing rate limit / anti-automation brake. Zero (or unset) resolves to
	// DefaultRateLimitAttempts in applyDefaults.
	RateLimitAttempts int `yaml:"rate_limit_attempts"`

	// JWTPublicKey optionally supplies the target's public key to the
	// switch-gated jwt-forgery check for its RS256->HS256 key-confusion forgery:
	// either inline PEM text or a `file://` path to a PEM file. It is resolved and
	// validated at Load (see ParsePublicKeyPEM) so a typo is a clear config error
	// instead of a silently skipped forgery. Empty (the default) means no
	// configured key source; the check then relies only on the JWKS it can mine in
	// scope. It holds a PUBLIC key (no secret), so it is not masked.
	JWTPublicKey string `yaml:"jwt_public_key,omitempty"`
	// OAST configures the opt-in out-of-band (OAST) collaborator that powers the
	// proven SSRF / command-injection / XXE oracles and nuclei's interactsh
	// templates. It is DISABLED unless server_url is set: with no collaborator,
	// no out-of-band check is proposed or run (the passive concern surfacer and
	// every in-band check are unaffected). Collaborator traffic is tooling infra:
	// it never goes through the HTTP engine or the target request budget, but
	// every registration/poll/hit is audit-logged.
	OAST OASTConfig `yaml:"oast,omitempty"`
}

// VerifierHuman and VerifierModel are the accepted values for Engagement.Verifier.
const (
	VerifierHuman     = "human"
	VerifierModelName = "model"
)

// DefaultMaxLoopbacks is the loop-back cap applied when max_loopbacks is unset.
const DefaultMaxLoopbacks = 3

// DefaultInjectionConcernFloor is the model-confidence floor applied when
// injection_concern_floor is unset (or non-positive): a concern candidate must
// clear it to be recorded as a review candidate.
const DefaultInjectionConcernFloor = 0.5

// DefaultRateLimitAttempts is the number of failed-login attempts the execute-phase
// test_rate_limit check replays when rate_limit_attempts is unset (or zero).
const DefaultRateLimitAttempts = 12

// OASTConfig is the opt-in out-of-band collaborator (interactsh wire protocol)
// block. It is enabled iff ServerURL is set; the API token is read ONLY from
// the environment variable named by APITokenEnv (a token must never live in the
// config file — the decoder's KnownFields(true) rejects an oast.token key —
// and is never logged).
type OASTConfig struct {
	// ServerURL is the absolute https:// base URL of the interactsh server
	// (a public oast.* server or a self-hosted instance).
	ServerURL string `yaml:"server_url"`
	// APITokenEnv names the environment variable holding the server's API
	// token (empty = no token). The value itself is never stored or logged.
	APITokenEnv string `yaml:"api_token_env,omitempty"`
	// PollInterval is how often the collaborator is polled while waiting for an
	// interaction (default DefaultOASTPollInterval).
	PollInterval time.Duration `yaml:"poll_interval,omitempty"`
	// Wait is how long one out-of-band check waits for its interaction before
	// reporting no signal (default DefaultOASTWait).
	Wait time.Duration `yaml:"wait,omitempty"`
}

// Defaults for the oast block, applied in applyDefaults when it is enabled.
const (
	DefaultOASTPollInterval = 2 * time.Second
	DefaultOASTWait         = 60 * time.Second
)

// Enabled reports whether the OAST collaborator is configured: iff server_url
// is set. Everything out-of-band (the ssrf / command-injection / XXE oracles,
// nuclei's interactsh wiring) is gated on this.
func (o OASTConfig) Enabled() bool { return strings.TrimSpace(o.ServerURL) != "" }

// APIToken resolves the collaborator API token from the environment variable
// named by api_token_env. An empty APITokenEnv yields no token (anonymous
// server). A named-but-unset/empty variable is an error naming the VARIABLE
// (never a value): the caller fails closed and registers without leaking.
func (o OASTConfig) APIToken() (string, error) {
	name := strings.TrimSpace(o.APITokenEnv)
	if name == "" {
		return "", nil
	}
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("oast.api_token_env names %q but it is unset or empty", name)
}

// validateOAST checks the oast block when it is enabled: the collaborator
// receives interaction data (and possibly an API token), so its URL must be
// absolute and https:// — never plaintext http.
func validateOAST(o OASTConfig) error {
	if !o.Enabled() {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(o.ServerURL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("invalid oast.server_url %q: must be an absolute https:// URL", o.ServerURL)
	}
	if o.PollInterval < 0 || o.Wait < 0 {
		return errors.New("oast.poll_interval and oast.wait must not be negative")
	}
	return nil
}

// Scope lists host or host/path* glob patterns.
type Scope struct {
	InScope    []string `yaml:"in_scope"`
	OutOfScope []string `yaml:"out_of_scope"`
}

// Login method values accepted in LoginSpec.Method. An empty Method is treated
// as LoginMethodPassword.
const (
	LoginMethodPassword  = "password"
	LoginMethodMagicLink = "magic_link"
	LoginMethodOTP       = "otp"
)

// LoginSpec describes a browser login form. The selector fields are optional;
// when empty the form fields are located heuristically. Username and Password
// may reference environment variables as ${VAR} (expanded at login time; an
// unset variable is an error) so plaintext passwords need not live in YAML.
//
// Method selects the login flow: password (the default), magic_link or otp. The
// passwordless flows add a request step (EmailField, RequestSubmitField) and a
// verification step: magic_link substitutes a bare pasted token into the {code}
// placeholder of VerifyURLPattern (unused when the operator pastes a full URL),
// while otp types the code into CodeField and submits via CodeSubmitField.
type LoginSpec struct {
	URL         string `yaml:"url"`
	Username    string `yaml:"username"`
	Password    string `yaml:"password"`
	UserField   string `yaml:"user_field,omitempty"`
	PassField   string `yaml:"pass_field,omitempty"`
	SubmitField string `yaml:"submit_field,omitempty"`
	// Logout optionally overrides the logout-link discovery heuristic with an
	// explicit logout path or URL (resolved relative to the authenticated page),
	// used by browserrecon.Logout to exercise session invalidation.
	Logout string `yaml:"logout,omitempty"`

	// Method is the login flow: "password" (default when empty), "magic_link" or
	// "otp".
	Method string `yaml:"method,omitempty"`
	// EmailField is the selector for the email input of the magic-link / otp
	// request step (empty => located heuristically).
	EmailField string `yaml:"email_field,omitempty"`
	// RequestSubmitField is the selector for the submit button of the request step.
	RequestSubmitField string `yaml:"request_submit_field,omitempty"`
	// VerifyURLPattern is the magic-link verification URL whose {code} placeholder
	// receives a bare pasted token; unused when the operator pastes a full URL.
	VerifyURLPattern string `yaml:"verify_url_pattern,omitempty"`
	// CodeField is the selector for the OTP code input.
	CodeField string `yaml:"code_field,omitempty"`
	// CodeSubmitField is the selector for the OTP submit button.
	CodeSubmitField string `yaml:"code_submit_field,omitempty"`
}

// String and GoString mask the credentials so an accidental %v/%+v/%#v of an
// Engagement (or a LoginSpec) never prints the username or password. The method,
// selectors and verify_url_pattern carry no secrets and are printed verbatim.
func (l LoginSpec) String() string {
	return fmt.Sprintf("LoginSpec{URL:%q Username:[REDACTED] Password:[REDACTED] UserField:%q PassField:%q SubmitField:%q Method:%q EmailField:%q RequestSubmitField:%q VerifyURLPattern:%q CodeField:%q CodeSubmitField:%q}",
		l.URL, l.UserField, l.PassField, l.SubmitField, l.Method, l.EmailField, l.RequestSubmitField, l.VerifyURLPattern, l.CodeField, l.CodeSubmitField)
}

// GoString implements fmt.GoStringer; see String.
func (l LoginSpec) GoString() string { return l.String() }

// PasswordResetFlow describes the "forgot password" form the execute-phase
// reset rate-limit check replays against. The selector fields are optional; when
// empty the form fields are located heuristically. It carries no credentials, so
// no masking is needed. A zero value (URL == "") means no reset flow is
// configured.
type PasswordResetFlow struct {
	URL         string `yaml:"url"`
	EmailField  string `yaml:"email_field,omitempty"`
	SubmitField string `yaml:"submit_field,omitempty"`
}

// RegistrationField is one field the registration rate-limit check fills on the
// sign-up form: a selector and the benign value to type into it. A Value may
// reference an environment variable as ${VAR} (expanded at capture time like
// login credentials) so a secret need not live in YAML.
type RegistrationField struct {
	Selector string `yaml:"selector"`
	Value    string `yaml:"value"`
}

// RegistrationFlow describes the sign-up form the execute-phase registration
// rate-limit check replays against. The selector fields are optional; when empty
// the form fields are located heuristically. It carries no credentials (only a
// URL, selectors and benign field values), so no masking is needed. A zero value
// (URL == "") means no registration flow is configured. The duplicate identity
// value is NOT configured here — it is forced to BrowserLogin.Username at
// runtime; IdentityField names the selector it fills (empty => email heuristic).
type RegistrationFlow struct {
	URL           string              `yaml:"url"`
	IdentityField string              `yaml:"identity_field,omitempty"` // selector of the field the duplicate identity fills; empty => email heuristic
	Fields        []RegistrationField `yaml:"fields,omitempty"`         // other required sign-up fields (password, confirm, security answer...)
	SubmitField   string              `yaml:"submit_field,omitempty"`
}

// Account is a test identity used during the engagement.
type Account struct {
	ID          string            `yaml:"id"`
	Role        string            `yaml:"role"`
	BearerToken string            `yaml:"bearer_token"`
	Cookies     map[string]string `yaml:"cookies"`
}

// Budgets caps resource usage.
type Budgets struct {
	MaxRequests int           `yaml:"max_requests"`
	MaxDuration time.Duration `yaml:"max_duration"`
	MaxTokens   int           `yaml:"max_tokens"`
}

// PolicyConfig controls what actions are permitted.
type PolicyConfig struct {
	ReadOnly       bool     `yaml:"read_only"`
	AllowMutations bool     `yaml:"allow_mutations"`
	BlockedPaths   []string `yaml:"blocked_paths"`
}

// Provider names accepted in provider.name.
const (
	ProviderAnthropic        = "anthropic"
	ProviderOpenAI           = "openai"
	ProviderOpenAICompatible = "openai-compatible"
)

// ProviderConfig selects the LLM provider and model.
type ProviderConfig struct {
	Name      string `yaml:"name"`
	Model     string `yaml:"model"`
	BaseURL   string `yaml:"base_url"`
	APIKeyEnv string `yaml:"api_key_env"`
	MaxTokens int    `yaml:"max_tokens"`
}

// Load reads, parses and validates an engagement config file.
func Load(path string) (*Engagement, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	// Seed the audit-log default (true) BEFORE decoding: a bool's zero value is
	// false, so an omitted `audit_log` key must leave this pre-set true untouched,
	// while an explicit `audit_log: false` overwrites it.
	e := Engagement{AuditLog: true, InjectionConcerns: true}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	// Normalize before validating: a whitespace-padded target would pass the
	// URL check but be refused by the policy engine on every request.
	for i := range e.Targets {
		e.Targets[i] = strings.TrimSpace(e.Targets[i])
	}
	if err := e.validate(); err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	e.applyDefaults()
	// A non-error misconfiguration worth surfacing: the mutation opt-in only has
	// an effect under the model verifier gate.
	if e.AllowModelApprovedMutations && e.Verifier != VerifierModelName {
		log.Printf("WARNING: allow_model_approved_mutations is set but verifier is %q, not %q; the flag has no effect", e.Verifier, VerifierModelName)
	}
	return &e, nil
}

// Bootstrap returns an in-memory promptable engagement with no targets, scope or
// accounts. It deliberately does NOT call validate(): those are supplied later.
// OutputDir is a fresh temp dir (falls back to the OS temp dir on error).
func Bootstrap() *Engagement {
	e := &Engagement{
		Promptable:         true,
		AuditLog:           true,
		InjectionConcerns:  true,
		RefuseOnProduction: true,
		Budgets: Budgets{
			MaxRequests: 400,
			MaxDuration: 20 * time.Minute,
			MaxTokens:   600000,
		},
	}
	dir, err := os.MkdirTemp("", "rat-mcp-")
	if err != nil {
		dir = os.TempDir()
	}
	e.OutputDir = dir
	e.applyDefaults()
	return e
}

// applyDefaults fills in zero-valued fields that have a non-zero default. It runs
// after validate so a default never masks a validation error.
func (e *Engagement) applyDefaults() {
	if strings.TrimSpace(e.Verifier) == "" {
		e.Verifier = VerifierHuman
	}
	if e.MaxLoopbacks == 0 {
		e.MaxLoopbacks = DefaultMaxLoopbacks
	}
	if e.InjectionConcernFloor <= 0 {
		e.InjectionConcernFloor = DefaultInjectionConcernFloor
	}
	if e.RateLimitAttempts == 0 {
		e.RateLimitAttempts = DefaultRateLimitAttempts
	}
	if e.OAST.Enabled() {
		if e.OAST.PollInterval <= 0 {
			e.OAST.PollInterval = DefaultOASTPollInterval
		}
		if e.OAST.Wait <= 0 {
			e.OAST.Wait = DefaultOASTWait
		}
	}
}

func (e *Engagement) validate() error {
	if e.Provider.Name == ProviderOpenAICompatible && strings.TrimSpace(e.Provider.BaseURL) == "" {
		return errors.New("provider.base_url is required: openai-compatible provider requires base_url")
	}
	// Every target must be usable for a real request: an engagement with no
	// valid target runs a full priced scan that sends zero requests and
	// reports "0 findings".
	if len(e.Targets) == 0 {
		return errors.New("targets must list at least one absolute http(s) target URL")
	}
	for _, t := range e.Targets {
		if err := ValidTarget(t); err != nil {
			return err
		}
	}
	// Accounts are OPTIONAL: an unauthenticated scan is a first-class engagement.
	// Cross-account checks need a pair of identities, but that is a property of
	// those checks (see the IDOR proposal path), not a precondition for loading a
	// config — requiring two fabricated accounts to scan a public app meant sending
	// junk credentials to the target. Duplicate ids are still rejected: they would
	// make an identity ambiguous.
	seenAccount := make(map[string]bool, len(e.Accounts))
	for _, a := range e.Accounts {
		if strings.TrimSpace(a.ID) == "" {
			return errors.New("every account needs an id")
		}
		if seenAccount[a.ID] {
			return fmt.Errorf("duplicate account id %q", a.ID)
		}
		seenAccount[a.ID] = true
	}
	if len(e.Scope.InScope) == 0 {
		return errors.New("scope.in_scope must list at least one in-scope host or pattern")
	}
	for _, list := range [][]string{e.Scope.InScope, e.Scope.OutOfScope} {
		for _, entry := range list {
			if looksLikeIPEntry(entry) && !isValidIPEntry(entry) {
				return fmt.Errorf("invalid scope entry %q: not a valid IP or CIDR", entry)
			}
		}
	}
	if !e.AuthorizationAck {
		return errors.New("authorization_ack must be true: you must confirm you are authorized to test the targets")
	}
	if e.AllowDestructive && e.IsProduction {
		return errors.New("allow_destructive cannot be true when is_production is true: destructive payloads are never permitted against production")
	}
	if e.Budgets.MaxRequests <= 0 {
		return fmt.Errorf("budgets.max_requests must be positive (an autonomous run needs a request bound to avoid a silent false-clean with no requests sent), got %d", e.Budgets.MaxRequests)
	}
	// The model gate runs fully autonomously, so its provider must be configured;
	// an unset verifier_model is refused here so the verifier's provider is never
	// built from a cloud default.
	if e.Verifier == VerifierModelName && strings.TrimSpace(e.VerifierModel.Name) == "" {
		return errors.New("verifier_model.name is required when verifier is \"model\"")
	}
	if err := validateBrowserLogin(e.BrowserLogin); err != nil {
		return err
	}
	// jwt_public_key is optional, but when set it must resolve to a public key
	// NOW: an unusable key would otherwise cost the key-confusion forgery its
	// only configured key source at execute time, with no error anywhere.
	if strings.TrimSpace(e.JWTPublicKey) != "" {
		if _, err := ParsePublicKeyPEM(e.JWTPublicKey); err != nil {
			return fmt.Errorf("jwt_public_key is not usable: %w", err)
		}
	}
	if err := validateOAST(e.OAST); err != nil {
		return err
	}
	return nil
}

// ParsePublicKeyPEM resolves raw — inline PEM text, or a `file://` path to a PEM
// file — into the PEM bytes of a public key, checking that they really are one.
// The bytes are returned VERBATIM (a `file://` source yields the file's exact
// bytes, an inline source the config value's exact bytes): the JWT key-confusion
// forgery signs with them as an HMAC key, so re-encoding or trimming them here
// would make the forgery differ from what a verifier reads.
//
// It reports a clear error for an empty value, a `file://` reference with no
// path or an unreadable file, text holding no PEM block, and a PEM block that is
// neither a PKIX ("PUBLIC KEY", any algorithm) nor a PKCS#1 ("RSA PUBLIC KEY")
// public key — so a pasted private key or certificate is refused by name.
func ParsePublicKeyPEM(raw string) ([]byte, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("no key given: expected inline PEM text or a file:// path to a PEM file")
	}
	pemBytes := []byte(raw)
	if ref, ok := strings.CutPrefix(strings.TrimSpace(raw), fileScheme); ok {
		path := strings.TrimSpace(ref)
		if path == "" {
			return nil, errors.New(`file:// reference has no path: expected e.g. file:///etc/keys/jwt.pem`)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read key file %q: %w", path, err)
		}
		pemBytes = b
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New(`no PEM block found: expected a "-----BEGIN PUBLIC KEY-----" (or "RSA PUBLIC KEY") block, or a file:// path to one`)
	}
	if _, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		return pemBytes, nil
	}
	if _, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return pemBytes, nil
	}
	return nil, fmt.Errorf("PEM block %q is not a public key: expected a PKIX (\"PUBLIC KEY\") or PKCS#1 (\"RSA PUBLIC KEY\") block", block.Type)
}

// fileScheme is the URL scheme ParsePublicKeyPEM accepts for a key held in a
// file rather than inline in the config.
const fileScheme = "file://"

// validateBrowserLogin checks the structural completeness of the browser login
// flow. An empty method defaults to password and needs nothing new; otp requires
// code_field. magic_link needs no field: an empty verify_url_pattern means the
// operator pastes the full magic link at login time (the pattern only rebuilds a
// URL from a bare pasted token). ${ENV} references are not expanded here (that
// happens at login time); this only checks that required fields are non-empty.
func validateBrowserLogin(l LoginSpec) error {
	switch strings.TrimSpace(l.Method) {
	case "", LoginMethodPassword:
		return nil
	case LoginMethodMagicLink:
		// No required field: an empty verify_url_pattern means the operator pastes
		// the full magic link at login time.
		return nil
	case LoginMethodOTP:
		if strings.TrimSpace(l.CodeField) == "" {
			return fmt.Errorf("browser_login.code_field is required when browser_login.method is %q", LoginMethodOTP)
		}
		return nil
	default:
		return fmt.Errorf("browser_login.method %q is invalid: must be one of %q, %q, %q (or empty for password)", l.Method, LoginMethodPassword, LoginMethodMagicLink, LoginMethodOTP)
	}
}

// looksLikeIPEntry reports whether a scope entry is intended to be an IP or CIDR
// (as opposed to a host glob such as "*.example.com"). An entry qualifies only
// when every character is in the IP/CIDR alphabet AND it contains a "/" or ":",
// so a plain host glob (letters, dots, no slash/colon) is never flagged while a
// malformed CIDR like "10.0.0.0/33" is.
func looksLikeIPEntry(entry string) bool {
	for _, r := range entry {
		if !strings.ContainsRune("0123456789abcdefABCDEF:.*/-", r) {
			return false
		}
	}
	return strings.ContainsAny(entry, "/:")
}

// ValidTarget reports whether raw is usable as an engagement target: an
// absolute http(s) URL with a host. Anything else (a scheme-less host, a
// relative path) is refused by the policy engine on every fetch, so a run
// built on it would send zero requests. Load and `rat init` share this check
// so a scaffolded config always loads.
func ValidTarget(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid target %q: each target must be an absolute http(s) URL (e.g. https://app.example.com)", raw)
	}
	return nil
}

// isValidIPEntry reports whether an entry parses as either a CIDR prefix or a
// single IP address.
func isValidIPEntry(entry string) bool {
	if _, err := netip.ParsePrefix(entry); err == nil {
		return true
	}
	_, err := netip.ParseAddr(entry)
	return err == nil
}
