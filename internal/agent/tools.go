package agent

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/cntunglam/rat/internal/audit"
	"github.com/cntunglam/rat/internal/browserrecon"
	"github.com/cntunglam/rat/internal/checks"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/netscan"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/recon"
)

// injectionSchema is the shared JSON schema for the active injection tools
// (test_sqli / test_ssti / test_nosqli). Beyond the GET query-param path (url +
// param) it exposes an OPTIONAL body/mutating injection location: a non-GET
// method plus a form field. A non-GET method is destructive-capable and is gated
// on allow_destructive plus an approved mutating plan item in dispatch. It also
// exposes the OPTIONAL authenticated-injection account argument (accountArgSchema).
const injectionSchema = `{"type":"object","properties":{` +
	`"url":{"type":"string"},` +
	`"param":{"type":"string","description":"Query-parameter name to inject (GET path)."},` +
	`"method":{"type":"string","description":"HTTP method. Omit or GET for the non-destructive query-param probe. A non-GET method (e.g. POST) injects into a form BODY field and is destructive-capable: it runs only when allow_destructive is enabled AND an approved mutating plan item covers it."},` +
	`"field":{"type":"string","description":"Body form-field name to inject when method is non-GET (defaults to param)."},` +
	accountArgSchema +
	`},"required":["url","param"]}`

// accountArgSchema is the optional authenticated-injection argument shared by
// the injection tool schemas (test_sqli / test_reflected_xss / test_ssti /
// test_open_redirect / test_crlf / test_nosqli). The id must name a configured
// account: dispatch refuses an unknown id with a tool error naming the
// configured ids and never falls back to a guess. Omitting it keeps the
// anonymous default.
const accountArgSchema = `"account":{"type":"string","description":"Configured account id to send the probes as (authenticated injection); omit for the anonymous default. An unknown id is refused with the list of configured account ids, never guessed."}`

// paramOnlySchema is the JSON schema of the GET-only injection tools
// (test_reflected_xss / test_open_redirect / test_crlf): a url plus the query
// parameter to inject, and the optional account argument.
const paramOnlySchema = `{"type":"object","properties":{"url":{"type":"string"},"param":{"type":"string"},` +
	accountArgSchema +
	`},"required":["url","param"]}`

// storedXSSSchema is the JSON schema of test_stored_xss. The preferred submit
// source is a CAPTURED BROWSER FORM (page + document.forms index) so the payload
// rides the form's live values (an anti-CSRF token, hidden ids) and the target
// accepts the submission; a direct POST endpoint (url) is the fallback. The
// class and the gate are tool-derived — no class argument exists.
const storedXSSSchema = `{"type":"object","properties":{` +
	`"page":{"type":"string","description":"URL of the page the captured form was rendered from (its document.forms index selects the form). Required for the captured-form path."},` +
	`"form":{"type":"integer","description":"document.forms index of the captured form on page."},` +
	`"url":{"type":"string","description":"POST endpoint to submit through when no captured form is used (page+form take precedence)."},` +
	`"field":{"type":"string","description":"Form field that carries the marked payload; omit to use the first plausible field (anti-CSRF token, password and file fields are never used)."},` +
	`"method":{"type":"string","description":"Submit method for the url form; defaults to POST. A GET form is refused: it stores nothing."},` +
	accountArgSchema +
	`}}`

// xxeSchema is the JSON schema of test_xxe: the XML endpoint's url (the check
// always POSTs a crafted XML body, so there is no param/field argument) plus
// the optional account argument.
const xxeSchema = `{"type":"object","properties":{"url":{"type":"string"},` +
	accountArgSchema +
	`},"required":["url"]}`

func toolDefs() []llm.ToolDef {
	obj := func(s string) json.RawMessage { return json.RawMessage(s) }
	return []llm.ToolDef{
		{Name: "recon", Description: "Return the already-discovered attack surface (endpoints and frontend secret candidates).",
			Schema: obj(`{"type":"object","properties":{}}`)},
		{Name: "http_request", Description: "Send an HTTP request to the target, optionally as an account (omit account_id for anonymous).",
			Schema: obj(`{"type":"object","properties":{"account_id":{"type":"string"},"method":{"type":"string"},"url":{"type":"string"},"headers":{"type":"object","additionalProperties":{"type":"string"}},"body":{"type":"string"}},"required":["method","url"]}`)},
		{Name: "compare_access", Description: "Fetch a resource owned by owner_id as owner_id and as other_id; reports a finding if other_id can access it (IDOR/BOLA).",
			Schema: obj(`{"type":"object","properties":{"owner_id":{"type":"string"},"other_id":{"type":"string"},"url":{"type":"string"}},"required":["owner_id","other_id","url"]}`)},
		{Name: "test_unauthenticated_access", Description: "Fetch a resource with no credentials; reports a finding if it is served.",
			Schema: obj(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)},
		{Name: "test_sqli", Description: "Test an injection point for SQL injection. Default (no method / GET) probes a URL query parameter non-destructively: error-based payloads, string- and numeric-context boolean differentials, and a UNION marker ramp. Time-based payloads (blind injection via an injected delay) are a separate switch-gated class (sql-injection-time): they run only when allow_destructive is enabled AND an approved mutating plan item covers them. Supply a non-GET method (e.g. POST) and field to probe a form BODY field (login/search body) — likewise DESTRUCTIVE-CAPABLE and gated the same way. Pass account to probe as a configured account (authenticated surface); omit for anonymous.",
			Schema: obj(injectionSchema)},
		{Name: "test_reflected_xss", Description: "Test a URL query parameter for reflected XSS (non-destructive, GET-only). Pass account to probe as a configured account (authenticated surface); omit for anonymous.",
			Schema: obj(paramOnlySchema)},
		{Name: "test_ssti", Description: "Test an injection point for server-side template injection. Default (no method / GET) probes a URL query parameter non-destructively. Supply a non-GET method (e.g. POST) and field to probe a form BODY field — DESTRUCTIVE-CAPABLE: runs only when allow_destructive is enabled AND an approved mutating plan item covers it. Pass account to probe as a configured account (authenticated surface); omit for anonymous.",
			Schema: obj(injectionSchema)},
		{Name: "test_open_redirect", Description: "Test a URL query parameter for an open redirect (non-destructive, GET-only; the injected off-scope target is never followed). Pass account to probe as a configured account (authenticated surface); omit for anonymous.",
			Schema: obj(paramOnlySchema)},
		{Name: "test_crlf", Description: "Test a URL query parameter for CRLF injection / HTTP response splitting (non-destructive, GET-only). Pass account to probe as a configured account (authenticated surface); omit for anonymous.",
			Schema: obj(paramOnlySchema)},
		{Name: "test_nosqli", Description: "Test an injection point for NoSQL (operator) injection; the location is sent as a Mongo-style $ne operator object. Default (no method / GET) probes a URL query parameter non-destructively. Supply a non-GET method (e.g. POST) and field to probe a form BODY field (login body) — DESTRUCTIVE-CAPABLE: runs only when allow_destructive is enabled AND an approved mutating plan item covers it. Pass account to probe as a configured account (authenticated surface); omit for anonymous.",
			Schema: obj(injectionSchema)},
		{Name: "test_ssrf", Description: "Test a URL-ish parameter for server-side request forgery: injects a uniquely-marked OAST collaborator callback URL and proves the flaw ONLY when the collaborator records a DNS/HTTP interaction for that marker. Default (no method / GET) probes a URL query parameter non-destructively. Supply a non-GET method (e.g. POST) and field to probe a request BODY field, sent once form-urlencoded and once as JSON — DESTRUCTIVE-CAPABLE: runs only when allow_destructive is enabled AND an approved mutating plan item covers it. Payloads never address internal/link-local/metadata hosts. Requires the configured OAST collaborator (oast.server_url); without it the check is skipped with zero probes. Pass account to probe as a configured account (authenticated surface); omit for anonymous.",
			Schema: obj(injectionSchema)},
		{Name: "test_command_injection", Description: "Test an injection point for OS command injection, proven by a unique-nonce out-of-band collaborator callback (; | $() backtick × curl/wget/ping-DNS variants) or an exact in-band nonce echo (never a mere reflection of the input). Default (no method / GET) probes a URL query parameter non-destructively. Supply a non-GET method (e.g. POST) and field to probe a form BODY field with callback + sleep-timing variants — DESTRUCTIVE-CAPABLE: runs only when allow_destructive is enabled AND an approved mutating plan item covers it. Requires the configured OAST collaborator (oast.server_url); without it the check is skipped with zero probes. Pass account to probe as a configured account (authenticated surface); omit for anonymous.",
			Schema: obj(injectionSchema)},
		{Name: "test_xxe", Description: "Test an endpoint observed serving/accepting XML for XXE (XML external entity) injection by POSTing crafted XML bodies. ALWAYS mutating / DESTRUCTIVE-CAPABLE: runs only when allow_destructive is enabled AND an approved mutating xxe plan item covers the target. In-band proof = a resolved system-file content pattern in the response absent from the request; out-of-band proof = a parameter-entity DTD fetch hitting the configured collaborator (in-band family runs without a collaborator). Pass account to probe as a configured account (authenticated surface); omit for anonymous.",
			Schema: obj(xxeSchema)},
		{Name: "test_jwt", Description: "Test whether the target accepts a FORGED JWT (authentication bypass / privilege escalation). It sends only safe GET probes, using the acting account's own JWT credential as the oracle. DESTRUCTIVE-CAPABLE: it runs only when allow_destructive is enabled AND an approved jwt-forgery plan item covers the target; the vulnerability class is fixed to jwt-forgery regardless of any class/method argument.",
			Schema: obj(`{"type":"object","properties":{"target":{"type":"string"}},"required":["target"]}`)},
		{Name: "scan_frontend_secrets", Description: "Classify frontend secret candidates found during recon; records clearly-sensitive exposed secrets and returns the ambiguous ones for your triage.",
			Schema: obj(`{"type":"object","properties":{}}`)},
		{Name: "run_nuclei", Description: "Run the nuclei scanner against in-scope targets for known CVEs and misconfigurations (non-destructive).",
			Schema: obj(`{"type":"object","properties":{}}`)},
		{Name: "scan_source_secrets", Description: "Scan the configured source repository for committed secrets (gitleaks + trufflehog).",
			Schema: obj(`{"type":"object","properties":{}}`)},
		{Name: "enumerate_dns", Description: "Enumerate DNS records and subdomains for the in-scope target(s) and check for subdomain takeover.",
			Schema: obj(`{"type":"object","properties":{}}`)},
		{Name: "scan_ports", Description: "Scan the in-scope resolved IPs for exposed sensitive services (non-destructive).",
			Schema: obj(`{"type":"object","properties":{}}`)},
		{Name: "record_finding", Description: "Record a verified finding. Evidence captured by earlier tool calls for the same endpoint is attached automatically.",
			Schema: obj(`{"type":"object","properties":{"title":{"type":"string"},"class":{"type":"string","description":"Vulnerability class; use one of: broken-access-control, sql-injection, reflected-xss, dom-xss, ssti, open-redirect, crlf, nosql-injection, exposed-secret, exposed-secret-source, cve, misconfig, missing-authentication, subdomain-takeover, exposed-service."},"severity":{"type":"string"},"endpoint":{"type":"string"},"consequence":{"type":"string"},"remediation":{"type":"string"}},"required":["title","class","severity","endpoint","consequence","remediation"]}`)},
	}
}

// proposeActionDef is the discover-phase tool the model uses to PROPOSE an
// intrusive test. The proposal is persisted for human approval; nothing is
// executed. Intrusive tests (SQLi, XSS, access-control
// checks) are not offered in discover, so this is the only way to queue one.
func proposeActionDef() llm.ToolDef {
	return llm.ToolDef{Name: "propose_action",
		Description: "Propose an intrusive test for human approval (discover phase). Nothing runs now: the test is only queued. Use one of the record_finding vulnerability classes for class (including dom-xss for a DOM-based XSS check, run in execute by a real browser against a browser-harvested endpoint/param), the in-scope URL from recon for target, and the query parameter name (if any) for param. For a BODY/mutating injection (a login/auth/search POST field), set method to the form's non-GET method: the proposal is then marked mutating and runs only under allow_destructive with explicit approval.",
		Schema:      json.RawMessage(`{"type":"object","properties":{"class":{"type":"string"},"target":{"type":"string"},"param":{"type":"string"},"method":{"type":"string","description":"The endpoint's HTTP method. Omit/GET for a non-destructive probe; a non-GET method marks the item mutating (destructive-capable)."},"rationale":{"type":"string"}},"required":["class","target","rationale"]}`)}
}

// runStackCheckDef is the execute-phase tool the model uses to RUN an approved
// native stack check (keyed by check_id). Like the other intrusive tools it is
// hard-gated in dispatch: the check's class is taken from the registry by
// check_id (never from model args) and the run is refused unless an approved
// plan item matches (class, target, check_id). A hit records a native-verified
// finding. It is execute-only, so it is appended only in the execute branch of
// toolDefsFor.
func runStackCheckDef() llm.ToolDef {
	return llm.ToolDef{Name: "run_stack_check",
		Description: "Run an approved native stack-fingerprint check against its target (execute phase). Permitted only for an approved plan item whose check_id matches; refused otherwise. A detection records a native-verified finding.",
		Schema:      json.RawMessage(`{"type":"object","properties":{"check_id":{"type":"string"},"target":{"type":"string"}},"required":["check_id","target"]}`)}
}

// domXSSClass is the tool-derived vulnerability class for the DOM-XSS execute
// check. The run_dom_xss gate and the recorded finding ALWAYS use this constant,
// NEVER a model argument (run_dom_xss exposes no class arg), so the model cannot
// steer the gate or the recorded class.
const domXSSClass = "dom-xss"

// jwtForgeryClass is the tool-derived vulnerability class for the test_jwt
// check. The gate and the recorded finding ALWAYS use this constant, NEVER a
// model argument (test_jwt exposes no class arg), so the model cannot steer the
// gate or the recorded class to a different, separately-approved class.
const jwtForgeryClass = "jwt-forgery"

// sessionFixationClass and sessionInvalidationClass are the tool-derived
// vulnerability classes for the test_session checks. The gates and recorded
// findings ALWAYS use these constants, NEVER a model argument (test_session
// exposes no class arg), so the model cannot steer either gate or the recorded
// class.
const (
	sessionFixationClass     = "session-fixation"
	sessionInvalidationClass = "session-invalidation"
)

// rateLimitClass is the tool-derived vulnerability class for the test_rate_limit
// check. The gate and the recorded finding ALWAYS use this constant, NEVER a
// model argument (test_rate_limit exposes no class arg), so the model cannot
// steer the gate or the recorded class to a different, separately-approved class.
const rateLimitClass = "missing-rate-limit"

// resetRateLimitClass is the tool-derived vulnerability class for the
// test_reset_rate_limit check. It is DISTINCT from rateLimitClass: because
// plan.CanonTarget strips a hash-routed SPA's fragment, the login and reset pages
// can canonicalise to the same target, so a shared class would let an approved
// login item arm this tool (and let plan.Merge drop the reset proposal). The gate
// and the recorded finding always use this constant, never a model argument.
const resetRateLimitClass = "missing-rate-limit-reset"

// registrationRateLimitClass is the tool-derived vulnerability class for the
// test_registration_rate_limit check. Like resetRateLimitClass it is DISTINCT
// from rateLimitClass (and from the reset class): because plan.CanonTarget strips
// a hash-routed SPA's fragment, the login, reset and registration pages can
// canonicalise to the same target, so a shared class would let an approved login
// (or reset) item arm this tool (and let plan.Merge drop the registration
// proposal). The gate and the recorded finding always use this constant, never a
// model argument.
const registrationRateLimitClass = "missing-rate-limit-registration"

// sqlInjectionTimeClass is the tool-derived vulnerability class of the
// time-based SQL injection family that test_sqli runs AFTER its read-class
// families found nothing. It is DISTINCT from "sql-injection": its probes
// deliberately stall the target's database, so the class is switch-gated and
// mutating in internal/plan and an approved read-class sql-injection item never
// arms it. The gate and the recorded finding always use this constant, never a
// model argument (test_sqli exposes no class arg).
const sqlInjectionTimeClass = checks.SQLiTimeClass

// storedXSSClass is the tool-derived vulnerability class for the test_stored_xss
// check. Like sqlInjectionTimeClass it is switch-gated and mutating in
// internal/plan, so the gate and the recorded finding always use this constant,
// never a model argument (test_stored_xss exposes no class arg).
const storedXSSClass = checks.StoredXSSClass

// ssrfClass, commandInjectionClass and xxeClass are the tool-derived
// vulnerability classes for the OAST-wave checks (test_ssrf /
// test_command_injection / test_xxe). The gates and recorded findings ALWAYS
// use these constants, NEVER a model argument (none of the three tools exposes
// a class arg), so the model cannot steer a gate or a recorded class.
const (
	ssrfClass             = "ssrf"
	commandInjectionClass = "command-injection"
	xxeClass              = "xxe"
)

// runDOMXSSDef is the execute-phase tool the model uses to RUN an approved
// DOM-XSS check against one page parameter. Like the other intrusive tools it is
// hard-gated in dispatch: the class is the tool-derived "dom-xss" constant (never
// from model args) and the run is refused unless an approved, PARAM-keyed plan
// item matches (dom-xss, target, param). A confirmed sink execution records a
// native-verified finding. It is advertised ONLY in execute and ONLY when a
// browser is available, so it lives outside the always-on toolDefs set.
func runDOMXSSDef() llm.ToolDef {
	return llm.ToolDef{Name: "run_dom_xss",
		Description: "Run an approved DOM-XSS check against a page parameter (execute phase): a real browser injects a uniquely-marked, non-destructive payload into the parameter and confirms whether it executes in a DOM sink. Permitted only for an approved plan item matching (dom-xss, target, param); refused otherwise. A confirmed execution records a native-verified finding.",
		Schema:      json.RawMessage(`{"type":"object","properties":{"target":{"type":"string"},"param":{"type":"string"}},"required":["target","param"]}`)}
}

// testSessionDef is the execute-phase tool the model uses to RUN the approved
// session-lifecycle checks against one protected endpoint. It performs ONE
// browser login with the engagement's own account (and a logout) — benign and
// non-destructive. The two checks it runs (session-fixation, session-invalidation)
// are each hard-gated in dispatch: a check runs only when an approved plan item
// covers its tool-derived class and the target. It is advertised ONLY in execute
// and ONLY when the execute browser exists; that browser is itself gated behind
// allow_destructive (the CDP interceptor cannot gate WebSocket/preconnect — the
// known scope-leak residual), so test_session is effectively dev/staging-only and
// never runs on production. It lives outside the always-on toolDefs set.
func testSessionDef() llm.ToolDef {
	return llm.ToolDef{Name: "test_session",
		Description: "Run the approved session-lifecycle checks against a protected endpoint (execute phase): it logs in with the engagement's OWN account once and tests session fixation (was the session id rotated on login?) and session invalidation (does the session survive logout?). Non-destructive (it only logs the engagement account in and out). Each check runs only for an approved plan item matching its class (session-fixation / session-invalidation) and the target; a confirmed weakness records a native-verified finding.",
		Schema:      json.RawMessage(`{"type":"object","properties":{"target":{"type":"string"}},"required":["target"]}`)}
}

// testRateLimitDef is the execute-phase tool the model uses to RUN the approved
// login rate-limit check. It logs in ONCE with the engagement's own account to
// capture the real login request, then replays a bounded burst of same-shape
// failed logins (a deliberately NON-EXISTENT username, so no real account is
// touched) to see whether the endpoint brakes. It is DESTRUCTIVE-CAPABLE (a
// login-attempt burst), so like test_jwt it runs only when allow_destructive is
// enabled AND an approved missing-rate-limit plan item covers the configured
// login page. The vulnerability class is fixed to missing-rate-limit and the
// target is the configured login page, regardless of any argument. It is
// advertised ONLY in execute and ONLY when the execute browser exists (that
// browser is itself gated behind allow_destructive), so it lives outside the
// always-on toolDefs set.
func testRateLimitDef() llm.ToolDef {
	return llm.ToolDef{Name: "test_rate_limit",
		Description: "Run the approved login rate-limit check against the engagement's configured login page (execute phase): it logs in once with the engagement's OWN account to capture the login request, then replays a bounded burst of same-shape FAILED logins (a non-existent username, so no real account is touched) and reports whether the endpoint enforces a brake. DESTRUCTIVE-CAPABLE: it runs only when allow_destructive is enabled AND an approved missing-rate-limit plan item covers the login page; the class is fixed to missing-rate-limit and the target is the configured login page regardless of any argument.",
		Schema:      json.RawMessage(`{"type":"object","properties":{}}`)}
}

// testResetRateLimitDef is the execute-phase tool the model uses to RUN the
// approved password-reset rate-limit check. It submits the configured
// "forgot password" form ONCE with a freshly-generated NON-EXISTENT email (so no
// real reset email is sent to anyone) to capture the reset request, then replays
// a bounded burst of same-shape reset requests (each a different non-existent
// email) to see whether the endpoint brakes. Like test_rate_limit it is
// DESTRUCTIVE-CAPABLE (a request burst), so it runs only when allow_destructive
// is enabled AND an approved missing-rate-limit-reset plan item covers the
// configured reset page. The vulnerability class is fixed to
// missing-rate-limit-reset (distinct from the login check's missing-rate-limit)
// and the target is the configured reset page, regardless of any argument. It is
// advertised ONLY in execute and ONLY when the execute browser exists (that
// browser is itself gated behind allow_destructive), so it lives outside the
// always-on toolDefs set.
func testResetRateLimitDef() llm.ToolDef {
	return llm.ToolDef{Name: "test_reset_rate_limit",
		Description: "Run the approved password-reset rate-limit check against the engagement's configured password-reset page (execute phase): it submits the forgot-password form once with a freshly-generated NON-EXISTENT email (so no real reset email is sent) to capture the reset request, then replays a bounded burst of same-shape reset requests (each a non-existent email) and reports whether the endpoint enforces a brake. DESTRUCTIVE-CAPABLE: it runs only when allow_destructive is enabled AND an approved missing-rate-limit-reset plan item covers the reset page; the class is fixed to missing-rate-limit-reset and the target is the configured reset page regardless of any argument.",
		Schema:      json.RawMessage(`{"type":"object","properties":{}}`)}
}

// testRegistrationRateLimitDef is the execute-phase tool the model uses to RUN
// the approved registration (account sign-up) rate-limit check. It submits the
// configured sign-up form ONCE with the operator's OWN login identity — a
// deliberate DUPLICATE, so a correct app rejects it for uniqueness and NO new
// account is created — to capture the sign-up request, then replays a bounded
// burst of same-shape sign-up requests (all the same self-duplicate) to see
// whether the endpoint brakes. The shared replay core aborts at the FIRST success
// (any 2xx or terminal 3xx), so on a no-uniqueness app at most a small bounded
// number of duplicates of the operator's OWN identity are created — the browser
// capture submit plus the guard probe (≤2) — before the check aborts and the
// N-replay burst never starts; on a correct app that enforces uniqueness the count
// is 0, and never a third party's account. Like test_reset_rate_limit it is DESTRUCTIVE-CAPABLE (a request
// burst), so it runs only when allow_destructive is enabled AND an approved
// missing-rate-limit-registration plan item covers the configured registration
// page. The vulnerability class is fixed to missing-rate-limit-registration
// (distinct from the login and reset classes) and the target is the configured
// registration page, regardless of any argument. It is advertised ONLY in execute
// and ONLY when the execute browser exists (that browser is itself gated behind
// allow_destructive), so it lives outside the always-on toolDefs set.
func testRegistrationRateLimitDef() llm.ToolDef {
	return llm.ToolDef{Name: "test_registration_rate_limit",
		Description: "Run the approved registration (account sign-up) rate-limit check against the engagement's configured registration page (execute phase): it submits the sign-up form once with the operator's OWN login identity — a deliberate DUPLICATE, so a correct app rejects it for uniqueness and no new account is created — to capture the sign-up request, then replays a bounded burst of same-shape sign-up requests (all the same self-duplicate) and reports whether the endpoint enforces a brake. It aborts at the first success (any 2xx or terminal 3xx), so on an app that does not enforce uniqueness at most a small bounded number of duplicates of the operator's OWN identity are created — the capture submit plus the guard probe (at most 2) — before it aborts and the replay burst never starts; on a correct app that enforces uniqueness the count is 0, and never a third party's account. DESTRUCTIVE-CAPABLE: it runs only when allow_destructive is enabled AND an approved missing-rate-limit-registration plan item covers the registration page; the class is fixed to missing-rate-limit-registration and the target is the configured registration page regardless of any argument.",
		Schema:      json.RawMessage(`{"type":"object","properties":{}}`)}
}

// testStoredXSSDef is the execute-phase tool the model uses to RUN an approved
// stored-XSS proof: it submits a uniquely-marked, inert element payload through
// a captured form (read live from the page by the execute browser, so the form's
// own anti-CSRF token rides along) or through a direct POST endpoint, then
// re-fetches the sink candidates anonymously and as each configured account and
// reports whether the stored value became a real HTML element. It is
// DESTRUCTIVE-CAPABLE (the target PERSISTS the payload), so like test_rate_limit
// it runs only when allow_destructive is enabled AND an approved mutating
// stored-xss plan item covers the target; the class is fixed to stored-xss
// regardless of any argument. It is advertised ONLY in execute and ONLY when the
// execute browser exists (the captured-form path reads the form through it, and
// that browser is itself gated behind allow_destructive), so it lives outside the
// always-on toolDefs set.
func testStoredXSSDef() llm.ToolDef {
	return llm.ToolDef{Name: "test_stored_xss",
		Description: "Run an approved stored (persistent) XSS proof (execute phase): submit a uniquely-marked, inert element payload through a captured form (page + document.forms index, so the form's live values ride along) or through a direct POST endpoint (url), then re-fetch the sink candidates — the submit endpoint as a GET, the page the form was rendered from, and the discovered endpoints sharing its path prefix — anonymously and as each configured account, and report whether the stored value became a real HTML element. A browser render of a proven sink adds DOM-execution evidence. DESTRUCTIVE-CAPABLE: the target persists the payload, so it runs only when allow_destructive is enabled AND an approved mutating stored-xss plan item covers the target; the class is fixed to stored-xss regardless of any argument.",
		Schema:      json.RawMessage(storedXSSSchema)}
}

// discoverTools and executeTools name the tools each phase exposes. discover is
// propose-only plus passive detection; execute offers the intrusive checks (each
// still hard-gated in dispatch against the approved plan) plus the plumbing they
// need. propose_action is discover-only; the discovery scanners are discover-only.
var (
	discoverTools = map[string]bool{
		"recon": true, "http_request": true, "scan_frontend_secrets": true,
		"scan_source_secrets": true, "run_nuclei": true, "enumerate_dns": true,
		"scan_ports": true, "record_finding": true,
	}
	executeTools = map[string]bool{
		"http_request": true, "compare_access": true, "test_unauthenticated_access": true,
		"test_sqli": true, "test_reflected_xss": true, "test_ssti": true, "test_open_redirect": true, "test_crlf": true, "test_nosqli": true, "test_jwt": true, "record_finding": true,
		"test_ssrf": true, "test_command_injection": true, "test_xxe": true,
	}
)

// toolDefsFor returns the tools advertised for a phase. "" is legacy (the full
// current set, unchanged). An unrecognised phase returns NO tools, so a
// misconfigured phase fails closed and exposes no intrusive tools.
func toolDefsFor(phase string) []llm.ToolDef {
	switch phase {
	case "":
		return toolDefs()
	case "discover":
		out := filterToolDefs(discoverTools)
		return append(out, proposeActionDef())
	case "execute":
		return append(filterToolDefs(executeTools), runStackCheckDef())
	default:
		return nil
	}
}

// toolDefsForPhase returns the tools advertised for this agent's phase, including
// the browser-dependent run_dom_xss tool when (and only when) the agent is in the
// execute phase AND a browser is available. Without a browser, run_dom_xss is not
// offered — and, because toolAllowedInPhase consults this same set, a model that
// emits it anyway is refused at dispatch. It is a method (not the free
// toolDefsFor) because the browser-availability decision is per-agent.
func (a *Agent) toolDefsForPhase() []llm.ToolDef {
	defs := toolDefsFor(a.phase)
	if a.phase == "execute" && a.browser != nil {
		defs = append(defs, runDOMXSSDef(), testSessionDef(), testRateLimitDef(), testResetRateLimitDef(), testRegistrationRateLimitDef(), testStoredXSSDef())
	}
	return defs
}

// filterToolDefs returns the full tool defs whose names are in allow, preserving
// order.
func filterToolDefs(allow map[string]bool) []llm.ToolDef {
	var out []llm.ToolDef
	for _, d := range toolDefs() {
		if allow[d.Name] {
			out = append(out, d)
		}
	}
	return out
}

// toolAllowedInPhase reports whether a tool name may be dispatched in the
// current phase. Legacy ("") allows the full set. It is a dispatch-level guard
// so a model that emits a tool the phase does not advertise (e.g. test_sqli in
// discover) is refused before reaching the check.
func (a *Agent) toolAllowedInPhase(name string) bool {
	if a.phase == "" {
		return true
	}
	if a.allTools {
		for _, d := range toolDefs() {
			if d.Name == name {
				return true
			}
		}
	}
	for _, d := range a.toolDefsForPhase() {
		if d.Name == name {
			return true
		}
	}
	return false
}

// gateRefusalPrefix begins every execute-gate refusal string. The loop matches
// it to count a refusal as unproductive for stall detection, so it must stay in
// sync with executeGate's message.
const gateRefusalPrefix = "refused: no approved plan item"

// httpGateRefusalPrefix begins every http_request phase-gate refusal. Like
// gateRefusalPrefix, the loop matches it to count a refusal as unproductive for
// stall detection, so a model that keeps emitting mutating requests is stopped
// by stall detection before the iteration cap.
const httpGateRefusalPrefix = "refused: http_request"

// jwtGateRefusalPrefix begins the test_jwt destructive-switch refusal. Like
// gateRefusalPrefix and httpGateRefusalPrefix the loop matches it so a switch-off
// refusal counts as unproductive for stall detection, and dispatch classifies it
// as "refused", so it must stay in sync with that handling.
const jwtGateRefusalPrefix = "refused: test_jwt"

// rateLimitGateRefusalPrefix begins the test_rate_limit destructive-switch
// refusal. Like jwtGateRefusalPrefix the loop matches it so a switch-off refusal
// counts as unproductive for stall detection, and dispatch classifies it as
// "refused", so it must stay in sync with that handling.
const rateLimitGateRefusalPrefix = "refused: test_rate_limit"

// resetRateLimitGateRefusalPrefix begins the test_reset_rate_limit
// destructive-switch refusal. Like rateLimitGateRefusalPrefix the loop matches it
// so a switch-off refusal counts as unproductive for stall detection, and
// dispatch classifies it as "refused", so it must stay in sync with that handling.
const resetRateLimitGateRefusalPrefix = "refused: test_reset_rate_limit"

// registrationRateLimitGateRefusalPrefix begins the test_registration_rate_limit
// destructive-switch refusal. Like resetRateLimitGateRefusalPrefix the loop
// matches it so a switch-off refusal counts as unproductive for stall detection,
// and dispatch classifies it as "refused", so it must stay in sync with that
// handling.
const registrationRateLimitGateRefusalPrefix = "refused: test_registration_rate_limit"

// safeMethod normalizes an HTTP method the way the engine does (trim, upper, an
// empty method defaults to GET), so the gate decides on the exact method that
// will actually be sent.
func safeMethod(method string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		return "GET"
	}
	return m
}

// isIdempotentMethod reports whether a (normalized) method is read-only/safe.
// GET/HEAD/OPTIONS are safe; every other method is treated as mutating and must
// be gated.
func isIdempotentMethod(method string) bool {
	switch safeMethod(method) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// approvedMutatingForTarget reports whether the already-approved plan authorises
// a mutating raw http_request against target. It reuses the execute gate's target
// canonicalization via plan.Matches and requires an approved, Mutating item; the
// item's own class/param are passed so only the target has to match.
func (a *Agent) approvedMutatingForTarget(target string) bool {
	for _, it := range a.approvedPlan {
		if it.Status == plan.StatusApproved && it.Mutating && plan.Matches(it, it.Class, target, it.Param, it.CheckID) {
			return true
		}
	}
	return false
}

// httpRequestGate enforces the phase gate for a raw http_request, independently
// of policy config. An idempotent (GET/HEAD/OPTIONS) request is always allowed.
// A non-idempotent (mutating) request is refused in the discover phase
// unconditionally — discovery is always non-destructive — and in the execute
// phase unless allow_destructive is on AND an approved mutating plan item covers its target. The legacy ("")
// phase is unchanged. A non-empty return is a refusal: the caller must send no
// request and record nothing.
func (a *Agent) httpRequestGate(method, target string) string {
	if isIdempotentMethod(method) {
		return ""
	}
	switch a.phase {
	case "discover":
		return fmt.Sprintf("%s with a mutating method (%s) is not allowed in the discover phase; propose it for approval and run it under execute", httpGateRefusalPrefix, safeMethod(method))
	case "execute":
		if !a.allowDestructive {
			return fmt.Sprintf("%s with a mutating method (%s) is refused: allow_destructive is not enabled for this engagement", httpGateRefusalPrefix, safeMethod(method))
		}
		if a.approvedMutatingForTargetOrSource(target) {
			return ""
		}
		return fmt.Sprintf("%s with a mutating method (%s) requires an approved mutating plan item for %s", httpGateRefusalPrefix, safeMethod(method), target)
	default:
		return "" // legacy single-phase mode: unchanged
	}
}

// executeGate enforces the execute-phase approval gate for one intrusive check.
// It returns a non-empty refusal string (and the caller must run no check and
// record nothing) when the phase is execute and no approved plan item covers
// (class, target, param). In any other phase it is a no-op. class is derived
// from the tool name, never from model arguments.
func (a *Agent) executeGate(class, target, param string) string {
	if a.phase != "execute" {
		return ""
	}
	if a.approvalSource != nil {
		if a.approvalSource(GateRequest{Class: class, Target: target, Param: param, Destructive: isDestructiveClass(class)}) {
			return ""
		}
	} else if a.approvedFor(class, target, param) {
		return ""
	}
	return fmt.Sprintf("%s for %s %s", gateRefusalPrefix, class, target)
}

// GateRequest describes one gated check for a pluggable approval source.
// Destructive is true for the switch-gated checks (jwt-forgery, the rate-limit
// family, mutating http_request/injection) and false for ordinary checks.
type GateRequest struct {
	Class, Target, Param string
	Destructive          bool
}

// SetApprovalSource installs a source that decides gate approvals INSTEAD of
// the approved-plan lookup (the allow_destructive switch still runs first).
// nil (the default) keeps the CLI behavior.
func (a *Agent) SetApprovalSource(fn func(GateRequest) bool) { a.approvalSource = fn }

// isCheckTool reports whether a tool is check-class (touches the target or runs
// a scan) and so must wait for a configured engagement. recon (a getter),
// record_finding and propose_action are not.
func isCheckTool(name string) bool {
	switch name {
	case "recon", "record_finding", "propose_action":
		return false
	}
	return true
}

// DispatchTool runs one tool call by name through the normal dispatch path.
func (a *Agent) DispatchTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, error) {
	return a.dispatch(ctx, llm.ToolCall{Name: name, Args: rawArgs})
}

// isDestructiveClass reports whether a gate class belongs to a switch-gated
// (allow_destructive) check.
func isDestructiveClass(class string) bool {
	switch class {
	case jwtForgeryClass, rateLimitClass, resetRateLimitClass, registrationRateLimitClass, sqlInjectionTimeClass, storedXSSClass:
		return true
	}
	return false
}

// approvedMutatingForTargetOrSource is approvedMutatingForTarget, or the
// approval source's answer when one is installed.
func (a *Agent) approvedMutatingForTargetOrSource(target string) bool {
	if a.approvalSource != nil {
		return a.approvalSource(GateRequest{Class: "http_request", Target: target, Destructive: true})
	}
	return a.approvedMutatingForTarget(target)
}

// approvedMutatingForOrSource is approvedMutatingFor, or the approval source's
// answer when one is installed.
func (a *Agent) approvedMutatingForOrSource(class, target, param string) bool {
	if a.approvalSource != nil {
		return a.approvalSource(GateRequest{Class: class, Target: target, Param: param, Destructive: true})
	}
	return a.approvedMutatingFor(class, target, param)
}

// injectLocation resolves an injection tool's location arguments. The location
// NAME is field when provided, else param (so a body injection may name a form
// field distinct from any query param). body reports whether the method selects
// the mutating body path (any non-idempotent method); GET/HEAD/OPTIONS keep the
// non-destructive query-param path.
func injectLocation(param, field, method string) (loc string, body bool) {
	loc = param
	if field != "" {
		loc = field
	}
	return loc, !isIdempotentMethod(method)
}

// injectionAccount validates the optional account argument of the injection
// tools: empty means anonymous (the historical default); a non-empty id must
// name one of the configured accounts. An unknown id is a tool error naming the
// configured ids, so dispatch never guesses a fallback identity and never sends
// a probe on an unresolvable account.
func (a *Agent) injectionAccount(id string) (string, error) {
	if id == "" {
		return "", nil
	}
	ids := make([]string, 0, len(a.accounts))
	for _, ac := range a.accounts {
		if ac.ID == id {
			return id, nil
		}
		ids = append(ids, ac.ID)
	}
	if len(ids) == 0 {
		return "", fmt.Errorf("unknown account %q: no accounts are configured", id)
	}
	return "", fmt.Errorf("unknown account %q: configured accounts: %s", id, strings.Join(ids, ", "))
}

// primaryAccountID returns the id of the primary account — the FIRST configured
// account, matching the primary-account convention elsewhere (cmd/rat posture
// checks) — or "" when no accounts are configured. The dispatch-level 401 retry
// acts as this identity.
func (a *Agent) primaryAccountID() string {
	if len(a.accounts) == 0 {
		return ""
	}
	return a.accounts[0].ID
}

// injectionWithAuthRetry runs one injection check under the validated account
// and owns the dispatch-level 401 retry: an ANONYMOUS run that failed
// authentication (httpengine.ErrAuthFailed) is retried exactly once as the
// primary account. The retry lives here, in the tool dispatch layer, never
// inside the oracles — an oracle only ever sees one identity. An explicit
// non-empty account is never retried (the model chose that identity). On a
// residual auth failure (no account configured, or the primary also failed
// auth), authFailedIsNoSignal selects the family's historical anonymous
// contract: the value-returning oracles (SSTI/NoSQLi/CRLF/open-redirect)
// reported a baseline auth failure as "no signal" (zero Finding, nil error),
// while the pointer-returning oracles (SQLi/XSS) surface it as a tool error.
func injectionWithAuthRetry[T any](a *Agent, account string, authFailedIsNoSignal bool, run func(accountID string) (T, error)) (T, error) {
	f, err := run(account)
	if account != "" || !errors.Is(err, httpengine.ErrAuthFailed) {
		return f, err
	}
	var zero T
	if authFailedIsNoSignal {
		f, err = zero, nil
	}
	p := a.primaryAccountID()
	if p == "" {
		return f, err
	}
	f, err = run(p)
	if authFailedIsNoSignal && errors.Is(err, httpengine.ErrAuthFailed) {
		f, err = zero, nil
	}
	return f, err
}

// injectionGate enforces the gate for one active injection check that may target
// either a GET query parameter or a mutating BODY field. A GET/idempotent
// injection is non-destructive and uses the ordinary executeGate (plan approval
// only). A non-GET (body/mutating) injection is a mutating request and therefore
// DESTRUCTIVE-CAPABLE: it is governed by the master allow_destructive kill-switch
// exactly as a raw mutating http_request is (httpRequestGate) — refused outright
// when the switch is off (naming allow_destructive), and otherwise refused unless
// an approved MUTATING plan item covers (class, target, param). class is
// tool-derived, never from model args, so the model cannot steer the gate. A
// non-empty return is a refusal: the caller must run no check and record nothing.
func (a *Agent) injectionGate(class, target, param, method string) string {
	if isIdempotentMethod(method) {
		return a.executeGate(class, target, param)
	}
	if !a.allowDestructive {
		return fmt.Sprintf("%s with a mutating method (%s) is refused: allow_destructive is not enabled for this engagement", httpGateRefusalPrefix, safeMethod(method))
	}
	if a.approvedMutatingForOrSource(class, target, param) {
		return ""
	}
	return fmt.Sprintf("%s with a mutating method (%s) requires an approved mutating plan item for %s", httpGateRefusalPrefix, safeMethod(method), target)
}

// oastSkipResult is the fail-closed "collaborator not configured" tool result
// for the OAST-wave checks: a benign skip (like test_session without a
// browser), never an error and never a claim — zero probes were sent.
func oastSkipResult(check string) string {
	return `{"result":"` + check + ` check skipped: no OAST collaborator is configured (oast.server_url); the out-of-band proof channel is unavailable"}`
}

// interactshURL is the configured OAST collaborator's server URL ("" when none
// is configured), which run_nuclei wires through -interactsh-url. Without it,
// nuclei keeps its unconditional -no-interactsh.
func (a *Agent) interactshURL() string {
	if a.oast == nil {
		return ""
	}
	return a.oast.ServerURL()
}

// approvedMutatingFor reports whether the approved plan authorises a mutating
// injection of class against (target, param). It requires a StatusApproved,
// Mutating item that Matches on (class, target, param) with an empty CheckID
// (ordinary, non-stack injection items). Stricter than approvedMutatingForTarget
// (which keys on target only): a body injection must match the specific class.
func (a *Agent) approvedMutatingFor(class, target, param string) bool {
	for _, it := range a.approvedPlan {
		if it.Status == plan.StatusApproved && it.Mutating && plan.Matches(it, class, target, param, "") {
			return true
		}
	}
	return false
}

// timeSQLiGate reports why the time-based SQL injection family may NOT run for
// (target, param), or "" when it may. It copies the rate-limit gate pattern: the
// master allow_destructive kill-switch first, then an explicitly approved
// MUTATING item of the tool-derived sql-injection-time class — an approved
// read-class sql-injection item never arms it. The result is a REASON, not a
// refusal: test_sqli's read-class families already ran, so a closed time gate
// degrades to a skip note in that tool's result instead of refusing the call.
// Either way ZERO time probes are sent.
func (a *Agent) timeSQLiGate(target, param string) string {
	if !a.allowDestructive {
		return "allow_destructive is not enabled for this engagement"
	}
	if a.approvedMutatingForOrSource(sqlInjectionTimeClass, target, param) {
		return ""
	}
	return fmt.Sprintf("no approved mutating %s plan item covers this injection point", sqlInjectionTimeClass)
}

// timeSQLiResult runs the switch-gated time-based SQLi family for one injection
// point and renders the tool result. A closed gate sends zero probes and reports
// the skip alongside the read-class outcome, so "no finding" is never read as
// time-based coverage that did not happen.
func (a *Agent) timeSQLiResult(ctx context.Context, rawURL, param, method, account string) (string, error) {
	if reason := a.timeSQLiGate(rawURL, param); reason != "" {
		return marshal(map[string]any{
			"result":     "no finding from this check; absence of a signal is not proof the endpoint is secure",
			"time_based": "skipped: " + reason,
		})
	}
	f, err := injectionWithAuthRetry(a, account, false, func(acct string) (*finding.Finding, error) {
		return checks.CheckSQLiTime(ctx, a.eng, rawURL, param, method, acct, checks.DefaultTimeSQLiOptions())
	})
	return a.checkResult(f, err)
}

// storedXSSGate enforces the destructive gate for test_stored_xss: the master
// allow_destructive kill-switch first (with it off, nothing is submitted, read
// or rendered), then an explicitly approved MUTATING item of the tool-derived
// stored-xss class. Both refusals begin with gateRefusalPrefix — the prefix the
// agent loop already counts as unproductive — so a model that keeps emitting a
// gated stored-XSS call is stopped by stall detection without adding a new
// prefix to the loop's classification chain. A non-empty return is a refusal:
// the caller must submit nothing and record nothing.
func (a *Agent) storedXSSGate(target, param string) string {
	if !a.allowDestructive {
		return fmt.Sprintf("%s can authorize %s for %s: allow_destructive is not enabled for this engagement", gateRefusalPrefix, storedXSSClass, target)
	}
	if a.approvedMutatingForOrSource(storedXSSClass, target, param) {
		return ""
	}
	return fmt.Sprintf("%s for %s %s: the proof submits a payload the target persists, so an approved MUTATING %s item is required", gateRefusalPrefix, storedXSSClass, target, storedXSSClass)
}

// stackGate enforces the execute-phase approval gate for one native stack
// check. It keys on the check's registry CheckID as well as its class and
// target, so an approval for one stack check never gates another sharing the
// same class+target. The class is taken from the registry
// (by CheckID), never from model arguments. A non-empty return is a refusal:
// the caller must run no check and record nothing.
func (a *Agent) stackGate(check checks.StackCheck, target string) string {
	if a.phase != "execute" {
		return ""
	}
	if a.approvalSource != nil {
		if a.approvalSource(GateRequest{Class: check.Class, Target: target}) {
			return ""
		}
	} else if a.approvedStackFor(check, target) {
		return ""
	}
	return fmt.Sprintf("%s for %s %s", gateRefusalPrefix, check.Class, target)
}

// approvedStackFor reports whether an approved plan item authorises running
// check against target. Only a StatusApproved item that Matches on
// (class, target, CheckID) can gate the check open.
func (a *Agent) approvedStackFor(check checks.StackCheck, target string) bool {
	for _, it := range a.approvedPlan {
		if it.Status == plan.StatusApproved && plan.Matches(it, check.Class, target, "", check.ID) {
			return true
		}
	}
	return false
}

func marshal(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

// dispatch runs one tool call, opening a child audit span per call so the
// tool's own HTTP requests and findings (which read the span from ctx) nest
// under it. It emits a tool_call event before running and a tool_result event
// after, then returns dispatchTool's raw result and error unchanged.
//
// It is nil-safe: with no audit sink it is exactly dispatchTool(ctx, tc) — ctx
// is not wrapped, so the tool runs under the span it was handed.
func (a *Agent) dispatch(ctx context.Context, tc llm.ToolCall) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.audit == nil {
		return a.dispatchTool(ctx, tc)
	}
	// The parent is the current phase span; fall back to phase "unknown" (and an
	// empty parent id) when ctx carries none, mirroring the engine and store.
	parent, ok := audit.SpanFrom(ctx)
	if !ok {
		parent.Phase = "unknown"
	}
	child := audit.Span{ID: audit.NewSpanID(), ParentID: parent.ID, Phase: parent.Phase}

	// tool_call: allowlisted summary/target/detail only — NEVER the raw args map,
	// headers or body (see toolCallAudit).
	target, summary, detail := toolCallAudit(tc)
	a.audit.Log(audit.Event{
		Phase: child.Phase, Kind: "tool_call", SpanID: child.ID, ParentID: parent.ID,
		Target: target, Summary: summary, Detail: detail,
	})

	// Run the tool under the child span so its eng.Do/store.Add nest beneath it.
	out, err := a.dispatchTool(audit.WithSpan(ctx, child), tc)

	// tool_result: outcome plus a short, output-free summary. The raw tool output
	// and error text are never logged (an error string can embed a URL with its
	// query that Redact may not strip).
	outcome := "ok"
	switch {
	case err != nil:
		outcome = "error"
	case strings.HasPrefix(out, gateRefusalPrefix), strings.HasPrefix(out, httpGateRefusalPrefix), strings.HasPrefix(out, jwtGateRefusalPrefix), strings.HasPrefix(out, rateLimitGateRefusalPrefix), strings.HasPrefix(out, resetRateLimitGateRefusalPrefix), strings.HasPrefix(out, registrationRateLimitGateRefusalPrefix):
		outcome = "refused"
	}
	a.audit.Log(audit.Event{
		Phase: child.Phase, Kind: "tool_result", SpanID: child.ID, ParentID: parent.ID,
		Summary: tc.Name + " " + outcome, Outcome: outcome,
	})
	return out, err
}

// toolCallAudit returns the allowlisted (target, summary, detail) for a tool
// call's tool_call audit event. It parses ONLY the specific scalar fields each
// tool is allowed to log into a fixed struct, so headers, bodies and any other
// args can never reach the audit log even if present. Every URL placed in the
// Summary is run through llm.RedactURL (the Target is redacted by audit.Log on
// write). An unlisted tool logs its name only.
func toolCallAudit(tc llm.ToolCall) (target, summary, detail string) {
	var p struct {
		Method  string `json:"method"`
		URL     string `json:"url"`
		Target  string `json:"target"`
		Param   string `json:"param"`
		Account string `json:"account"`
		CheckID string `json:"check_id"`
		OwnerID string `json:"owner_id"`
		OtherID string `json:"other_id"`
	}
	_ = json.Unmarshal(tc.Args, &p) // best-effort: missing/invalid args => empty fields
	switch tc.Name {
	case "http_request":
		return p.URL, tc.Name + " " + safeMethod(p.Method) + " " + llm.RedactURL(p.URL), ""
	case "test_sqli", "test_reflected_xss", "test_ssti", "test_open_redirect", "test_crlf", "test_nosqli":
		// The chosen injection identity is part of the audit trail; the automatic
		// anonymous->primary retry additionally leaves a trail in the finding's
		// evidence Note ("probe sent as account ...").
		detail := paramDetail(p.Param)
		if p.Account != "" {
			if detail != "" {
				detail += " "
			}
			detail += "account=" + p.Account
		}
		return p.URL, tc.Name + " " + llm.RedactURL(p.URL), detail
	case "test_ssrf", "test_command_injection", "test_xxe":
		// The OAST-wave tools audit exactly like the injection tools: the target
		// URL (redacted), the injected param (if any) and the acting account.
		detail := paramDetail(p.Param)
		if p.Account != "" {
			if detail != "" {
				detail += " "
			}
			detail += "account=" + p.Account
		}
		return p.URL, tc.Name + " " + llm.RedactURL(p.URL), detail
	case "test_jwt", "test_session":
		return p.Target, tc.Name + " " + llm.RedactURL(p.Target), ""
	case "test_rate_limit", "test_reset_rate_limit", "test_registration_rate_limit":
		// The target is the configured login/reset/registration page (tool-derived),
		// not a model arg, so no URL is available here; the tool name alone is logged.
		return "", tc.Name, ""
	case "run_dom_xss":
		return p.Target, tc.Name + " " + llm.RedactURL(p.Target), paramDetail(p.Param)
	case "run_stack_check":
		return p.Target, tc.Name + " " + llm.RedactURL(p.Target), checkIDDetail(p.CheckID)
	case "compare_access":
		return p.URL, tc.Name + " " + llm.RedactURL(p.URL), accountDetail(p.OwnerID, p.OtherID)
	case "test_unauthenticated_access":
		return p.URL, tc.Name + " " + llm.RedactURL(p.URL), ""
	default:
		return "", tc.Name, ""
	}
}

func paramDetail(param string) string {
	if param == "" {
		return ""
	}
	return "param=" + param
}

func checkIDDetail(id string) string {
	if id == "" {
		return ""
	}
	return "check_id=" + id
}

func accountDetail(owner, other string) string {
	var parts []string
	if owner != "" {
		parts = append(parts, "owner="+owner)
	}
	if other != "" {
		parts = append(parts, "other="+other)
	}
	return strings.Join(parts, " ")
}

// dispatchTool runs one tool call and returns the raw (unredacted) result text.
// httpengine.ErrBudget is returned wrapped so the loop can stop cleanly.
func (a *Agent) dispatchTool(ctx context.Context, tc llm.ToolCall) (string, error) {
	// Phase-level hard guard: a model may only emit a tool its phase advertises.
	// This is the second line (after toolDefsFor) that stops an execute-phase
	// intrusive tool from being run in discover, or anything running under an
	// unrecognised phase. Returned as an error so stall detection counts it.
	if !a.toolAllowedInPhase(tc.Name) {
		return "", fmt.Errorf("tool %q is not available in the %q phase", tc.Name, a.phase)
	}
	// Resolve a model-supplied hostless "url"/"target" (e.g. "/rest/admin") against
	// the engagement's primary target before any handler reads it, so a bare path no
	// longer trips the scope policy's hostless-URL guard. No-op for absolute URLs and
	// for tools without those args.
	tc.Args = a.resolveToolURLs(tc.Args)
	if a.promptable && !a.configured() && isCheckTool(tc.Name) {
		return "", errors.New("engagement not configured: set scope, targets and run discovery first")
	}
	if tc.Name == "compare_access" && len(a.accounts) < 2 {
		return "", errors.New("compare_access requires 2 accounts: add accounts first")
	}
	switch tc.Name {
	case "recon":
		// The provider never sees raw frontend secret values; a.surface stays raw.
		return marshal(redactSurface(a.surface))
	case "http_request":
		var args struct {
			AccountID string            `json:"account_id"`
			Method    string            `json:"method"`
			URL       string            `json:"url"`
			Headers   map[string]string `json:"headers"`
			Body      string            `json:"body"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		// Phase gate: a mutating (non-idempotent) raw request is refused in discover
		// unconditionally, and in execute without an approved mutating plan item, so
		// "discover is non-destructive" and "no mutating action without an approved
		// plan item" hold regardless of policy config. No request is made on refusal.
		if ref := a.httpRequestGate(args.Method, args.URL); ref != "" {
			return ref, nil
		}
		req := httpengine.Request{Method: args.Method, URL: args.URL, Headers: args.Headers, Body: args.Body}
		var ev finding.Evidence
		var err error
		if args.AccountID == "" {
			ev, err = a.eng.DoAnonymous(ctx, req)
		} else {
			ev, err = a.eng.Do(ctx, args.AccountID, req)
		}
		// A request that errored (blocked/auth-failed/budget) must never be
		// retained as evidence: a 401/403/blocked capture cannot back a finding.
		if err != nil {
			return "", err
		}
		if ev.Request.URL != "" {
			a.lastEvidence = []finding.Evidence{ev}
		}
		// Send a redacted copy to the provider; the retained copy stays raw.
		return marshal(redactEvidence(ev))
	case "compare_access":
		var args struct {
			OwnerID string `json:"owner_id"`
			OtherID string `json:"other_id"`
			URL     string `json:"url"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		if ref := a.executeGate("broken-access-control", args.URL, ""); ref != "" {
			return ref, nil
		}
		f, err := checks.CompareAccess(ctx, a.eng, args.OwnerID, args.OtherID, args.URL)
		return a.checkResult(f, err)
	case "test_unauthenticated_access":
		var args struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		if ref := a.executeGate("missing-authentication", args.URL, ""); ref != "" {
			return ref, nil
		}
		f, err := checks.CheckUnauthenticatedAccess(ctx, a.eng, args.URL)
		return a.checkResult(f, err)
	case "test_sqli":
		var args struct {
			URL     string `json:"url"`
			Param   string `json:"param"`
			Method  string `json:"method"`
			Field   string `json:"field"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		account, err := a.injectionAccount(args.Account)
		if err != nil {
			return "", err
		}
		loc, body := injectLocation(args.Param, args.Field, args.Method)
		// A non-GET method takes the body path through the allow_destructive gate.
		if ref := a.injectionGate("sql-injection", args.URL, loc, args.Method); ref != "" {
			return ref, nil
		}
		f, err := injectionWithAuthRetry(a, account, false, func(acct string) (*finding.Finding, error) {
			if body {
				return checks.CheckSQLiBody(ctx, a.eng, args.URL, loc, args.Method, acct)
			}
			return checks.CheckSQLi(ctx, a.eng, args.URL, loc, acct)
		})
		if err != nil {
			return "", err
		}
		if f != nil {
			return a.checkResult(f, nil)
		}
		// The read-class families (error, boolean string/numeric, UNION) found
		// nothing: the time-based family is the blind-injection fallback, and it is
		// destructive-capable, so it runs only behind allow_destructive AND an
		// approved mutating sql-injection-time item (else it is reported skipped).
		return a.timeSQLiResult(ctx, args.URL, loc, args.Method, account)
	case "test_reflected_xss":
		var args struct {
			URL     string `json:"url"`
			Param   string `json:"param"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		account, err := a.injectionAccount(args.Account)
		if err != nil {
			return "", err
		}
		if ref := a.executeGate("reflected-xss", args.URL, args.Param); ref != "" {
			return ref, nil
		}
		f, err := injectionWithAuthRetry(a, account, false, func(acct string) (*finding.Finding, error) {
			return checks.CheckReflectedXSS(ctx, a.eng, args.URL, args.Param, acct)
		})
		return a.checkResult(f, err)
	case "test_ssti":
		var args struct {
			URL     string `json:"url"`
			Param   string `json:"param"`
			Method  string `json:"method"`
			Field   string `json:"field"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		account, err := a.injectionAccount(args.Account)
		if err != nil {
			return "", err
		}
		loc, body := injectLocation(args.Param, args.Field, args.Method)
		// The class is tool-derived ("ssti"), never from model args, so the model
		// cannot steer the gate or the recorded class. A non-GET method takes the
		// body path through the allow_destructive gate.
		if ref := a.injectionGate("ssti", args.URL, loc, args.Method); ref != "" {
			return ref, nil
		}
		f, err := injectionWithAuthRetry(a, account, true, func(acct string) (finding.Finding, error) {
			if body {
				return checks.CheckSSTIBody(ctx, a.eng, args.URL, loc, args.Method, acct)
			}
			return checks.CheckSSTI(ctx, a.eng, args.URL, loc, acct)
		})
		if err != nil {
			return "", err
		}
		// CheckSSTI returns a value Finding; a zero Class means no hit.
		if f.Class == "" {
			return a.checkResult(nil, nil)
		}
		return a.checkResult(&f, nil)
	case "test_open_redirect":
		var args struct {
			URL     string `json:"url"`
			Param   string `json:"param"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		account, err := a.injectionAccount(args.Account)
		if err != nil {
			return "", err
		}
		// The class is tool-derived ("open-redirect"), never from model args, so
		// the model cannot steer the gate or the recorded class.
		if ref := a.executeGate("open-redirect", args.URL, args.Param); ref != "" {
			return ref, nil
		}
		f, err := injectionWithAuthRetry(a, account, true, func(acct string) (finding.Finding, error) {
			return checks.CheckOpenRedirect(ctx, a.eng, args.URL, args.Param, acct)
		})
		if err != nil {
			return "", err
		}
		// CheckOpenRedirect returns a value Finding; a zero Class means no hit.
		if f.Class == "" {
			return a.checkResult(nil, nil)
		}
		return a.checkResult(&f, nil)
	case "test_crlf":
		var args struct {
			URL     string `json:"url"`
			Param   string `json:"param"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		account, err := a.injectionAccount(args.Account)
		if err != nil {
			return "", err
		}
		// The class is tool-derived ("crlf"), never from model args, so the model
		// cannot steer the gate or the recorded class.
		if ref := a.executeGate("crlf", args.URL, args.Param); ref != "" {
			return ref, nil
		}
		f, err := injectionWithAuthRetry(a, account, true, func(acct string) (finding.Finding, error) {
			return checks.CheckCRLF(ctx, a.eng, args.URL, args.Param, acct)
		})
		if err != nil {
			return "", err
		}
		// CheckCRLF returns a value Finding; a zero Class means no hit.
		if f.Class == "" {
			return a.checkResult(nil, nil)
		}
		return a.checkResult(&f, nil)
	case "test_nosqli":
		var args struct {
			URL     string `json:"url"`
			Param   string `json:"param"`
			Method  string `json:"method"`
			Field   string `json:"field"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		account, err := a.injectionAccount(args.Account)
		if err != nil {
			return "", err
		}
		loc, body := injectLocation(args.Param, args.Field, args.Method)
		// The class is tool-derived ("nosql-injection"), never from model args, so
		// the model cannot steer the gate or the recorded class. A non-GET method
		// takes the body path through the allow_destructive gate.
		if ref := a.injectionGate("nosql-injection", args.URL, loc, args.Method); ref != "" {
			return ref, nil
		}
		f, err := injectionWithAuthRetry(a, account, true, func(acct string) (finding.Finding, error) {
			if body {
				return checks.CheckNoSQLiBody(ctx, a.eng, args.URL, loc, args.Method, acct)
			}
			return checks.CheckNoSQLi(ctx, a.eng, args.URL, loc, acct)
		})
		if err != nil {
			return "", err
		}
		// CheckNoSQLi returns a value Finding; a zero Class means no hit.
		if f.Class == "" {
			return a.checkResult(nil, nil)
		}
		return a.checkResult(&f, nil)
	case "test_ssrf":
		var args struct {
			URL     string `json:"url"`
			Param   string `json:"param"`
			Method  string `json:"method"`
			Field   string `json:"field"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		account, err := a.injectionAccount(args.Account)
		if err != nil {
			return "", err
		}
		loc, body := injectLocation(args.Param, args.Field, args.Method)
		// The class is tool-derived ("ssrf"), never from model args, so the model
		// cannot steer the gate or the recorded class. A body probe mutates, so the
		// dispatch's mutating gate (allow_destructive + an approved mutating item)
		// governs it, exactly like the other body-injection oracles.
		if ref := a.injectionGate(ssrfClass, args.URL, loc, args.Method); ref != "" {
			return ref, nil
		}
		// Fail-closed without a collaborator: the proof channel IS the OAST
		// callback, so with no collaborator there is nothing to prove with —
		// skip with zero probes instead of guessing.
		if a.oast == nil {
			return oastSkipResult("ssrf"), nil
		}
		f, err := injectionWithAuthRetry(a, account, true, func(acct string) (finding.Finding, error) {
			if body {
				return checks.CheckSSRFBody(ctx, a.eng, a.oast, args.URL, loc, args.Method, acct)
			}
			return checks.CheckSSRF(ctx, a.eng, a.oast, args.URL, args.Param, acct)
		})
		if err != nil {
			return "", err
		}
		// CheckSSRF returns a value Finding; a zero Class means no hit.
		if f.Class == "" {
			return a.checkResult(nil, nil)
		}
		return a.checkResult(&f, nil)
	case "test_command_injection":
		var args struct {
			URL     string `json:"url"`
			Param   string `json:"param"`
			Method  string `json:"method"`
			Field   string `json:"field"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		account, err := a.injectionAccount(args.Account)
		if err != nil {
			return "", err
		}
		loc, body := injectLocation(args.Param, args.Field, args.Method)
		// The class is tool-derived ("command-injection"), never from model args.
		// A non-GET method takes the body/sleep-timing path through the
		// allow_destructive gate: zero probes without the switch AND an approved
		// mutating plan item.
		if ref := a.injectionGate(commandInjectionClass, args.URL, loc, args.Method); ref != "" {
			return ref, nil
		}
		// Fail-closed without a collaborator (like test_ssrf).
		if a.oast == nil {
			return oastSkipResult("command-injection"), nil
		}
		f, err := injectionWithAuthRetry(a, account, true, func(acct string) (finding.Finding, error) {
			if body {
				return checks.CheckCommandInjectionBody(ctx, a.eng, a.oast, args.URL, loc, args.Method, acct)
			}
			return checks.CheckCommandInjection(ctx, a.eng, a.oast, args.URL, loc, acct)
		})
		if err != nil {
			return "", err
		}
		// CheckCommandInjection returns a value Finding; a zero Class means no hit.
		if f.Class == "" {
			return a.checkResult(nil, nil)
		}
		return a.checkResult(&f, nil)
	case "test_xxe":
		var args struct {
			URL     string `json:"url"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		account, err := a.injectionAccount(args.Account)
		if err != nil {
			return "", err
		}
		// xxe is ALWAYS mutating (the check POSTs crafted XML bodies): feeding
		// injectionGate the fixed non-GET method makes the gate refuse unless
		// allow_destructive is on AND an approved MUTATING xxe plan item covers
		// the target — zero probes otherwise. The class is tool-derived, never a
		// model arg. Unlike ssrf/command-injection, no collaborator is required:
		// the in-band file-resolution proof works without one (a.oast may be nil).
		if ref := a.injectionGate(xxeClass, args.URL, "", "POST"); ref != "" {
			return ref, nil
		}
		f, err := injectionWithAuthRetry(a, account, true, func(acct string) (finding.Finding, error) {
			return checks.CheckXXE(ctx, a.eng, a.oast, args.URL, acct)
		})
		if err != nil {
			return "", err
		}
		// CheckXXE returns a value Finding; a zero Class means no hit.
		if f.Class == "" {
			return a.checkResult(nil, nil)
		}
		return a.checkResult(&f, nil)
	case "test_jwt":
		var args struct {
			Target string `json:"target"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		// Master kill-switch FIRST, before any probe and before the plan gate: a
		// forgery check mints forged tokens, so it is refused outright when
		// allow_destructive is off, spending zero requests. Any class/method field
		// in the model args is ignored (the args struct reads only target), so the
		// model can never steer the gate's class off the jwtForgeryClass literal.
		if !a.allowDestructive {
			return fmt.Sprintf("%s: allow_destructive is not enabled for this engagement", jwtGateRefusalPrefix), nil
		}
		// Resolve the acting account's JWT credential and where it rides. A non-JWT
		// (opaque) credential is a no-op: nothing can be forged from it, so we send
		// no probe and do not even consult the plan gate.
		realToken, loc, ok := a.actingJWT()
		if !ok {
			return a.checkResult(nil, nil)
		}
		// Hard gate: the class is the tool-derived jwtForgeryClass constant (NEVER
		// from model args). Refuse unless an approved jwt-forgery plan item covers
		// the target — fail-closed: no probe is sent on refusal.
		if ref := a.executeGate(jwtForgeryClass, args.Target, ""); ref != "" {
			return ref, nil
		}
		f, err := checks.CheckJWTForgery(ctx, a.eng, args.Target, realToken, loc, checks.PublicKeyRef(a.jwtPublicKey))
		if err != nil {
			return "", err
		}
		// CheckJWTForgery returns a value Finding; a zero Class means no hit.
		if f.Class == "" {
			return a.checkResult(nil, nil)
		}
		// Both outcomes are backed by the native CheckJWTForgery check, so the
		// finding is stored DIRECTLY to preserve the natively built Verification
		// (model-mediated record_finding rebuilds the finding from model args and
		// DROPS Verification). Each outcome is then routed
		// correctly by report.partition: a proven forgery (Verification unset,
		// Unverified=false) is promoted to the proven tier by the results gate,
		// while a weak-secret concern (Verification="concern", Unverified=true)
		// reaches the review tier and is never counted as proven. The result is
		// returned as "recorded" so the model does not re-record it; the
		// class+endpoint dedupe in the store is the backstop if it still tries.
		id := a.recordJWTFinding(ctx, f)
		return marshal(map[string]any{"recorded": id, "class": f.Class, "verification": f.Verification})
	case "run_stack_check":
		var args struct {
			CheckID string `json:"check_id"`
			Target  string `json:"target"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		// The check (and its class) is resolved from the registry by CheckID,
		// NEVER from model arguments, so the gate and the recorded class cannot be
		// steered by the model.
		check, ok := checks.StackRegistry.Lookup(args.CheckID)
		if !ok {
			return "", fmt.Errorf("unknown stack check %q", args.CheckID)
		}
		// Hard gate: refuse unless an approved plan item matches (class, target,
		// CheckID). Fail-closed — no request is sent and nothing is recorded.
		if ref := a.stackGate(check, args.Target); ref != "" {
			return ref, nil
		}
		hit, ev, err := check.Run(ctx, a.eng, args.Target)
		if err != nil {
			return "", err
		}
		if !hit {
			return `{"result":"no exposure detected by this stack check; absence of a signal is not proof the stack is secure"}`, nil
		}
		// A hit is backed by a successful native check, so the finding is recorded
		// native-verified (Unverified=false) — never a model-asserted GET.
		id := a.recordStackFinding(ctx, check, args.Target, ev)
		return marshal(map[string]any{"recorded": id, "check_id": check.ID, "class": check.Class})
	case "run_dom_xss":
		var args struct {
			Target string `json:"target"`
			Param  string `json:"param"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		// Defense in depth: the tool is advertised only when a browser is present,
		// but never take a browser action without one.
		if a.browser == nil {
			return "", errors.New("run_dom_xss: no browser is available")
		}
		// Hard gate: the class is the tool-derived "dom-xss" constant (NEVER from
		// model args), keyed by target AND param. Refuse unless an approved plan
		// item matches — fail-closed: no browser action is taken and nothing is
		// recorded on refusal.
		if ref := a.executeGate(domXSSClass, args.Target, args.Param); ref != "" {
			return ref, nil
		}
		hit, ev, err := browserrecon.CheckDOMXSS(ctx, a.browser, args.Target, args.Param)
		if err != nil {
			return "", err
		}
		if !hit {
			return `{"result":"no DOM-XSS sink execution observed; absence of a signal is not proof the parameter is safe"}`, nil
		}
		// A hit is backed by a native browser observation of the unique marker
		// executing in a sink, so the finding is recorded native-verified
		// (Unverified=false) — never a model-asserted claim.
		id := a.recordDOMXSSFinding(ctx, args.Target, args.Param, ev)
		return marshal(map[string]any{"recorded": id, "class": domXSSClass})
	case "test_session":
		var args struct {
			Target string `json:"target"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		// No-op (nil, no finding, no crash) unless BOTH a browser and a configured
		// engagement login are present: without a login nothing can be exercised.
		if a.browser == nil || a.loginSpec.URL == "" {
			return `{"result":"session checks skipped: no browser or configured browser login"}`, nil
		}
		// Decide which checks are approved BEFORE touching the browser. Logging in
		// drives the SHARED execute browser through LoginWithBaseline (RenderLive
		// resets the cookie jar) and the invalidation logout, both of which wipe the
		// identity run_dom_xss relies on. So log in ONLY when at least one session
		// check is actually approved: a refused/unapproved test_session must never
		// render or log in, and thus never clobber the shared browser's identity.
		// executeGate is side-effect free, so computing both gates up front is safe.
		fixRef := a.executeGate(sessionFixationClass, args.Target, "")
		invRef := a.executeGate(sessionInvalidationClass, args.Target, "")
		if fixRef != "" && invRef != "" {
			return marshal(map[string]any{"recorded": []map[string]string{}})
		}
		// Whatever the checks do to the shared browser's identity (RenderLive reset
		// at login, logout for the invalidation probe), restore it afterwards so a
		// later run_dom_xss runs authenticated again. Registered BEFORE the login so
		// every return path below (including a login or check error) still restores.
		if a.reauthBrowser != nil {
			defer a.reauthBrowser(ctx)
		}
		// ONE browser login serves both checks: it yields the post-login session
		// (res.Session) AND the pre-submit baseline (res.PreAuth). A login error is
		// a no-op (no finding, no crash) — never a probe or a claim.
		res, err := browserrecon.LoginWithBaseline(ctx, a.browser, a.loginSpec)
		if err != nil {
			return `{"result":"session checks skipped: engagement login did not complete"}`, nil
		}
		recorded := []map[string]string{}
		// session-fixation: gated on the tool-derived class (never a model arg). Run
		// only when approved; it replays the identified session cookie against the
		// target to confirm the cookie actually bears authentication before firing.
		if fixRef == "" {
			f, ferr := checks.CheckSessionFixation(ctx, a.eng, args.Target, res.PreAuth, res.Session)
			if ferr != nil {
				return "", ferr
			}
			if f.Class != "" {
				id := a.recordSessionFinding(ctx, f, args.Target)
				recorded = append(recorded, map[string]string{"recorded": id, "class": f.Class})
			}
		}
		// session-invalidation: gated on the tool-derived class. The logout closure
		// logs the SAME engagement session out via the discovered anchor or the
		// configured LoginSpec.Logout path and returns the POST-LOGOUT cookies; the
		// check first confirms logout actually deauthenticated, then replays the
		// captured cookies to see whether the session survived.
		if invRef == "" {
			logout := func(c context.Context) ([]*http.Cookie, error) {
				s, lerr := browserrecon.Logout(c, a.browser, args.Target, browserrecon.LogoutOptions{Path: a.loginSpec.Logout})
				return s.Cookies, lerr
			}
			f, ferr := checks.CheckSessionInvalidation(ctx, a.eng, args.Target, res.Session.Cookies, logout)
			if ferr != nil {
				return "", ferr
			}
			if f.Class != "" {
				id := a.recordSessionFinding(ctx, f, args.Target)
				recorded = append(recorded, map[string]string{"recorded": id, "class": f.Class})
			}
		}
		return marshal(map[string]any{"recorded": recorded})
	case "test_rate_limit":
		// The class and target are tool-derived: the args carry nothing the gate or
		// the recorded finding reads, so a class/target field in the model args can
		// never steer either off the rateLimitClass literal or the configured login
		// page. Unmarshal only to reject malformed JSON.
		var args struct{}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		// No-op (nil, no finding, no crash) unless BOTH a browser and a configured
		// engagement login are present: without a login there is no request to
		// capture and replay.
		if a.browser == nil || a.loginSpec.URL == "" {
			return `{"result":"rate-limit check skipped: no browser or configured browser login"}`, nil
		}
		// Master kill-switch FIRST, before any browser action and before the plan
		// gate: the check replays a burst of failed logins, so it is refused outright
		// when allow_destructive is off, spending zero requests and driving no
		// browser.
		if !a.allowDestructive {
			return fmt.Sprintf("%s: allow_destructive is not enabled for this engagement", rateLimitGateRefusalPrefix), nil
		}
		// Hard gate: the class is the tool-derived rateLimitClass constant (NEVER
		// from model args) and the target is the configured login page (NEVER a
		// model-supplied URL). Refuse unless an approved missing-rate-limit plan item
		// covers the login page — fail-closed: no login is driven on refusal.
		if ref := a.executeGate(rateLimitClass, a.loginSpec.URL, ""); ref != "" {
			return ref, nil
		}
		// The login (RenderLive resets the jar) clobbers the identity run_dom_xss
		// relies on, so restore it afterwards. Registered BEFORE the login so every
		// return path below (including a login or check error) still restores.
		if a.reauthBrowser != nil {
			defer a.reauthBrowser(ctx)
		}
		// ONE browser login captures the credential-bearing login request to replay.
		// The capture is best-effort: a login error, or a nil capture (NOT an error)
		// when nothing was observed, is a benign no-op — never a probe or a claim.
		_, capd, err := browserrecon.LoginWithCapture(ctx, a.browser, a.loginSpec)
		if err != nil || capd == nil {
			return `{"result":"rate-limit check skipped: engagement login did not complete or no login request was captured"}`, nil
		}
		// Build the replay options: the default N (12) unless the engagement set a
		// positive override.
		opts := checks.DefaultRateLimitOptions()
		if a.rateLimitN > 0 {
			opts.N = a.rateLimitN
		}
		f, err := checks.CheckRateLimit(ctx, a.eng, *capd, opts)
		if err != nil {
			return "", err
		}
		// CheckRateLimit returns a value Finding; a zero Class means no finding and
		// no concern (a brake is present or an expected degrade). Record when Class
		// is set — this covers BOTH a proven missing-rate-limit finding and an
		// Unverified "concern" — storing it directly so the natively built
		// Verification/Unverified is preserved and routed correctly by the report.
		if f.Class == "" {
			return `{"result":"login rate-limiting appears to be enforced, or the check could not be completed conclusively; absence of a signal is not proof"}`, nil
		}
		id := a.recordRateLimitFinding(ctx, f, a.loginSpec.URL)
		return marshal(map[string]any{"recorded": id, "class": f.Class, "verification": f.Verification})
	case "test_reset_rate_limit":
		// The class and target are tool-derived: the args carry nothing the gate or
		// the recorded finding reads, so a class/target field in the model args can
		// never steer either off the resetRateLimitClass literal or the configured
		// reset page. Unmarshal only to reject malformed JSON.
		var args struct{}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		// No-op (nil, no finding, no crash) unless BOTH a browser and a configured
		// reset flow are present: without a reset flow there is no request to capture
		// and replay.
		if a.browser == nil || a.resetFlow.URL == "" {
			return `{"result":"reset rate-limit check skipped: no browser or configured password-reset flow"}`, nil
		}
		// Master kill-switch FIRST, before any browser action and before the plan
		// gate: the check replays a burst of reset requests, so it is refused outright
		// when allow_destructive is off, spending zero requests and driving no
		// browser.
		if !a.allowDestructive {
			return fmt.Sprintf("%s: allow_destructive is not enabled for this engagement", resetRateLimitGateRefusalPrefix), nil
		}
		// Hard gate: the class is the tool-derived resetRateLimitClass constant
		// (NEVER from model args) and the target is the configured reset page (NEVER a
		// model-supplied URL). Refuse unless an approved missing-rate-limit-reset plan
		// item covers the reset page — fail-closed: no capture is driven on refusal.
		// The distinct reset class means an approved LOGIN item never arms this tool.
		if ref := a.executeGate(resetRateLimitClass, a.resetFlow.URL, ""); ref != "" {
			return ref, nil
		}
		// The capture submit (RenderLive resets the jar) clobbers the identity
		// run_dom_xss relies on, so restore it afterwards. Registered BEFORE the
		// capture so every return path below still restores.
		if a.reauthBrowser != nil {
			defer a.reauthBrowser(ctx)
		}
		// Build the capture spec: fill the email field with a FRESHLY-GENERATED
		// NON-EXISTENT email (and use it as the marker), so submitting the form sends
		// no real password-reset email to anyone. CheckResetRateLimit re-randomizes to
		// another nonexistent email for the replays.
		probeEmail := nonexistentEmail(a.resetFlow.URL)
		spec := browserrecon.FormFlowSpec{
			URL:            a.resetFlow.URL,
			Fields:         []browserrecon.FormFlowField{{Selector: a.resetFlow.EmailField, Value: probeEmail}},
			SubmitSelector: a.resetFlow.SubmitField,
			MarkerValue:    probeEmail,
		}
		// ONE form submit captures the reset request to replay. The capture is
		// best-effort: a capture error, or a nil capture (NOT an error) when nothing
		// carrying the marker was observed, is a benign no-op — never a probe or a claim.
		capd, err := browserrecon.CaptureFormRequest(ctx, a.browser, spec)
		if err != nil || capd == nil {
			return `{"result":"reset rate-limit check skipped: the reset form could not be submitted or no reset request was captured"}`, nil
		}
		// Build the replay options: the default N (12) unless the engagement set a
		// positive override.
		opts := checks.DefaultRateLimitOptions()
		if a.rateLimitN > 0 {
			opts.N = a.rateLimitN
		}
		f, err := checks.CheckResetRateLimit(ctx, a.eng, *capd, opts)
		if err != nil {
			return "", err
		}
		// CheckResetRateLimit returns a value Finding; a zero Class means no finding
		// and no concern (a brake is present or an expected degrade). Record when
		// Class is set — this covers BOTH a proven missing-rate-limit-reset finding
		// and an Unverified "concern" — storing it directly so the natively built
		// Verification/Unverified is preserved and routed correctly by the report.
		if f.Class == "" {
			return `{"result":"password-reset rate-limiting appears to be enforced, or the check could not be completed conclusively; absence of a signal is not proof"}`, nil
		}
		id := a.recordRateLimitFinding(ctx, f, a.resetFlow.URL)
		return marshal(map[string]any{"recorded": id, "class": f.Class, "verification": f.Verification})
	case "test_registration_rate_limit":
		// The class and target are tool-derived: the args carry nothing the gate or
		// the recorded finding reads, so a class/target field in the model args can
		// never steer either off the registrationRateLimitClass literal or the
		// configured registration page. Unmarshal only to reject malformed JSON.
		var args struct{}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		// No-op (nil, no finding, no crash) unless a browser, a configured
		// registration flow AND a login identity are present: without a registration
		// flow there is no request to capture, and without the operator's OWN login
		// identity there is no self-duplicate to submit (so nothing to replay).
		if a.browser == nil || a.registrationFlow.URL == "" || a.loginSpec.Username == "" {
			return `{"result":"registration rate-limit check skipped: no browser, configured registration flow, or login identity to duplicate"}`, nil
		}
		// Master kill-switch FIRST, before any browser action and before the plan
		// gate: the check replays a burst of sign-up requests, so it is refused
		// outright when allow_destructive is off, spending zero requests and driving
		// no browser.
		if !a.allowDestructive {
			return fmt.Sprintf("%s: allow_destructive is not enabled for this engagement", registrationRateLimitGateRefusalPrefix), nil
		}
		// Hard gate: the class is the tool-derived registrationRateLimitClass constant
		// (NEVER from model args) and the target is the configured registration page
		// (NEVER a model-supplied URL). Refuse unless an approved
		// missing-rate-limit-registration plan item covers the registration page —
		// fail-closed: no capture is driven on refusal. The distinct registration
		// class means an approved LOGIN or RESET item never arms this tool.
		if ref := a.executeGate(registrationRateLimitClass, a.registrationFlow.URL, ""); ref != "" {
			return ref, nil
		}
		// The capture submit (RenderLive resets the jar) clobbers the identity
		// run_dom_xss relies on, so restore it afterwards. Registered BEFORE the
		// capture so every return path below still restores.
		if a.reauthBrowser != nil {
			defer a.reauthBrowser(ctx)
		}
		// The duplicate identity is FORCED to the operator's OWN login identity
		// (never a model/config-supplied value). ExpandEnv resolves a ${VAR}
		// reference; on error, benign skip WITHOUT leaking the error text or the var
		// name (which could expose a secret's name or value).
		identity, err := browserrecon.ExpandEnv(a.loginSpec.Username)
		if err != nil {
			return `{"result":"registration rate-limit check skipped: the login identity could not be resolved"}`, nil
		}
		// Build the capture spec: the identity field is filled with the operator's
		// OWN identity (a deliberate duplicate) and used as the marker; the remaining
		// configured sign-up fields are filled (each value ExpandEnv-expanded, so a
		// secret password may live in an env var). On a correct app that enforces
		// uniqueness submitting the form creates no new account; on a no-uniqueness app
		// CheckRegistrationRateLimit aborts at the first success (any 2xx or terminal
		// 3xx) so at most a bounded number of duplicates of the operator's own identity
		// are created — the capture submit plus the guard probe (≤2) — never a third
		// party's account.
		fields := make([]browserrecon.FormFlowField, 0, len(a.registrationFlow.Fields)+1)
		fields = append(fields, browserrecon.FormFlowField{Selector: a.registrationFlow.IdentityField, Value: identity})
		for _, rf := range a.registrationFlow.Fields {
			v, err := browserrecon.ExpandEnv(rf.Value)
			if err != nil {
				return `{"result":"registration rate-limit check skipped: a registration field value could not be resolved"}`, nil
			}
			fields = append(fields, browserrecon.FormFlowField{Selector: rf.Selector, Value: v})
		}
		spec := browserrecon.FormFlowSpec{
			URL:            a.registrationFlow.URL,
			Fields:         fields,
			SubmitSelector: a.registrationFlow.SubmitField,
			MarkerValue:    identity,
		}
		// ONE form submit captures the sign-up request to replay. The capture is
		// best-effort: a capture error, or a nil capture (NOT an error) when nothing
		// carrying the marker was observed, is a benign no-op — never a probe or a claim.
		capd, err := browserrecon.CaptureFormRequest(ctx, a.browser, spec)
		if err != nil || capd == nil {
			return `{"result":"registration rate-limit check skipped: the registration form could not be submitted or no sign-up request was captured"}`, nil
		}
		// Build the replay options: the default N (12) unless the engagement set a
		// positive override.
		opts := checks.DefaultRateLimitOptions()
		if a.rateLimitN > 0 {
			opts.N = a.rateLimitN
		}
		f, err := checks.CheckRegistrationRateLimit(ctx, a.eng, *capd, opts)
		if err != nil {
			return "", err
		}
		// CheckRegistrationRateLimit returns a value Finding; a zero Class means no
		// finding and no concern (a brake is present or an expected degrade). Record
		// when Class is set — this covers BOTH a proven missing-rate-limit-registration
		// finding and an Unverified "concern" — storing it directly so the natively
		// built Verification/Unverified is preserved and routed correctly by the report.
		if f.Class == "" {
			return `{"result":"registration rate-limiting appears to be enforced, or the check could not be completed conclusively; absence of a signal is not proof"}`, nil
		}
		id := a.recordRateLimitFinding(ctx, f, a.registrationFlow.URL)
		return marshal(map[string]any{"recorded": id, "class": f.Class, "verification": f.Verification})
	case "test_stored_xss":
		var args struct {
			Page    string `json:"page"`
			Form    *int   `json:"form"`
			URL     string `json:"url"`
			Field   string `json:"field"`
			Method  string `json:"method"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		account, err := a.injectionAccount(args.Account)
		if err != nil {
			return "", err
		}
		// Resolve the submit source BEFORE the gate (the gate keys on it) but read
		// the form only AFTER it: reading live form values renders the page, so a
		// gated call must drive no browser and send no request. The captured-form
		// path gates on (page, document.forms index) — exactly the pair the
		// discover-phase stored-xss proposal carries — and the direct path on
		// (endpoint, field).
		captured := args.Page != "" && args.Form != nil
		gateTarget, gateParam := args.URL, args.Field
		if captured {
			gateTarget, gateParam = args.Page, fmt.Sprintf("%d", *args.Form)
		} else if args.URL == "" {
			return "", errors.New("test_stored_xss requires either page+form (a captured browser form) or url (a POST endpoint)")
		}
		// Master kill-switch FIRST, then the approved mutating item: the proof
		// writes attacker content to the target's storage, so with the switch off
		// nothing is submitted, read or rendered and zero requests are spent.
		if ref := a.storedXSSGate(gateTarget, gateParam); ref != "" {
			return ref, nil
		}
		form := checks.StoredXSSForm{Action: args.URL, Method: args.Method, Field: args.Field}
		if captured {
			// The captured form's LIVE values (hidden anti-CSRF token included) ride
			// along so the target accepts the submission; only the payload field is
			// replaced. Reading them is best-effort: a missing browser or an
			// unreadable form is a benign skip, never a probe or a claim.
			fr, ok := a.browser.(browserrecon.FormReader)
			if !ok {
				return `{"result":"stored-xss check skipped: no browser is available to read the captured form"}`, nil
			}
			fv, err := fr.ReadFormValues(ctx, args.Page, *args.Form)
			if err != nil {
				return `{"result":"stored-xss check skipped: the captured form could not be read"}`, nil
			}
			form = checks.StoredXSSForm{Action: fv.Action, Method: fv.Method, Fields: fv.Fields, Field: args.Field, PageURL: args.Page}
		}
		// The sinks are re-fetched anonymously AND as every configured account: a
		// stored payload may render for every visitor or only for the identity that
		// reads it.
		accounts := make([]string, 0, len(a.accounts))
		for _, ac := range a.accounts {
			accounts = append(accounts, ac.ID)
		}
		f, err := injectionWithAuthRetry(a, account, false, func(acct string) (*finding.Finding, error) {
			return checks.CheckStoredXSS(ctx, a.eng, checks.StoredXSSInput{
				Form:       form,
				Account:    acct,
				Accounts:   accounts,
				Surface:    a.surface.Endpoints,
				ConfirmDOM: a.storedXSSDOMConfirm(),
			})
		})
		if err != nil {
			return "", err
		}
		if f == nil {
			return a.checkResult(nil, nil)
		}
		// A hit is backed by the native oracle, so the finding is stored DIRECTLY to
		// preserve its natively built (scrubbed, token-free) evidence.
		id := a.recordStoredXSSFinding(ctx, f, gateTarget)
		return marshal(map[string]any{"recorded": id, "class": f.Class})
	case "scan_frontend_secrets":
		sensitive, unknown := checks.FrontendSecretFindings(a.surface)
		for _, f := range sensitive {
			// Deterministic native classification: verified. The raw value
			// stays in the store's local evidence only.
			f.Unverified = false
			a.store.Add(ctx, f)
		}
		type maskedCandidate struct {
			Kind        string `json:"kind"`
			SourceURL   string `json:"source_url"`
			ValueMasked string `json:"value_masked"`
		}
		masked := make([]maskedCandidate, 0, len(unknown))
		for _, c := range unknown {
			// Bare secrets have no key context for llm.Redact, so the whole
			// value is replaced; the provider never sees it.
			masked = append(masked, maskedCandidate{Kind: c.Kind, SourceURL: stripURLQueryFragment(c.SourceURL), ValueMasked: "[REDACTED]"})
		}
		return marshal(map[string]any{"recorded": len(sensitive), "unknown": masked})
	case "run_nuclei":
		// Pass the detected profiles and the fingerprint kb so nuclei is
		// targeted additively (and confidently-ruled-out peers excluded). Both are
		// nil-safe: a nil kb makes RunNuclei fall open to the untargeted run.
		// The configured OAST collaborator (when any) is wired via
		// -interactsh-url; without it nuclei keeps -no-interactsh.
		fs, skipped, err := checks.RunNuclei(ctx, a.runner, a.pol, a.targets, a.techProfiles, a.kb, a.interactshURL())
		if err != nil {
			return "", err
		}
		return a.recordToolFindings(ctx, fs, skipped, true)
	case "scan_source_secrets":
		fs, skipped, err := checks.ScanSourceSecrets(ctx, a.runner, a.sourceRepoPath)
		if err != nil {
			return "", err
		}
		return a.recordToolFindings(ctx, fs, skipped, false)
	case "enumerate_dns":
		return a.enumerateDNS(ctx)
	case "scan_ports":
		return a.scanPorts(ctx)
	case "record_finding":
		var f finding.Finding
		if err := json.Unmarshal(tc.Args, &f); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		// Scope gate: a recorded finding must point at an in-scope endpoint.
		// The check is policy-only (no request is sent); a harness without a
		// policy engine skips it.
		if a.pol != nil {
			if d := a.pol.CheckScope(f.Endpoint); !d.Allowed {
				return "", fmt.Errorf("record_finding refused: %s", d.Reason)
			}
		}
		ev, cand := a.rawEvidenceFor(f)
		if cand != nil {
			// Proven side of the credibility gate: a finding backed by a
			// successful endpoint- and class-matched native check carries the
			// native check's own text — title, class, severity, consequence,
			// remediation and endpoint. Caller-supplied wording is discarded, so
			// an IDOR proof can never be dressed up as (say) a critical RCE in
			// the reported tier.
			f.Title, f.Class, f.Severity = cand.Title, cand.Class, cand.Severity
			f.Consequence, f.Remediation = cand.Consequence, cand.Remediation
			f.Endpoint = cand.Endpoint
		} else {
			// Unverified side: the caller's text survives, flagged Unverified so
			// it is never presented as proven. The class is canonicalized so
			// alias/case/whitespace variants of one class collapse onto a single
			// store dedupe key instead of piling up as duplicate findings.
			f.Class = plan.CanonClass(f.Class)
			if n := a.unverifiedRecordCount(); n >= maxUnverifiedRecords {
				return "", fmt.Errorf("record_finding refused: unverified record cap reached (%d in the review tier); run the native check that proves this finding instead", maxUnverifiedRecords)
			}
		}
		// The caller only ever sees redacted evidence, so the stored evidence is
		// the raw originals captured by the tools. Caller-supplied evidence and
		// the caller-supplied Unverified flag are never accepted.
		f.Evidence = ev
		f.Unverified = cand == nil
		id := a.store.Add(ctx, f)
		return marshal(map[string]string{"recorded": id})
	case "propose_action":
		var args struct {
			Class     string `json:"class"`
			Target    string `json:"target"`
			Param     string `json:"param"`
			Method    string `json:"method"`
			Rationale string `json:"rationale"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		// Reject junk so an empty-class or empty-target proposal never lands in
		// the plan (it could never be matched or approved meaningfully).
		if strings.TrimSpace(args.Class) == "" || strings.TrimSpace(args.Target) == "" {
			return "", fmt.Errorf("invalid args: class and target are required")
		}
		// Classify by the proposed method: an omitted/GET method is non-mutating
		// for a known read-class, while a body/mutating injection proposal (a
		// non-GET method) is Mutating and so can never be auto-approved as safe —
		// it requires explicit approval AND the allow_destructive switch to run.
		item := plan.Item{
			Class: args.Class, Target: args.Target, Param: args.Param, Rationale: args.Rationale,
			Mutating: plan.Classify(args.Class, args.Method), Status: plan.StatusProposed, ID: plan.NewID(),
		}
		a.proposed = append(a.proposed, item)
		return marshal(map[string]any{"proposed": item.ID, "class": item.Class, "target": item.Target, "mutating": item.Mutating})
	default:
		return "", fmt.Errorf("unknown tool %q", tc.Name)
	}
}

// recordStackFinding stores a native stack-check detection as a native-verified
// (Unverified=false), active finding. The class and severity come from the
// registry entry (never from model args) and the raw probe evidence is attached.
// The endpoint is the exact URL the probe hit (from the evidence) so the finding
// points at the actually-exposed resource.
func (a *Agent) recordStackFinding(ctx context.Context, check checks.StackCheck, target string, ev finding.Evidence) string {
	endpoint := target
	if ev.Request.URL != "" {
		endpoint = ev.Request.URL
	}
	title, consequence, remediation := stackFindingMeta(check)
	f := finding.Finding{
		Title:       title,
		Class:       check.Class,
		Severity:    check.Severity,
		Endpoint:    endpoint,
		Consequence: consequence,
		Remediation: remediation,
		Evidence:    []finding.Evidence{ev},
		Unverified:  false, // backed by a successful native check
		Active:      true,  // produced by executing an approved plan item
	}
	return a.store.Add(ctx, f)
}

// recordDOMXSSFinding stores a confirmed DOM-XSS detection as a native-verified
// (Unverified=false), active finding. The class is the tool-derived constant and
// the browser-captured observation (the injected PoC URL plus the marker and the
// sink) is attached as raw evidence. The endpoint is the approved target.
func (a *Agent) recordDOMXSSFinding(ctx context.Context, target, param string, ev finding.Evidence) string {
	f := finding.Finding{
		Title:    "DOM-based XSS",
		Class:    domXSSClass,
		Severity: "high",
		Endpoint: target,
		Consequence: "A client-side script writes the \"" + param + "\" parameter into a DOM sink without escaping, so an " +
			"attacker-controlled value executes as script in the victim's browser (session theft, account takeover, request forgery).",
		Remediation: "Never pass untrusted input to a DOM sink (innerHTML, outerHTML, document.write, eval, or an event-handler " +
			"attribute). Encode for the exact HTML/JS context or use safe DOM APIs (textContent, setAttribute with validated " +
			"values) and enforce a strict Content-Security-Policy.",
		Evidence:   []finding.Evidence{ev},
		Unverified: false, // backed by a native browser observation of execution
		Active:     true,  // produced by executing an approved plan item
	}
	return a.store.Add(ctx, f)
}

// recordJWTFinding stores a CheckJWTForgery result directly, preserving the
// natively built Verification so both outcomes reach the report correctly: a
// proven forgery (Verification unset, Unverified=false) is promoted to the
// proven tier by the results gate, while a weak-secret concern
// (Verification="concern", Unverified=true) routes to the review tier via
// report.partition and is never counted as proven. The finding is marked Active
// since it is produced by executing an approved plan item; its natively built
// Unverified flag, redacted evidence and metadata are preserved as-is.
func (a *Agent) recordJWTFinding(ctx context.Context, f finding.Finding) string {
	f.Active = true
	return a.store.Add(ctx, f)
}

// recordSessionFinding stores a session-lifecycle check result directly,
// mirroring recordJWTFinding / recordDOMXSSFinding: the natively built finding
// (its Unverified flag defaults false — backed by a native check — and its
// redacted, cookie-value-free evidence) is preserved, marked Active since it is
// produced by executing an approved plan item. The session-fixation finding
// carries no endpoint of its own (it makes no request), so the probed target is
// attached (redacted) when Endpoint is empty, keeping the finding addressable.
func (a *Agent) recordSessionFinding(ctx context.Context, f finding.Finding, target string) string {
	if f.Endpoint == "" {
		f.Endpoint = llm.RedactURL(target)
	}
	f.Active = true
	return a.store.Add(ctx, f)
}

// recordRateLimitFinding stores a login rate-limit check result directly,
// mirroring recordSessionFinding / recordJWTFinding: the natively built finding
// (its Unverified flag and Verification — a proven "missing-rate-limit" finding
// is verified, while a degraded "concern" carries Verification="concern" and
// Unverified=true — and its credential-free redacted evidence) is preserved,
// marked Active since it is produced by executing an approved plan item. When
// the finding carries no endpoint of its own the probed login page is attached
// (redacted) so the finding stays addressable.
func (a *Agent) recordRateLimitFinding(ctx context.Context, f finding.Finding, target string) string {
	if f.Endpoint == "" {
		f.Endpoint = llm.RedactURL(target)
	}
	f.Active = true
	return a.store.Add(ctx, f)
}

// recordStoredXSSFinding stores a proven stored-XSS finding directly, mirroring
// recordRateLimitFinding: the natively built finding (Unverified=false, its
// submitted-values-free scrubbed evidence, and the sink URL as its endpoint) is
// preserved and marked Active since it is produced by executing an approved plan
// item. When the finding carries no endpoint of its own the gated target is
// attached (redacted) so the finding stays addressable.
func (a *Agent) recordStoredXSSFinding(ctx context.Context, f *finding.Finding, target string) string {
	if f.Endpoint == "" {
		f.Endpoint = llm.RedactURL(target)
	}
	f.Active = true
	return a.store.Add(ctx, *f)
}

// storedXSSDOMConfirm builds the stored-XSS oracle's optional browser
// confirmation: it renders a PROVEN sink in the shared execute browser and
// reports whether the stored marker executed in a DOM sink — the same
// observation run_dom_xss makes, via the browser's DOMXSSProber. It returns nil
// when no browser (or no DOM prober) is available, which leaves the HTTP
// marker-start-tag proof as the finding. A probe error or a non-executing sink is
// simply "no upgrade": the browser can never turn a miss into a hit.
func (a *Agent) storedXSSDOMConfirm() func(context.Context, string, string, string) (finding.Evidence, bool) {
	if a.browser == nil {
		return nil
	}
	prober, ok := a.browser.(browserrecon.DOMXSSProber)
	if !ok {
		return nil
	}
	return func(ctx context.Context, sinkURL, field, marker string) (finding.Evidence, bool) {
		obs, err := prober.ProbeDOMXSS(ctx, sinkURL, field, marker)
		if err != nil || !obs.Executed {
			return finding.Evidence{}, false
		}
		sink := strings.TrimSpace(obs.Sink)
		if sink == "" {
			sink = "script-executing DOM sink"
		}
		// A post-redirect FinalURL can carry a secret (token) in its query or
		// fragment; strip both before embedding it in evidence (same idiom as
		// browserrecon.CheckDOMXSS).
		final := obs.FinalURL
		if final == "" {
			final = sinkURL
		}
		if i := strings.IndexAny(final, "?#"); i >= 0 {
			final = final[:i]
		}
		return finding.Evidence{
			Request:  finding.CapturedRequest{Method: "GET", URL: sinkURL},
			Response: finding.CapturedResponse{Status: 200},
			Note: fmt.Sprintf("browser confirmation: rendering the sink %s executed the stored marker %q (submitted in the %q field) in a DOM sink (%s); the payload only sets a unique marker and performs no other action",
				final, marker, field, sink),
		}, true
	}
}

// nonexistentEmail returns a format-valid email with a random local part that is
// overwhelmingly unlikely to exist, so submitting the password-reset form with it
// sends no real reset email to anyone. The domain is the reset URL's host under
// the reserved, never-resolvable .invalid TLD (RFC 2606) when a host is parseable,
// else a generic literal — either way clearly nonexistent, never a real mailbox.
func nonexistentEmail(resetURL string) string {
	domain := "nonexistent.invalid"
	if u, err := url.Parse(resetURL); err == nil && u.Hostname() != "" {
		domain = u.Hostname() + ".invalid"
	}
	return "reset-probe-" + randHexToken() + "@" + domain
}

// randHexToken returns a short random hex token for building a nonexistent email.
// A crypto/rand failure (practically impossible) falls back to a time-based value
// so the token is still unique enough.
func randHexToken() string {
	var b [8]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return fmt.Sprintf("%x", b[:])
}

// stackFindingMeta returns human-readable title/consequence/remediation text for
// a stack-check finding. The StackCheck registry carries only ID/Class/Severity,
// so the prose is synthesised here per check, with a generic fallback.
func stackFindingMeta(check checks.StackCheck) (title, consequence, remediation string) {
	switch check.ID {
	case "spring-actuator-env":
		return "Exposed Spring Boot actuator (/actuator/env)",
			"The Spring Boot environment endpoint is reachable unauthenticated, leaking configuration, property sources and often credentials, which aids further compromise.",
			"Secure the actuator endpoints: require authentication, restrict them to a management port/network, and disable the env endpoint in production."
	case "git-exposed":
		return "Exposed .git repository (/.git/config)",
			"The .git directory is served to the public, so an attacker can reconstruct the full source tree and history, often recovering secrets committed to the repo.",
			"Stop serving the .git directory: block /.git on the web server/CDN and deploy from a build artifact rather than a working git clone."
	case "env-exposed":
		return "Exposed .env file",
			"The application's .env file is served to the public, exposing environment secrets such as API keys, database credentials and signing keys.",
			"Remove .env from the web root, block requests to dotfiles at the server/CDN, and rotate every secret that was exposed."
	case "django-debug":
		return "Django DEBUG=True enabled in production",
			"The site runs with DEBUG=True, so error pages leak tracebacks, settings, installed apps and source context that significantly aid an attacker.",
			"Set DEBUG=False in production and configure ALLOWED_HOSTS and a proper error handler so detailed tracebacks are never returned to clients."
	case "php-lfi":
		return "Local file inclusion",
			"A request parameter is used to include local files, so an attacker can read arbitrary files (and in some configurations execute code) on the server.",
			"Never build file paths from user input: use a fixed allow-list of includable resources, canonicalise and validate any path, and run with least privilege."
	default:
		return "Exposed tech-stack component (" + check.ID + ")",
			"A native stack check detected an exposed or misconfigured component that discloses sensitive information to unauthenticated clients.",
			"Restrict access to the affected component and remove the exposed resource from public reach."
	}
}

// recordToolFindings stores deterministic external-tool findings as
// native-verified and returns a compact summary for the provider. Only
// title/severity/endpoint (and class when withClass) are sent; Evidence is
// never included because it may hold a raw secret or fetched response data.
func (a *Agent) recordToolFindings(ctx context.Context, fs []finding.Finding, skipped, withClass bool) (string, error) {
	type item struct {
		Title    string `json:"title"`
		Severity string `json:"severity"`
		Endpoint string `json:"endpoint"`
		Class    string `json:"class,omitempty"`
	}
	items := make([]item, 0, len(fs))
	for _, f := range fs {
		f.Unverified = false
		a.store.Add(ctx, f)
		it := item{Title: f.Title, Severity: f.Severity, Endpoint: f.Endpoint}
		if withClass {
			it.Class = f.Class
		}
		items = append(items, it)
	}
	return marshal(map[string]any{"recorded": len(fs), "skipped": skipped, "findings": items})
}

// enumerateDNS runs DNS enumeration (and, when enabled, certificate-transparency
// subdomain discovery) for every in-scope target hostname, checks each
// discovered subdomain for a dangling-CNAME takeover, records any takeover
// findings native-verified, and returns a compact, secret-free summary.
func (a *Agent) enumerateDNS(ctx context.Context) (string, error) {
	hosts := a.targetHostnames()

	records := map[string][]string{}
	wildcard := false
	type subItem struct {
		Name string   `json:"name"`
		IPs  []string `json:"ips"`
	}
	subItems := []subItem{}
	var takeovers []finding.Finding
	ctCount := 0
	oosChecks := 0
	seenSub := map[string]struct{}{}
	// checkedTakeover dedups takeover checks across subdomains, CT names and the
	// apex host, so a host reached by more than one path is probed (and recorded)
	// only once.
	checkedTakeover := map[string]struct{}{}

	for _, host := range hosts {
		res, _ := netscan.DNSEnumerate(ctx, a.resolver, host, netscan.DefaultWordlist())
		// Accumulate across targets: a plain assignment would let a later host's
		// records of a given type clobber an earlier host's.
		for k, v := range res.Records {
			records[k] = append(records[k], v...)
		}
		if res.WildcardDetected {
			wildcard = true
		}

		subs := res.Subdomains

		// Certificate transparency is best-effort and talks to a third party, so
		// its errors are ignored. Each CT name is resolved through the resolver;
		// only names that resolve (and are not already known) are merged.
		if a.enableCT {
			if ctNames, err := netscan.CTSubdomains(ctx, a.ctDoer, host); err == nil {
				ctCount += len(ctNames)
				known := map[string]struct{}{}
				for _, s := range subs {
					known[s.Name] = struct{}{}
				}
				for _, name := range ctNames {
					if _, ok := known[name]; ok {
						continue
					}
					ips, lerr := a.resolver.LookupHost(ctx, name)
					if lerr != nil || len(ips) == 0 {
						continue
					}
					// Drop a CT name that resolves only into the wildcard set: it
					// is a phantom that would flood a scan of a wildcard zone, the
					// same filter the brute pass already applies.
					if res.WildcardDetected && netscan.IsWildcardPhantom(ips, res.WildcardIPs) {
						continue
					}
					cname, _ := a.resolver.LookupCNAME(ctx, name)
					known[name] = struct{}{}
					subs = append(subs, netscan.Subdomain{Name: name, IPs: ips, CNAME: cname})
				}
			}
		}

		for _, sub := range subs {
			if _, ok := seenSub[sub.Name]; !ok {
				seenSub[sub.Name] = struct{}{}
				subItems = append(subItems, subItem{Name: sub.Name, IPs: sub.IPs})
			}
			// Only probe an in-scope subdomain. Handing an out-of-scope host to
			// the engine would be blocked and inflate the operator-visible
			// out-of-scope counter, producing a spurious "scope does not cover
			// the hosts under test" warning on an otherwise correct run.
			if !a.pol.Check("GET", "https://"+sub.Name).Allowed {
				oosChecks++
				continue
			}
			// This subdomain is in scope: record it so a later scan_ports scans it
			// too, and takeover-check it (once).
			a.addDiscoveredHost(sub.Name)
			if _, done := checkedTakeover[sub.Name]; done {
				continue
			}
			checkedTakeover[sub.Name] = struct{}{}
			f, err := netscan.CheckTakeover(ctx, a.eng, sub)
			if err != nil {
				// Budget exhaustion must end the run: record what we have, then
				// propagate so the loop reports the request-budget outcome. A
				// policy block (or any other engine error) is non-fatal: skip it.
				if errors.Is(err, httpengine.ErrBudget) {
					if _, rerr := a.recordToolFindings(ctx, takeovers, false, true); rerr != nil {
						return "", rerr
					}
					return "", err
				}
				continue
			}
			if f != nil {
				takeovers = append(takeovers, *f)
			}
		}

		// Takeover-check the apex host's own CNAME. The sub loop covers
		// subdomains and CT names but never the apex itself, so a dangling apex
		// CNAME is checked here.
		if cnames := res.Records["CNAME"]; len(cnames) > 0 {
			if _, done := checkedTakeover[host]; !done {
				checkedTakeover[host] = struct{}{}
				apex := netscan.Subdomain{Name: host, CNAME: cnames[0], IPs: res.Records["A"]}
				f, err := netscan.CheckTakeover(ctx, a.eng, apex)
				if err != nil {
					if errors.Is(err, httpengine.ErrBudget) {
						if _, rerr := a.recordToolFindings(ctx, takeovers, false, true); rerr != nil {
							return "", rerr
						}
						return "", err
					}
					// Non-fatal engine error (e.g. policy block): skip.
				} else if f != nil {
					takeovers = append(takeovers, *f)
				}
			}
		}
	}

	if len(takeovers) > 0 {
		if _, err := a.recordToolFindings(ctx, takeovers, false, true); err != nil {
			return "", err
		}
	}

	return marshal(map[string]any{
		"records":                      records,
		"wildcard":                     wildcard,
		"subdomains":                   subItems,
		"ct_count":                     ctCount,
		"takeovers_recorded":           len(takeovers),
		"takeover_checks_out_of_scope": oosChecks,
	})
}

// scanPorts resolves the in-scope target hostnames to in-scope IPs and scans
// them for exposed sensitive services, recording findings native-verified. It
// returns a skipped summary when no policy engine is configured (the scan is
// scope-gated and cannot run without one).
func (a *Agent) scanPorts(ctx context.Context) (string, error) {
	if a.pol == nil {
		return a.recordToolFindings(ctx, nil, true, true)
	}
	// Scan the configured target hostnames AND any in-scope subdomains discovered
	// by enumerate_dns (deduped). Each is still scope-gated at resolve time, so a
	// discovered host contributes only IPs that pass CheckIP.
	hosts := a.targetHostnames()
	seen := map[string]struct{}{}
	for _, h := range hosts {
		seen[h] = struct{}{}
	}
	for _, h := range a.discoveredHosts {
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		hosts = append(hosts, h)
	}
	ips := netscan.ResolveInScopeIPs(ctx, a.resolver, a.pol, hosts)
	findings, skipped, err := netscan.PortScan(ctx, a.runner, a.pol, ips, netscan.ScanOpts{FullTCP: a.fullPortScan, UDP: a.udpScan})
	if err != nil {
		return "", err
	}
	return a.recordToolFindings(ctx, findings, skipped, true)
}

// actingJWT resolves the JWT credential the test_jwt oracle replays and where it
// rides on the request. It scans the engagement accounts in order and returns
// the FIRST JWT-shaped credential it finds: a JWT-shaped BearerToken rides in the
// Authorization header (InCookie:false); otherwise a JWT-shaped cookie VALUE
// rides in that named cookie (InCookie:true). Cookie names are scanned in sorted
// order so the choice is deterministic across runs. ok is false when no account
// carries a JWT-shaped credential — the caller then no-ops without probing.
func (a *Agent) actingJWT() (realToken string, loc checks.TokenLocation, ok bool) {
	for _, acct := range a.accounts {
		if checks.IsJWT(acct.BearerToken) {
			return acct.BearerToken, checks.TokenLocation{InCookie: false}, true
		}
		names := make([]string, 0, len(acct.Cookies))
		for name := range acct.Cookies {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if checks.IsJWT(acct.Cookies[name]) {
				return acct.Cookies[name], checks.TokenLocation{InCookie: true, CookieName: name}, true
			}
		}
	}
	return "", checks.TokenLocation{}, false
}

func (a *Agent) checkResult(f *finding.Finding, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if f == nil {
		return `{"result":"no finding from this check; absence of a signal is not proof the endpoint is secure"}`, nil
	}
	a.candidates = append(a.candidates, *f) // raw candidate retained
	// Send a redacted copy to the provider; the retained candidate stays raw.
	fc := *f
	fc.Evidence = redactEvidenceSlice(f.Evidence)
	return marshal(&fc)
}

// maxUnverifiedRecords caps the unverified findings record_finding keeps in
// the store (the review tier): beyond it, unverified records are refused, so
// a caller cannot grow the report without bound with unproven claims.
// Native-proven records are not capped.
const maxUnverifiedRecords = 200

// unverifiedRecordCount counts the unverified findings currently stored.
func (a *Agent) unverifiedRecordCount() int {
	n := 0
	for _, f := range a.store.List() {
		if f.Unverified {
			n++
		}
	}
	return n
}

// rawEvidenceFor returns the raw evidence to attach to f and the native
// candidate that proves it (nil when no successful native check backs f). A
// native candidate proves f only when it matches on BOTH endpoint and class,
// so a same-endpoint probe of a different class never vouches for an
// unrelated finding. A plain http_request capture may be attached as support
// but never proves, so the finding stays unverified in that case.
func (a *Agent) rawEvidenceFor(f finding.Finding) (ev []finding.Evidence, cand *finding.Finding) {
	for i := len(a.candidates) - 1; i >= 0; i-- {
		// A candidate proves f only when both endpoint AND class match. A
		// same-endpoint candidate of a different class (e.g. a sql-injection
		// probe) must never vouch for an unrelated finding (e.g. reflected-xss).
		// Classes are canonicalized so a model synonym (idor, sqli, xss) still
		// matches the canonical class the native check emits.
		if a.candidates[i].Endpoint == f.Endpoint && plan.CanonClass(a.candidates[i].Class) == plan.CanonClass(f.Class) {
			c := a.candidates[i] // copy: the stored finding must not alias the candidates slice
			return c.Evidence, &c
		}
	}
	// Only reuse the last http_request evidence if it is for this endpoint;
	// no evidence is better than unrelated evidence. http_request is not a
	// verification, so a finding backed only by it stays unverified.
	if len(a.lastEvidence) > 0 && a.lastEvidence[0].Request.URL == f.Endpoint {
		return a.lastEvidence, nil
	}
	return nil, nil
}

// redactEvidence returns a deep copy of ev with secret-bearing string fields
// masked, for sending to the provider. It never mutates ev or its maps: the
// retained/stored originals stay raw.
func redactEvidence(ev finding.Evidence) finding.Evidence {
	ev.Note = llm.Redact(ev.Note)
	ev.Request.Body = llm.Redact(ev.Request.Body)
	ev.Response.Body = llm.Redact(ev.Response.Body)
	ev.Request.Headers = llm.RedactHeaders(ev.Request.Headers)
	ev.Response.Headers = llm.RedactHeaders(ev.Response.Headers)
	return ev
}

func redactEvidenceSlice(in []finding.Evidence) []finding.Evidence {
	if in == nil {
		return nil
	}
	out := make([]finding.Evidence, len(in))
	for i := range in {
		out[i] = redactEvidence(in[i])
	}
	return out
}

// Header redaction is shared with the history store as llm.RedactHeaders /
// llm.RedactHeaderValue so both the cloud-provider evidence path and the
// durable history rows mask Cookie/Set-Cookie and credential-named headers
// identically.

// redactSurface returns a copy of the recon surface with frontend secret values
// masked; a bare secret (AKIA…, a JWT) has no key context for llm.Redact, so
// the whole value is replaced. Kind is kept so the model can act. A secret
// candidate's SourceURL has its whole query/fragment stripped (a leaked token
// may ride there and the model only needs the asset path); endpoint query
// VALUES are redacted but the param NAMES are kept, because the model needs
// them to pick the param to probe with test_sqli/test_reflected_xss.
func redactSurface(s recon.Surface) recon.Surface {
	var out recon.Surface
	// Copy into fresh slices so the raw surface is never mutated.
	if s.Endpoints != nil {
		out.Endpoints = make([]string, len(s.Endpoints))
		for i, e := range s.Endpoints {
			out.Endpoints[i] = redactEndpointURL(e)
		}
	}
	if s.FrontendSecrets != nil {
		out.FrontendSecrets = make([]recon.SecretCandidate, len(s.FrontendSecrets))
		for i, c := range s.FrontendSecrets {
			c.Value = "[REDACTED]"
			c.SourceURL = stripURLQueryFragment(c.SourceURL)
			out.FrontendSecrets[i] = c
		}
	}
	return out
}

// redactEndpointURL redacts each query parameter's VALUE and drops the fragment
// while preserving the param names, so a token in the query is not sent to the
// provider but the model can still see which params an endpoint takes. If the
// URL cannot be parsed, it falls back to dropping the whole query/fragment.
func redactEndpointURL(e string) string {
	u, err := url.Parse(e)
	if err != nil {
		return stripURLQueryFragment(e)
	}
	u.Fragment = ""
	u.User = nil
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			q[k] = []string{"REDACTED"}
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func isBudget(err error) bool { return errors.Is(err, httpengine.ErrBudget) }

// stripURLQueryFragment drops the query and fragment from a URL, which may
// carry tokens, before it is sent to the provider.
func stripURLQueryFragment(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		return u[:i]
	}
	return u
}
