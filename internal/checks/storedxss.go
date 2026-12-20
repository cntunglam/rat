package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
)

// StoredXSSClass is the vulnerability class of the stored-XSS oracle. It is a
// MUTATING, switch-gated class (see internal/plan): the proof SUBMITS a payload
// the target persists, so it is never swept up by `approve --all-safe` and never
// auto-approved by the model gate — it runs only behind allow_destructive with an
// explicitly approved item.
const StoredXSSClass = "stored-xss"

// maxStoredXSSSinks caps the sink candidates re-fetched after the submit. Each
// sink costs one GET per identity, so the oracle stays bounded on a surface with
// many endpoints.
const maxStoredXSSSinks = 6

// storedXSSMarkerGlobal is the window property the DOM half of the stored-XSS
// payload assigns when it executes in a browser. It MUST equal browserrecon's
// fixed DOM-XSS marker global (domXSSMarkerGlobal is unexported, so the literal
// is repeated here): the optional browser confirmation renders the sink and reads
// exactly this property, so a payload writing anywhere else could never be
// observed.
const storedXSSMarkerGlobal = "__AIPENTEST_DOMXSS__"

// StoredXSSForm is the captured form the payload is submitted through.
type StoredXSSForm struct {
	// Action is the form's submit endpoint. A relative action is resolved
	// against PageURL; when Action is empty the form posts back to PageURL.
	Action string
	// Method is the submit method; empty defaults to POST. GET is refused: a GET
	// form persists nothing, so any marker seen later would be a reflection, not
	// stored content.
	Method string
	// Fields are the form's current field values as captured (hidden inputs such
	// as an anti-CSRF token included). Field's value is replaced by the payload;
	// every other value is submitted unchanged so the target accepts the form,
	// and none of them ever reaches the finding's evidence.
	Fields map[string]string
	// Field names the field that carries the payload. Empty selects the first
	// plausible field of Fields (see StoredXSSField).
	Field string
	// PageURL is the page the form was rendered from: the base a relative Action
	// resolves against and the first sink candidate re-fetched afterwards (a
	// comment/feedback form typically sits on the list it posts to).
	PageURL string
}

// StoredXSSInput is one stored-XSS attempt: the form to submit through, the
// identities to act as, the surface to mine for further sinks, and the optional
// browser confirmation.
type StoredXSSInput struct {
	Form StoredXSSForm
	// Account is the identity that SUBMITS the payload; empty submits it
	// anonymously (eng.DoAnonymous).
	Account string
	// Accounts are the identities the sinks are re-fetched as. The sinks are
	// always re-fetched anonymously as well: a stored payload may render for
	// every visitor, or only for the account that reads it.
	Accounts []string
	// Surface lists the discovered endpoints; those on the submit host whose path
	// shares the submit endpoint's directory prefix become extra sink candidates.
	Surface []string
	// ConfirmDOM optionally renders a PROVEN sink in a browser and reports whether
	// the stored marker executed in a DOM sink, upgrading the finding's evidence.
	// nil (no browser available) keeps the HTTP-only proof; it is best-effort and
	// can never turn a miss into a hit.
	ConfirmDOM func(ctx context.Context, sinkURL, field, marker string) (finding.Evidence, bool)
}

// CheckStoredXSS proves stored (persistent) XSS end to end: it submits the
// uniquely-marked element payload through a captured form/POST endpoint, then
// re-fetches the sink candidates — the submit endpoint's own path as a GET, the
// page the form was rendered from, and the discovered surface endpoints sharing
// the submit endpoint's path prefix — anonymously AND as each configured
// account.
//
// The proof is the marker's START TAG in a re-fetched HTML response, via the same
// HTML tokenization the reflected-XSS oracle uses (hasMarkerStartTag): the stored
// value became a real element, which no escaped or attribute-context reflection
// can do. Only an ACCEPTED submission (a 2xx/3xx) is graded, the marker is a
// fresh 64-bit random name that cannot pre-exist in the target, and the marker is
// never looked for in the submit response itself — so a merely reflected payload
// is not reported as stored. When ConfirmDOM observes the stored marker executing
// in a browser sink, that observation is appended as extra evidence.
//
// DESTRUCTIVE-CAPABLE: the payload is written to the target's storage, so this
// oracle must only be called behind the engagement's allow_destructive
// kill-switch AND an approved mutating stored-xss plan item (the tool dispatch
// enforces both; the class is switch-gated in internal/plan, so it is never
// auto-approved).
//
// Engine errors are returned to the caller, except on a sink re-fetch, where an
// out-of-scope or auth-gated sink is skipped (that identity simply cannot see
// it). An auth failure on the submit is returned wrapped as
// httpengine.ErrAuthFailed so the tool dispatch can retry as the primary account.
func CheckStoredXSS(ctx context.Context, eng *httpengine.Engine, in StoredXSSInput) (*finding.Finding, error) {
	pageURL := strings.TrimSpace(in.Form.PageURL)
	action := strings.TrimSpace(in.Form.Action)
	if action == "" {
		action = pageURL
	}
	if action == "" {
		return nil, errors.New("CheckStoredXSS requires a form action (or the page URL to resolve it against)")
	}
	action = resolveStoredXSSAction(action, pageURL)
	method := strings.ToUpper(strings.TrimSpace(in.Form.Method))
	if method == "" {
		method = "POST"
	}
	if method == "GET" {
		return nil, errors.New("CheckStoredXSS requires a non-GET submit method: a GET form stores nothing")
	}
	field := strings.TrimSpace(in.Form.Field)
	if field == "" {
		names := make([]string, 0, len(in.Form.Fields))
		for name := range in.Form.Fields {
			names = append(names, name)
		}
		field = StoredXSSField(names)
	}
	if field == "" {
		// No field could carry the payload (an empty form, or nothing but
		// token/password/file fields): nothing to submit, and no claim to make.
		return nil, nil
	}

	marker, err := storedXSSMarker()
	if err != nil {
		return nil, err
	}
	payload := storedXSSPayload(marker)
	fields := url.Values{}
	for name, v := range in.Form.Fields {
		fields.Set(name, v)
	}
	fields.Set(field, payload)

	submitEv, err := injectDo(ctx, eng, in.Account, injectBody(method, action, fields))
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return nil, fmt.Errorf("stored-xss submit to %s failed authentication: %w", action, err)
		}
		return nil, err
	}
	// The submission must be ACCEPTED: a rejected form stored nothing, so a marker
	// seen later could not be attributed to it. A 3xx is the normal
	// post/redirect/get success shape.
	if s := submitEv.Response.Status; s < 200 || s >= 400 {
		return nil, nil
	}
	// The captured submit carries the form's live values (an anti-CSRF token,
	// possibly a credential) in its body and cookies; the proof is that the target
	// accepted the submission, so those never reach the evidence.
	secrets := storedXSSSecrets(in.Form.Fields, field)
	submitEv = scrubStoredXSSEvidence(submitEv, secrets, true)
	submitEv.Note = appendNote(submitEv.Note, fmt.Sprintf(
		"the uniquely-marked payload %q was submitted in the %q field of a %s to %s (%s) and accepted with %d",
		payload, field, method, action, submittedAs(in.Account), submitEv.Response.Status))

	for _, sink := range storedXSSSinks(action, pageURL, in.Surface) {
		for _, acct := range storedXSSIdentities(in.Accounts) {
			sinkEv, err := injectDo(ctx, eng, acct, httpengine.Request{Method: "GET", URL: sink})
			if err != nil {
				// A sink this engagement may not read (out of scope, auth-gated) is
				// simply not a sink; anything else (transport, budget) is an error.
				if errors.Is(err, httpengine.ErrBlocked) || errors.Is(err, httpengine.ErrAuthFailed) {
					continue
				}
				return nil, err
			}
			if !htmlish(sinkEv.Response.Headers) || !hasMarkerStartTag(sinkEv.Response.Body, marker) {
				continue
			}
			sinkEv = scrubStoredXSSEvidence(sinkEv, secrets, false)
			sinkEv.Note = appendNote(sinkEv.Note, fmt.Sprintf(
				"sink re-fetched %s: HTML tokenization shows the value stored through %s became a real <%s> start tag (un-escaped element context)",
				fetchedAs(acct), action, marker))
			evs := []finding.Evidence{submitEv, sinkEv}
			if in.ConfirmDOM != nil {
				if domEv, executed := in.ConfirmDOM(ctx, sink, field, marker); executed {
					evs = append(evs, domEv)
				}
			}
			return storedXSSFinding(action, sink, field, evs...), nil
		}
	}
	return nil, nil
}

// StoredXSSField returns the field that carries the stored-XSS payload from a
// form's field NAMES: the first plausible one in sorted order, or "" when the
// form has none. Sorting makes the choice deterministic, so a discover-phase
// proposal and the later execute-phase run agree on the field. Exported so
// cmd/rat proposes only forms the oracle could actually submit through.
func StoredXSSField(names []string) string {
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	for _, n := range sorted {
		if plausibleStoredXSSField(n) {
			return n
		}
	}
	return ""
}

// storedXSSFieldSkip matches field names that must never carry the payload: a
// credential (the payload would break the authentication it is submitted with) or
// a file upload (a urlencoded body cannot carry one). Anti-CSRF token fields are
// excluded by name via isCSRFTokenName (shared with the CSRF check): mangling a
// token proves nothing because the target rejects the submission.
var storedXSSFieldSkip = regexp.MustCompile(`(?i)pass|pwd|secret|file|upload|attachment`)

// plausibleStoredXSSField reports whether a field name can carry the payload.
func plausibleStoredXSSField(name string) bool {
	n := strings.TrimSpace(name)
	return n != "" && !isCSRFTokenName(n) && !storedXSSFieldSkip.MatchString(n)
}

// storedXSSPayload builds the uniquely-marked element payload: it breaks out of a
// quoted attribute or text context (">), opens an element whose NAME is the
// marker — so hasMarkerStartTag proves the stored value became a real element —
// and carries an inert <img onerror> that only assigns the DOM marker global, so
// a browser render of the sink can prove EXECUTION as well. It performs no other
// action: no navigation, no exfiltration, no mutation beyond the stored value.
func storedXSSPayload(marker string) string {
	return `"><` + marker + `><img src=x onerror="window.` + storedXSSMarkerGlobal + `='` + marker + `'">`
}

// storedXSSMarker returns a unique marker element name: the same "xss"+64-bit-hex
// shape the reflected-XSS oracle uses, so it cannot occur in a page by chance and
// is inert as an HTML tag name.
func storedXSSMarker() (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("generate stored-xss marker: %w", err)
	}
	return "xss" + hex.EncodeToString(rnd[:]), nil
}

// resolveStoredXSSAction resolves a (possibly relative) form action against the
// page the form was rendered from, mirroring the browser's own resolution.
func resolveStoredXSSAction(action, pageURL string) string {
	if pageURL == "" {
		return action
	}
	base, err := url.Parse(pageURL)
	if err != nil {
		return action
	}
	ref, err := url.Parse(action)
	if err != nil {
		return action
	}
	return base.ResolveReference(ref).String()
}

// storedXSSSinks returns the sink candidates to re-fetch after the submit, in
// probe order: the submit endpoint itself as a GET (the list/JSON view that
// usually renders what was just stored), the page the form was rendered from (a
// comment/feedback form typically sits on the list it posts to), then every
// discovered surface endpoint on the same host whose path shares the submit
// endpoint's directory prefix. Duplicates are dropped and the list is capped at
// maxStoredXSSSinks.
func storedXSSSinks(action, pageURL string, surface []string) []string {
	base, err := url.Parse(action)
	if err != nil || base.Host == "" {
		return nil
	}
	dir := path.Dir(base.Path)
	prefix := strings.TrimSuffix(dir, "/") + "/"

	var out []string
	seen := map[string]bool{}
	add := func(raw string) bool {
		raw = strings.TrimSpace(raw)
		if raw == "" || len(out) >= maxStoredXSSSinks {
			return false
		}
		u, err := base.Parse(raw)
		if err != nil || u.Host != base.Host || u.Scheme != base.Scheme {
			return false
		}
		if seen[u.String()] {
			return false
		}
		seen[u.String()] = true
		out = append(out, u.String())
		return true
	}
	add(action)
	add(pageURL)
	for _, ep := range surface {
		if len(out) >= maxStoredXSSSinks {
			break
		}
		u, err := base.Parse(strings.TrimSpace(ep))
		if err != nil || u.Host != base.Host {
			continue
		}
		if u.Path != dir && !strings.HasPrefix(u.Path, prefix) {
			continue
		}
		add(ep)
	}
	return out
}

// storedXSSIdentities returns the identities the sinks are re-fetched as:
// anonymous first (a stored payload that renders for every visitor is the widest
// impact), then each configured account once, deduped.
func storedXSSIdentities(accounts []string) []string {
	out := []string{""}
	seen := map[string]bool{"": true}
	for _, a := range accounts {
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

// storedXSSSecrets returns the submitted values that must never appear in the
// finding's evidence: every captured form value except the payload field (which
// holds only our own marker payload).
func storedXSSSecrets(fields map[string]string, payloadField string) []string {
	var out []string
	for name, v := range fields {
		if v == "" || name == payloadField {
			continue
		}
		out = append(out, v, url.QueryEscape(v), url.PathEscape(v))
	}
	sort.Strings(out)
	return out
}

// scrubStoredXSSEvidence removes cookie material and the submitted form values
// from one capture. dropBody also empties the request body and truncates the
// response body: for the SUBMIT the proof is that the target accepted it, while a
// SINK's body is the proof itself and stays intact.
func scrubStoredXSSEvidence(ev finding.Evidence, secrets []string, dropBody bool) finding.Evidence {
	redact := func(s string) string {
		for _, sec := range secrets {
			s = strings.ReplaceAll(s, sec, "[REDACTED]")
		}
		return s
	}
	reqHeaders := map[string]string{}
	for k, v := range ev.Request.Headers {
		if strings.EqualFold(k, "Cookie") {
			continue
		}
		reqHeaders[k] = redact(v)
	}
	ev.Request.Headers = reqHeaders
	if dropBody {
		ev.Request.Body = ""
	} else {
		ev.Request.Body = redact(ev.Request.Body)
	}
	respHeaders := map[string]string{}
	for k, v := range ev.Response.Headers {
		if strings.EqualFold(k, "Set-Cookie") {
			continue
		}
		respHeaders[k] = redact(v)
	}
	ev.Response.Headers = respHeaders
	body := redact(ev.Response.Body)
	if dropBody && len(body) > 500 {
		body = body[:500] + "...[truncated]"
	}
	ev.Response.Body = body
	return ev
}

// submittedAs and fetchedAs name an acting identity in an evidence note without
// ever naming a credential.
func submittedAs(accountID string) string {
	if accountID == "" {
		return "anonymously"
	}
	return fmt.Sprintf("as account %q", accountID)
}

func fetchedAs(accountID string) string { return submittedAs(accountID) }

// storedXSSFinding builds the stored-XSS finding. Its endpoint is the SINK URL
// where the stored payload rendered — the page a victim would visit — and the
// submit endpoint is named in the title and consequence.
func storedXSSFinding(action, sink, field string, ev ...finding.Evidence) *finding.Finding {
	return &finding.Finding{
		Title:       fmt.Sprintf("Stored XSS submitted through %s and rendered at %s", action, sink),
		Class:       StoredXSSClass,
		Severity:    "high",
		Endpoint:    sink,
		Consequence: fmt.Sprintf("The %q field of a submission to %s is persisted and later rendered into an HTML page at %s without escaping, so an attacker can store a payload that runs script in the browser of every visitor of that page — session theft, account takeover and actions forged as the victim.", field, action, sink),
		Remediation: "Contextually HTML-encode all stored user-supplied values on output (or use an auto-escaping template engine), validate and sanitize input server-side, and enforce a restrictive Content-Security-Policy.",
		Evidence:    ev,
	}
}
