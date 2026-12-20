package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/url"
	"regexp"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/llm"
)

// sqlErrorSignatures are database error texts that indicate a query was broken
// by injected input. Kept in one place; all are specific enough that ordinary
// prose does not match.
var sqlErrorSignatures = []*regexp.Regexp{
	regexp.MustCompile(`(?i)you have an error in your sql syntax`),
	regexp.MustCompile(`SQLSTATE\[?[0-9A-Za-z]`),
	regexp.MustCompile(`\bORA-[0-9]{5}\b`),
	regexp.MustCompile(`(?i)\bpsql:`),
	regexp.MustCompile(`(?i)mysql_fetch_\w+`),
	regexp.MustCompile(`(?i)unterminated quoted string`),
	regexp.MustCompile(`(?i)sqlite3\.OperationalError`),
	regexp.MustCompile(`(?i)unclosed quotation mark`),
	regexp.MustCompile(`(?i)quoted string not properly terminated`),
	regexp.MustCompile(`(?i)pg_query\(\)|PG::SyntaxError|org\.postgresql\.util\.PSQLException`),
	regexp.MustCompile(`(?i)System\.Data\.SqlClient\.SqlException`),
	regexp.MustCompile(`(?i)SQLite(3)?::\w*Exception|near ".*": syntax error`),
}

func sqlErrorSignature(body string) string {
	for _, re := range sqlErrorSignatures {
		if m := re.FindString(body); m != "" {
			return m
		}
	}
	return ""
}

// CheckSQLi probes the query parameter param of rawURL for SQL injection using
// a baseline fetch plus two non-destructive, GET-only probe families:
// error-based (a lone quote) and boolean-based (AND-true / AND-false
// conditions). Time-based and numeric-context injection are not covered.
//
// A finding is returned only on a clear signal (conservative by design):
//   - Error-based: the quote probe's body contains a known SQL error signature
//     that the baseline body does not.
//   - Boolean-based: the baseline is stable (two fetches equal); the TRUE
//     probe equals the baseline (same status, same body) while the FALSE probe
//     differs from both (status or body) and is itself stable (two fetches
//     equal). Bodies are compared after (a) un-reflecting the probe value (any
//     raw/HTML/URL/JSON-escaped copy of the probe value is replaced by the
//     original value, so input echoes do not register) and (b) whitespace
//     collapsing. Any residual per-request noise (timestamps, nonces) makes
//     the baseline or true probe unequal, so noisy endpoints yield no finding.
//     The baseline must be 2xx so error pages are never read as a differential.
//     A FALSE probe answered with 429/502/503/504 is treated as throttling, not
//     a signal, and the baseline is re-fetched after the probes: if it no
//     longer equals the original baseline the content shifted mid-run and the
//     differential is not attributable to the injected condition.
//
// accountID selects the acting identity for every probe: empty sends them all
// anonymously (eng.DoAnonymous — byte-identical to the historical anonymous-only
// behavior); a non-empty id sends them all as that configured account (eng.Do).
// The oracle never picks a fallback identity and never retries across
// identities: the 401-retry with the primary account lives in the tool dispatch
// layer (internal/agent), which is the only place that knows the accounts.
//
// Engine errors (ErrBlocked, ErrBudget, transport) are returned to the caller.
// An auth failure (401/403/login redirect) on the baseline is returned wrapped
// as httpengine.ErrAuthFailed; on a probe it is treated as no signal.
func CheckSQLi(ctx context.Context, eng *httpengine.Engine, rawURL, param, accountID string) (*finding.Finding, error) {
	return checkSQLiAt(ctx, eng, rawURL, param, "GET", accountID)
}

// CheckSQLiBody probes a BODY form field (field) of rawURL for SQL injection,
// submitting the probes as an application/x-www-form-urlencoded body with the
// given method — the login/auth POST case. It runs the exact same error-based
// and boolean-based detector as CheckSQLi; only the injection location differs.
// accountID selects the acting identity exactly as in CheckSQLi. Because it
// issues a non-GET request it is destructive-capable and must only be called
// behind the allow_destructive gate with an approved mutating plan item.
func CheckSQLiBody(ctx context.Context, eng *httpengine.Engine, rawURL, field, method, accountID string) (*finding.Finding, error) {
	return checkSQLiAt(ctx, eng, rawURL, field, method, accountID)
}

// checkSQLiAt is the shared SQLi core. method selects the injection location:
// GET (empty/"GET") injects param into the query string; any other method
// injects it into a urlencoded body (see inject.go). accountID selects the
// acting identity (see CheckSQLi). The detector below is identical for both.
func checkSQLiAt(ctx context.Context, eng *httpengine.Engine, rawURL, param, method, accountID string) (*finding.Finding, error) {
	if param == "" {
		return nil, errors.New("CheckSQLi requires a non-empty param")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", rawURL, err)
	}
	orig := u.Query().Get(param)

	// send returns (evidence, ok, err); ok=false means an auth failure that is
	// not an engine error (no signal). It injects at the configured location
	// (query param or urlencoded body field).
	send := func(value string) (finding.Evidence, bool, error) {
		var fields url.Values
		if isGETLocation(method) {
			fields = u.Query()
			fields.Set(param, value)
		} else {
			fields = url.Values{param: {value}}
		}
		ev, err := injectDo(ctx, eng, accountID, injectProbe(u, method, fields))
		if err != nil {
			if errors.Is(err, httpengine.ErrAuthFailed) {
				return ev, false, nil
			}
			return ev, false, fmt.Errorf("probe %s=%q on %s: %w", param, value, rawURL, err)
		}
		return ev, true, nil
	}

	base, ok, err := send(orig)
	if err != nil {
		return nil, err
	}
	if !ok {
		// The BODY (login/auth) surface silently bails here when the endpoint is
		// auth-gated, so make it VISIBLE to the operator: a clean run must not be
		// misread as "the login injection surface was tested and is safe". The GET
		// query path stays silent (its baseline is not the stated login surface).
		if !isGETLocation(method) {
			log.Printf("WARNING: body injection: %s is auth-gated (401/403/login-redirect); could not establish a baseline — injection NOT tested", llm.RedactURL(rawURL))
		}
		return nil, fmt.Errorf("baseline fetch of %s failed authentication: %w", rawURL, httpengine.ErrAuthFailed)
	}

	// Error-based.
	quoteVal := orig + "'"
	qev, ok, err := send(quoteVal)
	if err != nil {
		return nil, err
	}
	if ok {
		if sig := sqlErrorSignature(qev.Response.Body); sig != "" && sqlErrorSignature(base.Response.Body) == "" {
			base.Note = appendNote(base.Note, "baseline request with the original parameter value")
			qev.Note = appendNote(qev.Note, fmt.Sprintf("appending a single quote produced a SQL error (%q) absent from the baseline", sig))
			f := sqliFinding(rawURL, param, "error-based", base, qev)
			noteAccountIdentity(f, accountID)
			return f, nil
		}
	}

	// Boolean-based.
	if base.Response.Status < 200 || base.Response.Status >= 300 {
		return nil, nil
	}
	trueVal := orig + "' AND '1'='1"
	falseVal := orig + "' AND '1'='2"
	norm := func(ev finding.Evidence, probe string) string {
		return normalizeProbeBody(ev.Response.Body, probe, orig)
	}
	same := func(a finding.Evidence, pa string, b finding.Evidence, pb string) bool {
		return a.Response.Status == b.Response.Status && norm(a, pa) == norm(b, pb)
	}

	base2, ok, err := send(orig)
	if err != nil {
		return nil, err
	}
	if !ok || !same(base, orig, base2, orig) {
		return nil, nil // unstable baseline: noisy endpoint
	}
	tev, ok, err := send(trueVal)
	if err != nil {
		return nil, err
	}
	if !ok || !same(base, orig, tev, trueVal) {
		return nil, nil
	}
	fev, ok, err := send(falseVal)
	if err != nil {
		return nil, err
	}
	if !ok || same(base, orig, fev, falseVal) {
		return nil, nil
	}
	switch fev.Response.Status {
	case 429, 502, 503, 504:
		return nil, nil // throttling / upstream failure, not a boolean signal
	}
	fev2, ok, err := send(falseVal)
	if err != nil {
		return nil, err
	}
	if !ok || !same(fev, falseVal, fev2, falseVal) {
		return nil, nil // false response not reproducible
	}
	// Bracket: the baseline must be unchanged after the false probes.
	base3, ok, err := send(orig)
	if err != nil {
		return nil, err
	}
	if !ok || !same(base, orig, base3, orig) {
		return nil, nil // baseline shifted mid-run: differential not attributable
	}
	base.Note = appendNote(base.Note, "baseline request with the original parameter value")
	tev.Note = appendNote(tev.Note, "AND-true condition: response equivalent to the baseline")
	fev.Note = appendNote(fev.Note, "AND-false condition: response differs materially from the baseline (reproduced on a repeat request; baseline re-fetched afterwards and unchanged)")
	f := sqliFinding(rawURL, param, "boolean-based", base, tev, fev)
	noteAccountIdentity(f, accountID)
	return f, nil
}

// normalizeProbeBody un-reflects the probe value (replacing every raw, HTML-,
// URL- and JSON-escaped copy of it with the original value) then collapses
// whitespace.
func normalizeProbeBody(body, probe, orig string) string {
	if probe != orig {
		jsonEsc := func(s string) string {
			b, _ := json.Marshal(s)
			return strings.Trim(string(b), `"`)
		}
		for _, enc := range []func(string) string{
			func(s string) string { return s },
			html.EscapeString,
			url.QueryEscape,
			url.PathEscape,
			jsonEsc,
		} {
			body = strings.ReplaceAll(body, enc(probe), enc(orig))
		}
	}
	return normalize(body)
}

func sqliFinding(rawURL, param, kind string, ev ...finding.Evidence) *finding.Finding {
	return &finding.Finding{
		Title:       fmt.Sprintf("SQL injection (%s) in parameter %q", kind, param),
		Class:       "sql-injection",
		Severity:    "high",
		Endpoint:    rawURL,
		Consequence: fmt.Sprintf("Input in the %q parameter is interpreted as SQL, so an attacker can alter the query to read or modify database contents and potentially bypass authentication.", param),
		Remediation: "Use parameterized queries / prepared statements for all database access, never concatenate user input into SQL, and avoid returning database error details to clients.",
		Evidence:    ev,
	}
}

// appendNote appends add to an existing note (e.g. an engine redirect note)
// without overwriting it.
func appendNote(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "; " + add
}

// injectDo sends one injection probe under the acting identity: anonymously when
// accountID is empty (the byte-identical historical path), or as the named
// configured account. Identity choice and the 401-retry with the primary
// account are tool-dispatch decisions; an oracle only ever sends under the one
// identity it was handed.
func injectDo(ctx context.Context, eng *httpengine.Engine, accountID string, req httpengine.Request) (finding.Evidence, error) {
	if accountID == "" {
		return eng.DoAnonymous(ctx, req)
	}
	return eng.Do(ctx, accountID, req)
}

// noteAccountIdentity annotates every evidence note of f with the acting
// identity (`probe sent as account "a"`) when accountID is set, so a finding
// from an authenticated probe records who acted. Only the annotation names the
// identity; the captured request/response bytes stay raw. Anonymous probes are
// not annotated.
func noteAccountIdentity(f *finding.Finding, accountID string) {
	if f == nil || accountID == "" {
		return
	}
	for i := range f.Evidence {
		f.Evidence[i].Note = appendNote(f.Evidence[i].Note, fmt.Sprintf("probe sent as account %q", accountID))
	}
}
