package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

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
// a baseline fetch plus three non-destructive, GET-only probe families:
// error-based (a lone quote), boolean-based (AND-true / AND-false conditions in
// a quoted string context AND in an unquoted numeric context) and UNION-based (a
// column-count ramp carrying a unique run marker). Time-based injection is a
// separate, destructive-capable oracle: see CheckSQLiTime.
//
// A finding is returned only on a clear signal (conservative by design):
//   - Error-based: the quote probe's body contains a known SQL error signature
//     that the baseline body does not.
//   - Boolean-based: the baseline is stable (two fetches equal); the TRUE
//     probe equals the baseline (same status, same body) while the FALSE probe
//     differs from both (status or body) and is itself stable (two fetches
//     equal). The numeric family additionally requires an arithmetic control
//     (orig+0 equivalent to the baseline) before its differential counts, which
//     is what proves the value is interpreted as a number rather than passed
//     through as text. Any residual per-request noise (timestamps, nonces) makes
//     the baseline or true probe unequal, so noisy endpoints yield no finding.
//     The baseline must be 2xx so error pages are never read as a differential.
//     A FALSE probe answered with 429/502/503/504 is treated as throttling, not
//     a signal, and the baseline is re-fetched after the probes: if it no
//     longer equals the original baseline the content shifted mid-run and the
//     differential is not attributable to the injected condition.
//   - UNION-based: a UNION SELECT payload's unique run marker appears in a
//     response body from which every reflected copy of the probe was removed and
//     in which no residual UNION SELECT text remains.
//
// Bodies are compared after (a) un-reflecting the probe value (any
// raw/HTML/URL/JSON-escaped copy of the probe value is replaced by the
// original value, so input echoes do not register) and (b) whitespace
// collapsing.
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

	// Boolean-based: two payload families run through the SAME stability oracle.
	if base.Response.Status < 200 || base.Response.Status >= 300 {
		return nil, nil
	}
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

	// runBooleanFamily runs one AND-true/AND-false payload family through that
	// oracle. It returns the proven finding; otherwise next reports whether the
	// NEXT family may still be trusted (true) or whether the endpoint itself is
	// unusable — an auth failure, throttling, a non-reproducible differential or a
	// mid-run content shift — and no further probe of it can prove anything.
	runBooleanFamily := func(fam booleanFamily) (*finding.Finding, bool, error) {
		// The arithmetic control (numeric family only) must be equivalent to the
		// baseline: without it an AND-condition differential on a value the query
		// treats as TEXT (a search engine returning fewer results for "…AND 1=2")
		// would be misread as SQL.
		var control []finding.Evidence
		if fam.control != "" {
			cev, ok, err := send(fam.control)
			if err != nil {
				return nil, false, err
			}
			if !ok {
				return nil, false, nil
			}
			if !same(base, orig, cev, fam.control) {
				return nil, true, nil // not interpreted as a number: this family cannot apply
			}
			cev.Note = appendNote(cev.Note, fmt.Sprintf(
				"arithmetic control %q: response equivalent to the baseline, so the parameter value is interpreted as a number by the query",
				fam.control))
			control = append(control, cev)
		}
		tev, ok, err := send(fam.trueVal)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			return nil, false, nil
		}
		if !same(base, orig, tev, fam.trueVal) {
			return nil, true, nil
		}
		fev, ok, err := send(fam.falseVal)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			return nil, false, nil
		}
		if same(base, orig, fev, fam.falseVal) {
			return nil, true, nil
		}
		switch fev.Response.Status {
		case 429, 502, 503, 504:
			return nil, false, nil // throttling / upstream failure, not a boolean signal
		}
		fev2, ok, err := send(fam.falseVal)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			return nil, false, nil
		}
		if !same(fev, fam.falseVal, fev2, fam.falseVal) {
			return nil, false, nil // false response not reproducible
		}
		// Bracket: the baseline must be unchanged after the false probes.
		base3, ok, err := send(orig)
		if err != nil {
			return nil, false, err
		}
		if !ok || !same(base, orig, base3, orig) {
			return nil, false, nil // baseline shifted mid-run: differential not attributable
		}
		baseEv := base // a copy: the note belongs to this finding, not to later families
		baseEv.Note = appendNote(baseEv.Note, "baseline request with the original parameter value")
		tev.Note = appendNote(tev.Note, fam.trueLabel+": response equivalent to the baseline")
		fev.Note = appendNote(fev.Note, fam.falseLabel+": response differs materially from the baseline (reproduced on a repeat request; baseline re-fetched afterwards and unchanged)")
		evs := append([]finding.Evidence{baseEv}, control...)
		evs = append(evs, tev, fev)
		f := sqliFinding(rawURL, param, fam.kind, evs...)
		noteAccountIdentity(f, accountID)
		return f, false, nil
	}

	// A numeric original value probes the unquoted numeric context first (the
	// likely one); otherwise the numeric family is the fallback for an
	// inconclusive string family.
	families := []booleanFamily{stringBooleanFamily(orig), numericBooleanFamily(orig)}
	if isNumericLiteral(orig) {
		families = []booleanFamily{numericBooleanFamily(orig), stringBooleanFamily(orig)}
	}
	for _, fam := range families {
		f, next, err := runBooleanFamily(fam)
		if err != nil {
			return nil, err
		}
		if f != nil {
			return f, nil
		}
		if !next {
			return nil, nil
		}
	}

	// UNION-based: a column-count ramp (1..maxUnionColumns) carrying a unique run
	// marker in its first selected column. Proof is the marker appearing in a
	// response body from which every reflected copy of the probe was removed, so
	// an endpoint that echoes the payload back — in any of the raw/HTML/URL/JSON
	// encodings normalizeProbeBody covers — never counts.
	marker, err := sqliUnionMarker()
	if err != nil {
		return nil, err
	}
	if strings.Contains(normalize(base.Response.Body), marker) {
		return nil, nil // impossible for a random marker; guards against echo-everything oracles
	}
	// The quoted shape closes a string context; the bare shape injects into an
	// unquoted (numeric) one. A numeric original value tries the bare shape first.
	shapes := []string{orig + "'", orig}
	if isNumericLiteral(orig) {
		shapes = []string{orig, orig + "'"}
	}
	for columns := 1; columns <= maxUnionColumns; columns++ {
		cols := make([]string, columns)
		cols[0] = "'" + marker + "'"
		for i := 1; i < columns; i++ {
			cols[i] = "NULL"
		}
		selectList := strings.Join(cols, ",")
		for _, shape := range shapes {
			payload := shape + " UNION SELECT " + selectList + " -- "
			ev, ok, err := send(payload)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, nil
			}
			body := normalizeProbeBody(ev.Response.Body, payload, orig)
			// The marker must survive the un-reflection AND no payload text may: a
			// server that echoes the probe in a form normalizeProbeBody does not
			// cover (re-spaced, differently escaped) still shows the injected
			// "UNION SELECT" text, which a rendered result row never contains.
			if !strings.Contains(body, marker) || unionSelectRe.MatchString(body) {
				continue
			}
			baseEv := base
			baseEv.Note = appendNote(baseEv.Note, "baseline request with the original parameter value")
			ev.Note = appendNote(ev.Note, fmt.Sprintf(
				"a UNION SELECT with %d column(s) injected into %q returned the unique run marker %q in the response body; "+
					"the marker is not a reflection of the probe (every raw, HTML-, URL- and JSON-escaped copy of the payload was removed before the match, and no residual UNION SELECT text remains)",
				columns, param, marker))
			f := sqliFinding(rawURL, param, "union-based", baseEv, ev)
			noteAccountIdentity(f, accountID)
			return f, nil
		}
	}
	return nil, nil
}

// booleanFamily is one AND-true/AND-false payload pair, plus the optional
// arithmetic control that must hold before its differential counts. The
// stability oracle that runs a family (runBooleanFamily) is shared and identical
// for every family; only the payloads, the finding's injection kind and the
// evidence labels differ.
type booleanFamily struct {
	kind       string // the finding's injection kind
	control    string // arithmetic control payload ("" = none required)
	trueVal    string
	falseVal   string
	trueLabel  string // evidence label of the TRUE probe
	falseLabel string // evidence label of the FALSE probe
}

// stringBooleanFamily is the quoted-string-context boolean family: it closes an
// open string literal and flips an AND condition inside the query.
func stringBooleanFamily(orig string) booleanFamily {
	return booleanFamily{
		kind:       "boolean-based",
		trueVal:    orig + "' AND '1'='1",
		falseVal:   orig + "' AND '1'='2",
		trueLabel:  "AND-true condition",
		falseLabel: "AND-false condition",
	}
}

// numericBooleanFamily is the unquoted numeric-context boolean family: AND
// conditions appended to a bare value. Its arithmetic control (orig+0) must be
// equivalent to the baseline, which is what proves the parameter is interpreted
// as a number — so a text search that merely returns different results for
// "…AND 1=2" is never read as SQL.
func numericBooleanFamily(orig string) booleanFamily {
	return booleanFamily{
		kind:       "numeric boolean-based",
		control:    orig + "+0",
		trueVal:    orig + " AND 1=1",
		falseVal:   orig + " AND 1=2",
		trueLabel:  "AND-true condition (unquoted numeric context)",
		falseLabel: "AND-false condition (unquoted numeric context)",
	}
}

// numericLiteralRe matches a plain numeric literal (optional sign, digits, an
// optional fraction and exponent): the value shape that makes an unquoted
// numeric SQL context the likely one. It deliberately does not accept the
// "NaN"/"Inf" spellings strconv.ParseFloat would.
var numericLiteralRe = regexp.MustCompile(`^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?$`)

// isNumericLiteral reports whether s is a plain numeric literal.
func isNumericLiteral(s string) bool {
	return numericLiteralRe.MatchString(strings.TrimSpace(s))
}

// maxUnionColumns caps the UNION-based family's column-count ramp. Each column
// count costs one probe per context shape (quoted, bare), so the family is
// bounded at 2*maxUnionColumns probes and stops at the first marker hit.
const maxUnionColumns = 8

// unionSelectRe matches residual injected payload text. A body that still shows
// "UNION SELECT" after un-reflection is echoing the probe in a form
// normalizeProbeBody does not cover, not rendering a result row.
var unionSelectRe = regexp.MustCompile(`(?i)union\s+select`)

// sqliUnionMarker returns a unique run marker for the UNION-based family: a
// fixed prefix plus 64 bits of hex, so it cannot occur in a page by chance and
// is inert inside a SQL string literal.
func sqliUnionMarker() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate SQLi union marker: %w", err)
	}
	return "ratunion" + hex.EncodeToString(b), nil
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

// SQLiTimeClass is the vulnerability class of the time-based SQLi oracle. It is
// a MUTATING, switch-gated class (see internal/plan): a time-based probe
// deliberately stalls a database worker for the configured delay, so it is never
// swept up by `approve --all-safe` and never auto-approved by the model gate —
// it runs only behind allow_destructive with an explicitly approved item.
const SQLiTimeClass = "sql-injection-time"

// TimeSQLiOptions configures CheckSQLiTime.
type TimeSQLiOptions struct {
	// Delay is the pause each probe asks the database for (MSSQL WAITFOR DELAY,
	// PostgreSQL pg_sleep, MySQL SLEEP).
	Delay time.Duration
	// Margin is how much LONGER than Delay a probe must take to be attributed to
	// the injected pause, so an endpoint's own latency never reads as the delay.
	// Tests lower it to keep the oracle's wall-clock cost small; the shipped
	// default (2s) is the documented threshold.
	Margin time.Duration
}

// DefaultTimeSQLiOptions returns the shipped defaults: a 5s requested pause and
// a 2s margin, so a probe must take at least 7s to count as a signal.
func DefaultTimeSQLiOptions() TimeSQLiOptions {
	return TimeSQLiOptions{Delay: 5 * time.Second, Margin: 2 * time.Second}
}

// threshold is the elapsed time a probe must reach to be attributed to the
// injected pause.
func (o TimeSQLiOptions) threshold() time.Duration { return o.Delay + o.Margin }

// seconds is the requested delay expressed in seconds for the payload text
// ("5", "0.3"), the form SLEEP()/pg_sleep() take.
func (o TimeSQLiOptions) seconds() string {
	return strconv.FormatFloat(o.Delay.Seconds(), 'f', -1, 64)
}

// waitforDelay formats the requested pause as an MSSQL WAITFOR DELAY literal
// (hh:mm:ss), rounding up to a whole second — that form takes no sub-second
// value, and rounding up only ever makes the measured pause longer.
func waitforDelay(d time.Duration) string {
	secs := int64(d / time.Second)
	if d%time.Second != 0 {
		secs++
	}
	return fmt.Sprintf("%02d:%02d:%02d", secs/3600, (secs%3600)/60, secs%60)
}

// timeSQLiPayload is one database-pause probe: the dialect named in the finding
// evidence and the payload injected at the parameter.
type timeSQLiPayload struct {
	dialect string
	value   string
}

// timeSQLiPayloads returns the pause probes in run order. Each dialect appears
// in two shapes — one that closes a quoted string context and one for an
// unquoted numeric context — and the shapes fitting the original value come
// first, so at most six probes (plus one reproduction of a hit) are sent.
func timeSQLiPayloads(orig string, opts TimeSQLiOptions) []timeSQLiPayload {
	secs := opts.seconds()
	delay := waitforDelay(opts.Delay)
	quoted := []timeSQLiPayload{
		{"MySQL/MariaDB SLEEP", orig + "' AND SLEEP(" + secs + ")-- "},
		{"PostgreSQL pg_sleep", orig + "'; SELECT pg_sleep(" + secs + ")-- "},
		{"MSSQL WAITFOR DELAY", orig + "'; WAITFOR DELAY '" + delay + "'-- "},
	}
	bare := []timeSQLiPayload{
		{"MySQL/MariaDB SLEEP", orig + " AND SLEEP(" + secs + ")-- "},
		{"PostgreSQL pg_sleep", orig + "; SELECT pg_sleep(" + secs + ")-- "},
		{"MSSQL WAITFOR DELAY", orig + "; WAITFOR DELAY '" + delay + "'-- "},
	}
	if isNumericLiteral(orig) {
		return append(append([]timeSQLiPayload{}, bare...), quoted...)
	}
	return append(append([]timeSQLiPayload{}, quoted...), bare...)
}

// CheckSQLiTime probes the parameter param of rawURL for SQL injection with
// database-pause payloads (MSSQL WAITFOR DELAY, PostgreSQL pg_sleep, MySQL
// SLEEP) and proves it from RESPONSE TIME alone — the blind-injection case where
// no error and no content differential is observable. It injects at the same
// locations as CheckSQLi: an empty/GET method injects the query parameter, any
// other method a urlencoded body field. accountID selects the acting identity
// exactly as in CheckSQLi.
//
// DESTRUCTIVE-CAPABLE: every probe deliberately holds a database worker for the
// configured delay, so this oracle must only be called behind the engagement's
// allow_destructive kill-switch AND an approved mutating sql-injection-time plan
// item (the tool dispatch enforces both; the class is switch-gated in
// internal/plan, so it is never auto-approved).
//
// The oracle is conservative by design:
//   - TWO timing baselines of the original value are measured first, and BOTH
//     must stay below the threshold — an endpoint whose own latency reaches it
//     (slow or jittery) yields no finding, whatever the probes do.
//   - A probe counts only when it takes at least Delay+Margin.
//   - The pause must REPRODUCE: the same payload is sent once more and must
//     reach the threshold again.
//
// Engine errors are returned to the caller; an auth failure on a baseline is
// returned wrapped as httpengine.ErrAuthFailed (so the tool dispatch can retry
// as the primary account), and on a later probe it is treated as no signal.
func CheckSQLiTime(ctx context.Context, eng *httpengine.Engine, rawURL, param, method, accountID string, opts TimeSQLiOptions) (*finding.Finding, error) {
	if param == "" {
		return nil, errors.New("CheckSQLiTime requires a non-empty param")
	}
	if opts.Delay <= 0 {
		return nil, errors.New("CheckSQLiTime requires a positive delay")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", rawURL, err)
	}
	orig := u.Query().Get(param)
	threshold := opts.threshold()

	// send issues one probe at the configured location and measures its
	// round-trip time. ok=false is an auth failure (no signal), distinct from an
	// engine/transport error.
	send := func(value string) (finding.Evidence, time.Duration, bool, error) {
		var fields url.Values
		if isGETLocation(method) {
			fields = u.Query()
			fields.Set(param, value)
		} else {
			fields = url.Values{param: {value}}
		}
		start := time.Now()
		ev, err := injectDo(ctx, eng, accountID, injectProbe(u, method, fields))
		elapsed := time.Since(start)
		if err != nil {
			if errors.Is(err, httpengine.ErrAuthFailed) {
				return ev, elapsed, false, nil
			}
			return ev, elapsed, false, fmt.Errorf("time probe %s=%q on %s: %w", param, value, rawURL, err)
		}
		return ev, elapsed, true, nil
	}

	b1, d1, ok, err := send(orig)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("baseline timing probe of %s failed authentication: %w", rawURL, httpengine.ErrAuthFailed)
	}
	b2, d2, ok, err := send(orig)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	if d1 >= threshold || d2 >= threshold {
		// The endpoint's own latency reaches the threshold, so a slow probe could
		// not be attributed to the injected pause.
		return nil, nil
	}
	round := func(d time.Duration) time.Duration { return d.Round(time.Millisecond) }
	b1.Note = appendNote(b1.Note, fmt.Sprintf("timing baseline 1 of the original parameter value: %s", round(d1)))
	b2.Note = appendNote(b2.Note, fmt.Sprintf("timing baseline 2 of the original parameter value: %s", round(d2)))

	for _, p := range timeSQLiPayloads(orig, opts) {
		ev, d, ok, err := send(p.value)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, nil
		}
		if d < threshold {
			continue
		}
		// Reproduce once: a single slow response proves nothing.
		ev2, dRepro, ok, err := send(p.value)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, nil
		}
		if dRepro < threshold {
			continue
		}
		proof := fmt.Sprintf("%s pause probe %q took %s, over the %s threshold (configured delay %s + margin %s), against timing baselines of %s and %s",
			p.dialect, p.value, round(d), round(threshold), round(opts.Delay), round(opts.Margin), round(d1), round(d2))
		ev.Note = appendNote(ev.Note, proof)
		ev2.Note = appendNote(ev2.Note, proof+"; reproduced on a repeat request ("+round(dRepro).String()+")")
		f := sqliTimeFinding(rawURL, param, p.dialect, b1, b2, ev, ev2)
		noteAccountIdentity(f, accountID)
		return f, nil
	}
	return nil, nil
}

// sqliTimeFinding builds the time-based SQLi finding. The measured latencies
// live in the evidence notes; the captured request/response bytes stay raw.
func sqliTimeFinding(rawURL, param, dialect string, ev ...finding.Evidence) *finding.Finding {
	return &finding.Finding{
		Title:       fmt.Sprintf("SQL injection (time-based) in parameter %q", param),
		Class:       SQLiTimeClass,
		Severity:    "high",
		Endpoint:    rawURL,
		Consequence: fmt.Sprintf("Input in the %q parameter is interpreted as SQL, so an attacker can make the database pause at will (proven with a %s payload) — the blind-injection primitive for extracting data one bit at a time, and for stalling or exhausting the database's workers.", param, dialect),
		Remediation: "Use parameterized queries / prepared statements for all database access, never concatenate user input into SQL, and validate the parameter's expected type.",
		Evidence:    ev,
	}
}
