package checks

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/llm"
)

// CheckNoSQLi probes the query parameter param of rawURL for NoSQL
// (operator-injection) vulnerabilities with a single non-destructive, GET-only
// probe family. It rewrites the query so the parameter is sent as a Mongo-style
// operator object — param[$ne]=<orig> — which a backend that parses bracketed
// query keys (Express/qs, PHP, …) decodes into {param: {$ne: orig}}. For a
// query filter built directly from that object, $ne inverts the match ("not
// equal to orig"), bypassing the filter and returning a different result set.
// No JSON request body is used, so nothing is mutated.
//
// Detection is a stable boolean differential, reusing CheckSQLi's comparison
// machinery (sqli.go): the baseline (param=orig) must be a stable 2xx (two
// fetches equal), and the operator probe must yield a response whose BODY
// differs from the baseline and is itself stable (two fetches equal). Bodies are
// compared after (a) un-reflecting the injected keys (any raw/HTML/URL/
// JSON-escaped copy of "param[$ne]" or of the control key "param[__rat_ctl]"
// is rewritten back to "param", so an echo of an injected key in the page never
// registers) and (b) whitespace collapsing.
//
// An inert CONTROL probe brackets the differential: the query is rewritten
// exactly as for the operator probe — original parameter deleted — but with the
// non-operator key param[__rat_ctl]=<orig>, which no query engine gives operator
// semantics. The control must be body-equivalent to the baseline; otherwise the
// whole family is inconclusive and yields no finding. This is what separates
// "$ne interpreted" from "parameter renamed/absent": a backend that does not
// parse bracketed keys (Django/Flask/Go/Java/Spring — most of the web) sees the
// control AND the $ne probe as the parameter being missing, and a search or
// listing endpoint legitimately returns a different stable body for a missing
// filter param. Without the control, that param-removal differential reads as a
// verified operator bypass — a false High on a healthy app. The control costs
// one extra request per probe point.
// Conservative by design:
//   - The probe response must itself be 2xx: a non-2xx body (throttling like
//     429/5xx, or a framework rejecting the operator shape with a stable 400/500
//     error page) is NOT a hit even when its body differs from the baseline, so a
//     framework error page is never scored as a bypassed filter.
//   - A STATUS-ONLY change (e.g. 200 -> 204 with an unchanged body) is NOT a hit:
//     the normalized bodies must differ.
//   - The probe body must differ from BOTH the baseline and the inert control
//     body: a response equal to the control is the param-absent shape, not
//     operator parsing.
//   - A noisy endpoint (baseline unequal across repeats, or the probe response
//     not reproducible) yields no finding.
//   - The baseline is re-fetched after the probes: if it no longer equals the
//     original baseline the content shifted mid-run and the differential is not
//     attributable to the injected operator.
//
// The returned Finding's zero value (Class=="") means no hit. A non-nil error is
// an engine/transport failure only; an auth failure on the baseline or a probe
// is treated as no signal, not an error.
func CheckNoSQLi(ctx context.Context, eng *httpengine.Engine, rawURL, param string) (finding.Finding, error) {
	return checkNoSQLiAt(ctx, eng, rawURL, param, "GET")
}

// CheckNoSQLiBody probes a BODY form field (field) of rawURL for NoSQL
// (operator-injection) vulnerabilities, submitting the baseline (field=orig) and
// the operator variant (field[$ne]=orig) as an application/x-www-form-urlencoded
// body with the given method — the login/auth POST case where this bug is most
// dangerous. A urlencoded body preserves the bracketed operator key exactly as a
// bracketed query key does, so the same backends decode it into {field:{$ne:
// orig}}. It runs the exact same stable-differential detector as CheckNoSQLi;
// only the injection location differs. Because it issues a non-GET request it is
// destructive-capable and must only be called behind the allow_destructive gate
// with an approved mutating plan item.
func CheckNoSQLiBody(ctx context.Context, eng *httpengine.Engine, rawURL, field, method string) (finding.Finding, error) {
	return checkNoSQLiAt(ctx, eng, rawURL, field, method)
}

// checkNoSQLiAt is the shared NoSQLi core. method selects the injection
// location: GET (empty/"GET") injects into the query string; any other method
// injects into a urlencoded body (see inject.go). The detector below is
// identical for both.
func checkNoSQLiAt(ctx context.Context, eng *httpengine.Engine, rawURL, param, method string) (finding.Finding, error) {
	if param == "" {
		return finding.Finding{}, errors.New("CheckNoSQLi requires a non-empty param")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return finding.Finding{}, fmt.Errorf("parse %q: %w", rawURL, err)
	}
	orig := u.Query().Get(param)
	opKey := param + "[$ne]"
	// ctlKey is the inert control key: the same bracketed shape as opKey, and the
	// original parameter is deleted for it exactly as for the operator probe, but
	// __rat_ctl is not a query operator on any engine. Comparing the control
	// against the baseline attributes a $ne differential to operator parsing
	// instead of to the parameter being renamed/absent (see CheckNoSQLi's doc).
	ctlKey := param + "[__rat_ctl]"

	// send issues one probe with the given values at the configured location
	// (query string or urlencoded body). ok=false signals an auth failure (no
	// signal), distinct from an engine/transport error.
	send := func(q url.Values) (finding.Evidence, bool, error) {
		ev, err := eng.DoAnonymous(ctx, injectProbe(u, method, q))
		if err != nil {
			if errors.Is(err, httpengine.ErrAuthFailed) {
				return ev, false, nil
			}
			return ev, false, fmt.Errorf("probe %s on %s: %w", param, rawURL, err)
		}
		return ev, true, nil
	}
	// On the BODY path a single clean field is injected (no other URL query
	// params are copied into the POST body), matching checkSQLiAt/checkSSTIAt; the
	// GET path preserves the URL's existing query so the endpoint still resolves.
	baseQuery := func() url.Values {
		if !isGETLocation(method) {
			return url.Values{param: {orig}}
		}
		q := u.Query()
		q.Set(param, orig)
		return q
	}
	// opQuery replaces the plain param with its $ne operator form. q.Encode()
	// percent-escapes the brackets and $ on the wire; a vulnerable backend decodes
	// them back into a nested operator object.
	opQuery := func() url.Values {
		if !isGETLocation(method) {
			return url.Values{opKey: {orig}}
		}
		q := u.Query()
		q.Del(param)
		q.Set(opKey, orig)
		return q
	}
	// ctlQuery mirrors opQuery with the inert control key: identical shape,
	// original parameter deleted, same value — only the key differs.
	ctlQuery := func() url.Values {
		if !isGETLocation(method) {
			return url.Values{ctlKey: {orig}}
		}
		q := u.Query()
		q.Del(param)
		q.Set(ctlKey, orig)
		return q
	}

	// norm un-reflects the injected keys (replacing every encoded copy of
	// "param[$ne]" or "param[__rat_ctl]" with "param") then whitespace-collapses,
	// applied identically to baseline, control and probe so an echo of an injected
	// key does not register as a change.
	norm := func(ev finding.Evidence) string {
		return normalizeProbeBody(normalizeProbeBody(ev.Response.Body, opKey, param), ctlKey, param)
	}
	same := func(a, b finding.Evidence) bool {
		return a.Response.Status == b.Response.Status && norm(a) == norm(b)
	}

	base, ok, err := send(baseQuery())
	if err != nil {
		return finding.Finding{}, err
	}
	if !ok {
		// The BODY (login/auth) surface silently bails here when the endpoint is
		// auth-gated, so make it VISIBLE to the operator: a clean run must not be
		// misread as "the login injection surface was tested and is safe". The GET
		// query path stays silent (its baseline is not the stated login surface).
		if !isGETLocation(method) {
			log.Printf("WARNING: body injection: %s is auth-gated (401/403/login-redirect); could not establish a baseline — injection NOT tested", llm.RedactURL(rawURL))
		}
		return finding.Finding{}, nil // baseline auth failure: no signal
	}
	// The baseline must be 2xx so an error page is never read as a differential.
	if base.Response.Status < 200 || base.Response.Status >= 300 {
		return finding.Finding{}, nil
	}
	base2, ok, err := send(baseQuery())
	if err != nil {
		return finding.Finding{}, err
	}
	if !ok || !same(base, base2) {
		return finding.Finding{}, nil // unstable baseline: noisy endpoint
	}

	// Control: the inert bracketed key must be body-equivalent to the baseline. A
	// backend that ignores bracketed keys sees the control exactly as it sees the
	// $ne probe — the parameter renamed/absent — so when the control differs from
	// the baseline, any $ne differential could be pure param removal and the whole
	// family is inconclusive (no finding). An auth failure on the control is no
	// signal, like everywhere else in this detector.
	ctl, ok, err := send(ctlQuery())
	if err != nil {
		return finding.Finding{}, err
	}
	if !ok || !same(ctl, base) {
		return finding.Finding{}, nil // bracketed-key family inconclusive
	}

	probe, ok, err := send(opQuery())
	if err != nil {
		return finding.Finding{}, err
	}
	if !ok {
		return finding.Finding{}, nil // probe auth failure: no signal
	}
	// The probe must itself be 2xx. A non-2xx response (throttling like
	// 429/502/503/504, or a framework rejecting the operator shape with a stable
	// 400/500 error page) differs from the 2xx baseline body yet is NOT a bypassed
	// filter — scoring an error page as a hit would be a false positive.
	if probe.Response.Status < 200 || probe.Response.Status >= 300 {
		return finding.Finding{}, nil
	}
	// The differential must be a BODY change vs BOTH the baseline and the inert
	// control: a status-only change is not a hit, and a body equal to the control
	// is the param-absent shape, not operator parsing.
	if norm(probe) == norm(base) || norm(probe) == norm(ctl) {
		return finding.Finding{}, nil
	}
	probe2, ok, err := send(opQuery())
	if err != nil {
		return finding.Finding{}, err
	}
	if !ok || !same(probe, probe2) {
		return finding.Finding{}, nil // operator response not reproducible
	}
	// Bracket: the baseline must be unchanged after the operator probes.
	base3, ok, err := send(baseQuery())
	if err != nil {
		return finding.Finding{}, err
	}
	if !ok || !same(base, base3) {
		return finding.Finding{}, nil // baseline shifted mid-run: differential not attributable
	}

	base.Note = appendNote(base.Note, "baseline request with the original parameter value")
	probe.Note = appendNote(probe.Note, fmt.Sprintf(
		"sending %s as a $ne operator object bypassed the filter: the response body differs materially from the baseline AND from the inert control-key probe %s[__rat_ctl] with the same value (reproduced on a repeat request; baseline re-fetched afterwards and unchanged)",
		param, param))
	return nosqliFinding(rawURL, param, base, probe), nil
}

func nosqliFinding(rawURL, param string, ev ...finding.Evidence) finding.Finding {
	return finding.Finding{
		Title:       fmt.Sprintf("NoSQL (operator) injection in parameter %q", param),
		Class:       "nosql-injection",
		Severity:    "high",
		Endpoint:    rawURL,
		Consequence: fmt.Sprintf("Input in the %q parameter is interpreted as a NoSQL query operator, so an attacker can inject operators (e.g. $ne, $gt) to bypass filters, read other users' records and potentially bypass authentication.", param),
		Remediation: "Reject query/body keys that start with \"$\" or contain \".\", and never build a query object directly from request parameters; cast each value to the expected scalar type and use a schema/validator before querying.",
		Evidence:    ev,
		Unverified:  false,
	}
}
