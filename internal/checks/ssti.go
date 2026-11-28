package checks

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
)

// CheckSSTI probes the query parameter param of rawURL for server-side template
// injection with two non-destructive, GET-only probes. Two random integer
// factors a and b are chosen so their product a*b has at least five digits (so
// it is unlikely to occur naturally in a page), and two canaries are injected
// into param: ${a*b} and {{a*b}} (covering the two most common template
// delimiter families).
//
// A finding is returned only on a clear arithmetic-evaluation signal
// (conservative by design): for either canary, the computed product must appear
// in that probe's response AND be absent from the baseline response AND the
// literal expression text (the injected ${a*b}/{{a*b}} string) must be absent
// from that probe's response. The last condition means a server that merely
// reflects the payload back — the digits are present only as part of the echoed
// literal — is never flagged; the engine has to have multiplied the factors.
// Either delimiter firing counts.
//
// The returned Finding's zero value (Class=="") means no hit. A non-nil error is
// an engine/transport failure only; an auth failure on the baseline or a probe
// is treated as no signal, not an error.
func CheckSSTI(ctx context.Context, eng *httpengine.Engine, rawURL, param string) (finding.Finding, error) {
	return checkSSTIAt(ctx, eng, rawURL, param, "GET")
}

// CheckSSTIBody probes a BODY form field (field) of rawURL for server-side
// template injection, submitting the canary as an application/x-www-form-
// urlencoded body with the given method (the login/search POST case). It runs
// the exact same arithmetic-evaluation detector as CheckSSTI; only the injection
// location differs. Because it issues a non-GET request it is destructive-capable
// and must only be called behind the allow_destructive gate with an approved
// mutating plan item.
func CheckSSTIBody(ctx context.Context, eng *httpengine.Engine, rawURL, field, method string) (finding.Finding, error) {
	return checkSSTIAt(ctx, eng, rawURL, field, method)
}

// checkSSTIAt is the shared SSTI core. method selects the injection location:
// GET (empty/"GET") injects param into the query string; any other method
// injects it into a urlencoded body (see inject.go). The detector below is
// identical for both.
func checkSSTIAt(ctx context.Context, eng *httpengine.Engine, rawURL, param, method string) (finding.Finding, error) {
	if param == "" {
		return finding.Finding{}, errors.New("CheckSSTI requires a non-empty param")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return finding.Finding{}, fmt.Errorf("parse %q: %w", rawURL, err)
	}
	a, b, err := sstiFactors()
	if err != nil {
		return finding.Finding{}, err
	}
	product := strconv.Itoa(a * b)
	inner := strconv.Itoa(a) + "*" + strconv.Itoa(b)

	// send issues one probe at the configured location (query param or body
	// field). ok=false signals an auth failure (no signal), distinct from an
	// engine/transport error.
	send := func(value string) (finding.Evidence, bool, error) {
		var fields url.Values
		if isGETLocation(method) {
			fields = u.Query()
			fields.Set(param, value)
		} else {
			fields = url.Values{param: {value}}
		}
		ev, err := eng.DoAnonymous(ctx, injectProbe(u, method, fields))
		if err != nil {
			if errors.Is(err, httpengine.ErrAuthFailed) {
				return ev, false, nil
			}
			return ev, false, fmt.Errorf("probe %s on %s: %w", param, rawURL, err)
		}
		return ev, true, nil
	}

	base, ok, err := send(u.Query().Get(param))
	if err != nil {
		return finding.Finding{}, err
	}
	if !ok {
		return finding.Finding{}, nil // baseline auth failure: no signal
	}
	// If the product already appears in the baseline, an evaluated product cannot
	// be attributed to the injection — bail out conservatively.
	if strings.Contains(base.Response.Body, product) {
		return finding.Finding{}, nil
	}

	for _, payload := range []string{"${" + inner + "}", "{{" + inner + "}}"} {
		ev, ok, err := send(payload)
		if err != nil {
			return finding.Finding{}, err
		}
		if !ok {
			continue // auth failure on this probe: no signal
		}
		body := ev.Response.Body
		// Hit: the product appears (the engine multiplied the factors) AND the
		// literal expression is NOT reflected (so a plain echo of the payload,
		// whose digits are only part of the literal, is not mistaken for a hit).
		if strings.Contains(body, product) && !strings.Contains(body, payload) {
			ev.Note = appendNote(ev.Note, fmt.Sprintf(
				"the template expression %s was evaluated server-side to its product %s (absent from the baseline; the literal expression was not reflected)",
				payload, product))
			return sstiFinding(rawURL, param, ev), nil
		}
	}
	return finding.Finding{}, nil
}

// sstiFactors returns two random integers in [100,999]; their product is always
// at least five digits (minimum 100*100 = 10000), so it is unlikely to appear
// naturally in a page yet small enough to be exact in any template engine.
func sstiFactors() (int, int, error) {
	a, err := sstiRandInt(100, 999)
	if err != nil {
		return 0, 0, err
	}
	b, err := sstiRandInt(100, 999)
	if err != nil {
		return 0, 0, err
	}
	return a, b, nil
}

func sstiRandInt(min, max int) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return 0, fmt.Errorf("generate SSTI factor: %w", err)
	}
	return int(n.Int64()) + min, nil
}

func sstiFinding(rawURL, param string, ev finding.Evidence) finding.Finding {
	return finding.Finding{
		Title:       fmt.Sprintf("Server-side template injection in parameter %q", param),
		Class:       "ssti",
		Severity:    "high",
		Endpoint:    rawURL,
		Consequence: fmt.Sprintf("Input in the %q parameter is evaluated as a server-side template expression, so an attacker can execute template code — typically escalating to arbitrary code execution and full server compromise.", param),
		Remediation: "Never render user input as part of a template. Use a sandboxed or logic-less template engine, pass untrusted values only as data bindings (never into the template source), and validate input.",
		Evidence:    []finding.Evidence{ev},
		Unverified:  false,
	}
}
