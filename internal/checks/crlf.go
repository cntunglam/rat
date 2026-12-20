package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
)

// crlfHeaderName is the marker header the CRLF check tries to inject. A hit
// requires this header (matched case-insensitively — Go canonicalizes the
// response header to X-Aipentest-Crlf) to appear in the probe response carrying
// the per-run nonce, and to be absent from the baseline.
const crlfHeaderName = "X-Aipentest-CRLF"

// CheckCRLF probes the query parameter param of rawURL for CRLF injection /
// HTTP response splitting with a single non-destructive, GET-only probe. It
// appends a CRLF sequence and a unique marker header
// ("\r\nX-Aipentest-CRLF: <nonce>") to the parameter's current value; url.Values
// encoding percent-escapes the CR/LF on the wire, and a vulnerable server that
// decodes the value and writes it into the response without stripping CR/LF
// splits the injected line off into a real response header.
//
// A hit is returned only on a clear header-split signal (conservative by
// design): the response HEADERS must contain X-Aipentest-CRLF whose value equals
// the nonce AND that header must be ABSENT from the baseline response. A
// reflection of the payload into the response BODY, or into another header's
// VALUE, is NOT a hit — only an actual new response header counts.
//
// The returned Finding's zero value (Class=="") means no hit. A non-nil error is
// an engine/transport failure, or an auth failure on the baseline probe returned
// wrapped as httpengine.ErrAuthFailed so the tool dispatch layer can decide to
// retry as a configured account; an auth failure on the payload probe is treated
// as no signal, not an error.
//
// accountID selects the acting identity for every probe: empty sends them all
// anonymously (eng.DoAnonymous — byte-identical to the historical anonymous-only
// behavior); a non-empty id sends them all as that configured account (eng.Do).
// The oracle never picks a fallback identity and never retries across identities.
//
// GET-only by design (no body/mutating variant, unlike SSTI/SQLi/NoSQLi): CRLF
// is a RESPONSE-HEADER-context bug. The payload must reach a reflected location
// the server copies into a response header (classically a redirect/Set-Cookie
// built from a query parameter), and the signal is a split response header —
// which a urlencoded form BODY field does not exercise. So there is nothing to
// gain from a mutating body probe here; the GET query-parameter form is the check.
func CheckCRLF(ctx context.Context, eng *httpengine.Engine, rawURL, param, accountID string) (finding.Finding, error) {
	if param == "" {
		return finding.Finding{}, errors.New("CheckCRLF requires a non-empty param")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return finding.Finding{}, fmt.Errorf("parse %q: %w", rawURL, err)
	}
	nonce, err := crlfNonce()
	if err != nil {
		return finding.Finding{}, err
	}

	// send issues one GET probe. ok=false signals an auth failure (no signal),
	// distinct from an engine/transport error.
	send := func(value string) (finding.Evidence, bool, error) {
		q := u.Query()
		q.Set(param, value)
		pu := *u
		pu.RawQuery = q.Encode()
		ev, err := injectDo(ctx, eng, accountID, httpengine.Request{Method: "GET", URL: pu.String()})
		if err != nil {
			if errors.Is(err, httpengine.ErrAuthFailed) {
				return ev, false, nil
			}
			return ev, false, fmt.Errorf("probe %s on %s: %w", param, rawURL, err)
		}
		return ev, true, nil
	}

	orig := u.Query().Get(param)
	base, ok, err := send(orig)
	if err != nil {
		return finding.Finding{}, err
	}
	if !ok {
		// Surface the baseline auth failure (wrapped) so the tool dispatch layer
		// can retry the probe as a configured account; dispatch degrades a
		// residual auth failure back to "no signal".
		return finding.Finding{}, fmt.Errorf("baseline fetch of %s failed authentication: %w", rawURL, httpengine.ErrAuthFailed)
	}
	// If the marker header already appears in the baseline, an injected header
	// cannot be attributed to this probe — bail out conservatively.
	if _, present := headerValue(base.Response.Headers, crlfHeaderName); present {
		return finding.Finding{}, nil
	}

	// The real CR/LF control characters are percent-encoded by q.Encode() on the
	// wire; a vulnerable server decodes them and splits the trailing line into a
	// new response header.
	payload := orig + "\r\n" + crlfHeaderName + ": " + nonce
	ev, ok, err := send(payload)
	if err != nil {
		return finding.Finding{}, err
	}
	if !ok {
		return finding.Finding{}, nil // probe auth failure: no signal
	}
	// Hit: the marker header is present in the probe response with the nonce value
	// (and was absent from the baseline, checked above). A body echo or a
	// reflection into another header's value never sets this header.
	if v, present := headerValue(ev.Response.Headers, crlfHeaderName); present && v == nonce {
		ev.Note = appendNote(ev.Note, fmt.Sprintf(
			"the %q parameter injected a CRLF sequence that split off a new response header %s: %s (absent from the baseline)",
			param, crlfHeaderName, nonce))
		f := crlfFinding(rawURL, param, ev)
		noteAccountIdentity(&f, accountID)
		return f, nil
	}
	return finding.Finding{}, nil
}

// crlfNonce returns a unique 64-bit hex marker. The randomness makes the marker
// value unlikely to collide with anything already present in the baseline.
func crlfNonce() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate CRLF nonce: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func crlfFinding(rawURL, param string, ev finding.Evidence) finding.Finding {
	return finding.Finding{
		Title:       fmt.Sprintf("CRLF injection / HTTP response splitting in parameter %q", param),
		Class:       "crlf",
		Severity:    "medium",
		Endpoint:    rawURL,
		Consequence: fmt.Sprintf("Input in the %q parameter is written into the HTTP response without stripping CR/LF, so an attacker can inject arbitrary response headers — enabling response splitting, header injection, cache poisoning, session fixation (via a forged Set-Cookie) and reflected content attacks.", param),
		Remediation: "Strip or reject CR (\\r) and LF (\\n) in any user input that is placed into response headers (redirect targets, cookies, custom headers). Prefer a framework header API that rejects control characters, and never build headers by string concatenation of untrusted input.",
		Evidence:    []finding.Evidence{ev},
		Unverified:  false,
	}
}
