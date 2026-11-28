package checks

import (
	"net/url"
	"strings"

	"github.com/lamcao/aipentest/internal/httpengine"
)

// Injection location: the active injection checks can probe either a GET query
// parameter (the non-destructive default) or a BODY field submitted with the
// endpoint's real method (the login/auth/search POST case). The GET path is
// non-destructive and runs unconditionally; the BODY path is a non-GET request
// and therefore DESTRUCTIVE-CAPABLE — callers must only reach it when the
// engagement's allow_destructive kill-switch is on (Task 2's master gate) AND an
// approved mutating plan item covers it. Benign canaries only, identical to the
// GET checks; the detector that reads the response is unchanged between the two
// locations.

// isGETLocation reports whether method selects the GET/query injection path.
// An empty method, or GET, is the query path; any other method is the body path.
// (The checks' body variants are only ever handed a non-GET mutating method; the
// public GET wrappers pass "GET".)
func isGETLocation(method string) bool {
	m := strings.ToUpper(strings.TrimSpace(method))
	return m == "" || m == "GET"
}

// injectQuery builds a GET probe that sets fields as the URL's query string
// (preserving whatever non-probe query the base URL already carried, since the
// caller derives fields from u.Query()).
func injectQuery(u *url.URL, fields url.Values) httpengine.Request {
	pu := *u
	pu.RawQuery = fields.Encode()
	return httpengine.Request{Method: "GET", URL: pu.String()}
}

// injectBody builds an application/x-www-form-urlencoded request carrying fields
// as its request body, sent with method against rawURL — the common
// login/search POST body (a single field=<canary>, or an operator variant such
// as field[$ne]=orig). It is the BODY counterpart to injectQuery. Because it is
// a non-GET request it is destructive-capable: callers must only reach it behind
// the allow_destructive gate with an approved mutating plan item.
func injectBody(method, rawURL string, fields url.Values) httpengine.Request {
	return httpengine.Request{
		Method:  method,
		URL:     rawURL,
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		Body:    fields.Encode(),
	}
}

// injectProbe builds one probe request at the chosen location: the query path
// (method empty/GET) via injectQuery, else the body path via injectBody with the
// given mutating method. Letting a check build its request through this one
// helper keeps a single send() closure covering both injection locations, so the
// existing detector runs unchanged on the response.
func injectProbe(u *url.URL, method string, fields url.Values) httpengine.Request {
	if isGETLocation(method) {
		return injectQuery(u, fields)
	}
	return injectBody(method, u.String(), fields)
}
