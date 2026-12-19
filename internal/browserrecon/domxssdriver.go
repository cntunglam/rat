package browserrecon

import (
	"net/url"
	"sort"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/recon"
)

// DOMXSSCheckID is the CheckID carried by a deterministic DOM-XSS plan item so the
// execute-phase surface driver can recognise and run it. The item's Class stays
// "dom-xss" (the scored vulnerability class); the CheckID only routes it to the
// deterministic executor, exactly as the exposure and IDOR sweeps route on their
// own CheckIDs.
const DOMXSSCheckID = "dom-xss-sink"

// domXSSClass is the vulnerability class recorded for a DOM-XSS finding. It must
// equal the agent's domXSSClass constant so a deterministic hit and a
// model-driven hit score identically.
const domXSSClass = "dom-xss"

// DOMXSSTarget is one (page URL, parameter) the DOM-XSS driver will probe: a
// browser renders URL with a marked payload in Param and reports whether it
// executed in a DOM sink.
type DOMXSSTarget struct {
	URL   string
	Param string
}

// domXSSSeed is one fragment sink the driver probes: doc is the document the
// route was discovered on, relative to the base ("/", "/app", "/app?v=2");
// route is the hash route with its query string ("/search?q="); param is the
// parameter inside that query whose value CheckDOMXSS replaces with the
// uniquely-marked payload.
type domXSSSeed struct{ doc, route, param string }

// domXSSSeedKey identifies a fragment sink for dedupe: the document, the route
// path and the probed parameter. Observed parameter VALUES are deliberately not
// part of the identity, so one route seen with many value combinations yields one
// probe per distinct parameter.
type domXSSSeedKey struct{ doc, routePath, param string }

// maxDOMXSSTargets caps how many probe targets DOMXSSTargets returns. Each target
// is auto-approvable and costs one execute-phase browser render, so an app with
// many parameterised hash routes must not turn the DOM-XSS sweep into an
// unbounded render loop. Targets are built in a deterministic order (the known
// seed first, then discovered routes in surface order), so the cap keeps the same
// set from run to run.
const maxDOMXSSTargets = 32

// domXSSFragmentSeeds are well-known hash-routed single-page-app routes that read
// a parameter from the URL FRAGMENT and render it into the DOM — the classic
// client-side DOM-XSS sink (e.g. OWASP Juice Shop's #/search?q=). They are probed
// on every base alongside whatever the crawlers discovered: the check is an oracle
// (the unique marker either executes or it does not), so a seed pointing at a
// NON-vulnerable route simply yields no hit and can never produce a false
// positive, at the cost of one render per base.
var domXSSFragmentSeeds = []domXSSSeed{
	{"/", "/search?q=", "q"},
}

// DOMXSSTargets returns the DOM-XSS probe targets for the given in-scope base
// URLs: the well-known domXSSFragmentSeeds plus the client-side hash routes the
// crawlers discovered (discovered — endpoint strings such as
// "/app#/search?q=cat", or absolute URLs, each carrying a query parameter inside
// the fragment), deduped and capped at maxDOMXSSTargets.
//
// Each seed's document is resolved against the base with url.ResolveReference, so
// a route discovered under a sub-path ("/app#/lookup?term=cat") probes
// "http://host/app#/lookup?term=" — the document the sink lives on. The probed
// parameter's value is left empty; CheckDOMXSS replaces it with the
// uniquely-marked payload at probe time, keeping the route's other parameter
// names so the router still sees the shape it expects. A base that does not parse
// as a URL is skipped, and duplicate (URL, parameter) targets are deduped — the
// same page can carry several probed parameters, so the pair, not the URL alone,
// identifies a target.
//
// NOTE: routes are paired with EVERY base, not only the one they were discovered
// on, because discovered endpoints carry no host binding today (they are relative
// path strings). Pairing a route with its own base needs host-bound endpoints;
// until then a multi-host in-scope engagement probes each route on each host,
// which costs renders but cannot produce a false positive: the probe is an oracle
// and the caller scope-checks every target.
func DOMXSSTargets(bases []string, discovered ...string) []DOMXSSTarget {
	seeds := append(append([]domXSSSeed{}, domXSSFragmentSeeds...), discoveredFragmentSeeds(discovered)...)
	var out []DOMXSSTarget
	seen := map[DOMXSSTarget]bool{}
	for _, b := range bases {
		base := strings.TrimRight(strings.TrimSpace(b), "/")
		if base == "" {
			continue
		}
		baseURL, err := url.Parse(base)
		if err != nil {
			continue
		}
		for _, s := range seeds {
			if len(out) >= maxDOMXSSTargets {
				return out
			}
			u, err := s.resolve(baseURL)
			if err != nil {
				continue
			}
			tgt := DOMXSSTarget{URL: u, Param: s.param}
			if seen[tgt] {
				continue
			}
			seen[tgt] = true
			out = append(out, tgt)
		}
	}
	return out
}

// resolve returns the seed's probe URL against base: the document the route was
// found on, with the hash route appended. An empty document means the base root.
func (s domXSSSeed) resolve(base *url.URL) (string, error) {
	doc := s.doc
	if doc == "" {
		doc = "/"
	}
	ref, err := url.Parse(doc + "#" + s.route)
	if err != nil {
		return "", err
	}
	return base.ResolveReference(ref).String(), nil
}

// discoveredFragmentSeeds reduces crawler output to the fragment sinks a DOM-XSS
// probe can drive. Only strings carrying a fragment that is a client-side hash
// route (recon.IsHashRoute) WITH at least one query parameter qualify — a route
// with no parameter has no injection point, and a plain server path
// ("/api/users?id=1") is not a fragment sink. The part before the '#' is kept as
// the seed's document, so a route discovered under a sub-path is probed there.
// Seeds are deduped on (document, route path, parameter); the probe query keeps
// every observed parameter NAME with an empty value. The order is deterministic
// (input order, parameter names sorted).
func discoveredFragmentSeeds(items []string) []domXSSSeed {
	var out []domXSSSeed
	seen := map[domXSSSeedKey]bool{}
	for _, item := range items {
		doc, fragment, ok := strings.Cut(strings.TrimSpace(item), "#")
		if !ok || !recon.IsHashRoute(fragment) {
			continue
		}
		routePath, rawQuery, _ := strings.Cut(fragment, "?")
		vals, err := url.ParseQuery(rawQuery)
		if err != nil {
			continue
		}
		params := make([]string, 0, len(vals))
		for p := range vals {
			if strings.TrimSpace(p) != "" {
				params = append(params, p)
			}
		}
		sort.Strings(params)
		if len(params) == 0 {
			continue
		}
		probe := make(url.Values, len(params))
		for _, p := range params {
			probe[p] = []string{""}
		}
		route := routePath + "?" + probe.Encode()
		for _, p := range params {
			key := domXSSSeedKey{doc: doc, routePath: routePath, param: p}
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, domXSSSeed{doc: doc, route: route, param: p})
		}
	}
	return out
}

// DOMXSSFinding builds the finding for a confirmed deterministic DOM-XSS hit,
// mirroring the agent's native recordDOMXSSFinding: class "dom-xss", high
// severity, native-verified (the browser observed the unique marker execute in a
// sink) and Active (produced by executing an approved plan item). ev is the
// browser-captured observation returned by CheckDOMXSS.
func DOMXSSFinding(target, param string, ev finding.Evidence) finding.Finding {
	return finding.Finding{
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
}
