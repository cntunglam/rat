package netscan

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
)

// takeoverSig matches a dangling-CNAME subdomain takeover for one provider: the
// CNAME must point at the provider's domain AND the served page must carry the
// provider's "this resource is unclaimed" signature. Both are required — a live,
// claimed site whose CNAME matches but whose body does not is not a takeover.
type takeoverSig struct {
	provider   string
	cnameMatch *regexp.Regexp
	bodyMatch  *regexp.Regexp
}

// takeoverSigs is the starter signature table. cnameMatch regexps are
// case-insensitive; both anchor on the provider's canonical domain. The set is
// deliberately conservative: each bodyMatch is the exact banner a provider
// serves for an unregistered resource.
var takeoverSigs = []takeoverSig{
	{
		// Matches every common S3 endpoint form: legacy global
		// (bucket.s3.amazonaws.com), regional (bucket.s3.<region>.amazonaws.com),
		// website (bucket.s3-website-<region>.amazonaws.com and the dotted
		// variant), and dualstack. Anchored on a leading ".s3" and a trailing
		// ".amazonaws.com$" so a lookalike like evil-s3.amazonaws.com.attacker.com
		// does not match.
		provider:   "S3",
		cnameMatch: regexp.MustCompile(`(?i)\.s3[a-z0-9.-]*\.amazonaws\.com\.?$`),
		bodyMatch:  regexp.MustCompile(`NoSuchBucket`),
	},
	{
		provider:   "GitHub Pages",
		cnameMatch: regexp.MustCompile(`(?i)\.github\.io\.?$`),
		bodyMatch:  regexp.MustCompile(`There isn't a GitHub Pages site here`),
	},
	{
		provider:   "Heroku",
		cnameMatch: regexp.MustCompile(`(?i)(\.herokudns\.com|\.herokuapp\.com)\.?$`),
		bodyMatch:  regexp.MustCompile(`No such app`),
	},
	{
		provider:   "Fastly",
		cnameMatch: regexp.MustCompile(`(?i)\.fastly\.net\.?$`),
		bodyMatch:  regexp.MustCompile(`Fastly error: unknown domain`),
	},
	{
		provider:   "Shopify",
		cnameMatch: regexp.MustCompile(`(?i)\.myshopify\.com\.?$`),
		bodyMatch:  regexp.MustCompile(`Sorry, this shop is currently unavailable`),
	},
	{
		provider:   "Surge",
		cnameMatch: regexp.MustCompile(`(?i)\.surge\.sh\.?$`),
		bodyMatch:  regexp.MustCompile(`project not found`),
	},
}

// CheckTakeover detects a subdomain takeover on sub. It only fetches a host
// whose CNAME points at a known provider, and only reports a finding when the
// fetched page also carries that provider's unclaimed-resource signature.
//
// Returns:
//   - nil, nil when sub has no CNAME, when the CNAME matches no provider (no
//     fetch is performed — we never probe arbitrary hosts), when the host is
//     unreachable, or when the body does not match the provider's signature.
//   - nil, err when the engine blocks the fetch for policy/budget reasons
//     (httpengine.ErrBlocked / ErrBudget), which are propagated unchanged.
//   - a high-severity subdomain-takeover finding when both the CNAME and the
//     body signature match.
func CheckTakeover(ctx context.Context, eng *httpengine.Engine, sub Subdomain) (*finding.Finding, error) {
	if sub.CNAME == "" {
		return nil, nil
	}
	var sig *takeoverSig
	for i := range takeoverSigs {
		if takeoverSigs[i].cnameMatch.MatchString(sub.CNAME) {
			sig = &takeoverSigs[i]
			break
		}
	}
	if sig == nil {
		return nil, nil // CNAME is not a known provider: do not probe this host.
	}

	ev, err := fetch(ctx, eng, sub.Name)
	if err != nil {
		if errors.Is(err, httpengine.ErrBlocked) || errors.Is(err, httpengine.ErrBudget) {
			return nil, err // policy/budget: surface to the caller.
		}
		return nil, nil // dead host that won't connect is not a confirmed takeover.
	}
	if !sig.bodyMatch.MatchString(ev.Response.Body) {
		return nil, nil // CNAME matches but the site is live/claimed: not a finding.
	}

	ev.Note = fmt.Sprintf("subdomain %s has a dangling CNAME %q to %s; the response carries %s's unclaimed-resource signature", sub.Name, sub.CNAME, sig.provider, sig.provider)
	return &finding.Finding{
		Title:       "Dangling CNAME to unclaimed " + sig.provider + " (" + sub.Name + ")",
		Class:       "subdomain-takeover",
		Severity:    "high",
		Endpoint:    sub.Name,
		Consequence: "The subdomain " + sub.Name + " points via CNAME to an unclaimed " + sig.provider + " resource. An attacker can claim that unreferenced resource and serve arbitrary content from this subdomain, enabling phishing, cookie/session theft, and abuse of the domain's trust.",
		Remediation: "Remove the dangling CNAME record for " + sub.Name + ", or re-claim the " + sig.provider + " resource it points to so no one else can.",
		Evidence:    []finding.Evidence{ev},
	}, nil
}

// fetch GETs the subdomain, preferring https and falling back to http. An
// unclaimed provider resource usually cannot present a valid TLS certificate
// for the custom subdomain, so the provider's "unclaimed resource" banner is
// often only reachable over plain http — hence the fallback (it also keeps
// plain-http hosts, such as local httptest servers, reachable).
//
// Errors steer the fallback:
//   - ErrBlocked / ErrBudget: surfaced immediately; retrying can't help and
//     would waste budget.
//   - ErrAuthFailed: a response arrived (401/403), so the host is alive and
//     not a TLS problem; surfaced so the caller treats it as "not a takeover"
//     without spending a second budget unit on an http retry.
//   - any other error (TLS handshake failure, connection refused, ...): retry
//     over http.
//
// A plain-http-only host therefore costs two budget units (the failed https
// attempt, then the http fetch).
func fetch(ctx context.Context, eng *httpengine.Engine, name string) (finding.Evidence, error) {
	ev, err := eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: "https://" + name})
	if err == nil {
		return ev, nil
	}
	if errors.Is(err, httpengine.ErrBlocked) || errors.Is(err, httpengine.ErrBudget) || errors.Is(err, httpengine.ErrAuthFailed) {
		return finding.Evidence{}, err
	}
	return eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: "http://" + name})
}
