package browserrecon

import (
	"context"
	"net/url"
	"strings"

	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
)

// maxHarvestPages is a safety bound only; when reached, remaining queued pages
// are silently dropped (no error or marker is returned). It bounds how many pages one Harvest call will render.
const maxHarvestPages = 50

// maxFragmentRoutesPerPage bounds how many distinct client-side hash routes ONE
// page adds to the render queue. Every recognized route is still recorded as an
// endpoint — routes are real surface in a hash-routed SPA — and the cap bounds
// the expensive part, so an anchor/link farm cannot spend the page budget on
// fragment variants of one document. Only routes the crawl has not already seen
// count toward the cap.
const maxFragmentRoutesPerPage = 10

type harvestItem struct {
	url   string
	depth int
}

// Harvest renders each in-scope start URL, records the page's intercepted
// XHR/fetch requests as endpoints (path[?query], matching recon.Discover's
// form), follows same-origin in-scope links up to maxDepth (BFS, deduped,
// bounded), and runs every loaded script through recon.HarvestScript. A link
// whose fragment is a client-side hash route (recon.IsHashRoute) is a DISTINCT
// crawl item: it is rendered as scheme://host/path#route, deduped on the
// fragment-inclusive URL and recorded as path[?query]#route, so a hash-routed
// SPA does not collapse to a single page. Pages that fail to render are
// skipped; only context cancellation aborts.
func Harvest(ctx context.Context, b Browser, startURLs []string, pol *policy.Engine, maxDepth int) (recon.Surface, error) {
	var out recon.Surface
	epSeen := map[string]bool{}
	secSeen := map[string]bool{}
	addEP := func(e string) {
		if e == "" || e == "/" || strings.HasPrefix(e, "//") || epSeen[e] {
			return
		}
		epSeen[e] = true
		out.Endpoints = append(out.Endpoints, e)
	}

	seen := map[string]bool{}
	var queue []harvestItem
	for _, s := range startURLs {
		if !seen[s] && pol.CheckScope(s).Allowed {
			seen[s] = true
			queue = append(queue, harvestItem{s, 0})
		}
	}
	rendered := 0
	for len(queue) > 0 && rendered < maxHarvestPages {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		it := queue[0]
		queue = queue[1:]
		base, err := url.Parse(it.url)
		if err != nil {
			continue
		}
		rendered++
		page, err := b.Render(ctx, it.url)
		if err != nil {
			continue
		}
		for _, r := range page.InterceptedRequests() {
			rt := strings.ToLower(r.ResourceType)
			if rt != "xhr" && rt != "fetch" {
				continue
			}
			if ep, ok := sameOriginRef(base, r.URL, pol); ok {
				addEP(ep.Path + querySuffix(ep))
			}
		}
		for _, sc := range page.Scripts() {
			eps, secs := recon.HarvestScript(sc.Body, sc.URL)
			for _, e := range eps {
				addEP(e)
			}
			for _, s := range secs {
				if !secSeen[s.Value] {
					secSeen[s.Value] = true
					out.FrontendSecrets = append(out.FrontendSecrets, s)
				}
			}
		}
		if it.depth >= maxDepth {
			continue
		}
		fragRoutes := 0
		for _, l := range page.Links() {
			abs, ok := sameOriginRef(base, l, pol)
			if !ok {
				continue
			}
			// A same-origin link whose fragment is a hash route the page is not
			// already on is a distinct client-side view: keep the fragment for the
			// crawl URL and the recorded endpoint. EscapedFragment preserves the
			// route's own percent-encoding, so the endpoint still parses and its
			// query holds the parameters the app actually reads.
			route := ""
			if recon.IsHashRoute(abs.Fragment) && abs.Fragment != base.Fragment {
				route = abs.EscapedFragment()
			}
			abs.Fragment, abs.RawFragment = "", ""
			// path[?query]#route is a valid relative reference, so downstream
			// url.Parse/ResolveReference and query-param extraction keep working.
			ep := abs.Path + querySuffix(abs)
			next := abs.String()
			if route != "" {
				ep += "#" + route
				next += "#" + route
			}
			if !recon.IsStaticAsset(abs) {
				addEP(ep)
			}
			if seen[next] {
				continue
			}
			seen[next] = true
			// Only a route the crawl has not seen counts toward the per-page cap,
			// so repeated links to one route cannot use up the slots this page's
			// other routes need.
			if route != "" {
				if fragRoutes >= maxFragmentRoutesPerPage {
					continue
				}
				fragRoutes++
			}
			queue = append(queue, harvestItem{next, it.depth + 1})
		}
	}
	return out, nil
}

// sameOriginRef resolves ref against base and reports it only when it is an
// http(s) URL on base's host that policy allows.
func sameOriginRef(base *url.URL, ref string, pol *policy.Engine) (*url.URL, bool) {
	r, err := url.Parse(ref)
	if err != nil {
		return nil, false
	}
	abs := base.ResolveReference(r)
	if (abs.Scheme != "http" && abs.Scheme != "https") || abs.Host != base.Host {
		return nil, false
	}
	if !pol.CheckScope(abs.String()).Allowed {
		return nil, false
	}
	return abs, true
}

func querySuffix(u *url.URL) string {
	if u.RawQuery == "" {
		return ""
	}
	return "?" + u.RawQuery
}

// MergeSurface unions static and browser surfaces. Endpoints dedup by string
// and secrets by Value (as recon does); static entries win. Signals are
// merged per host, with static signals never overwritten.
func MergeSurface(static, browser recon.Surface) recon.Surface {
	out := recon.Surface{}
	epSeen := map[string]bool{}
	for _, list := range [][]string{static.Endpoints, browser.Endpoints} {
		for _, e := range list {
			if !epSeen[e] {
				epSeen[e] = true
				out.Endpoints = append(out.Endpoints, e)
			}
		}
	}
	secSeen := map[string]bool{}
	for _, list := range [][]recon.SecretCandidate{static.FrontendSecrets, browser.FrontendSecrets} {
		for _, s := range list {
			if !secSeen[s.Value] {
				secSeen[s.Value] = true
				out.FrontendSecrets = append(out.FrontendSecrets, s)
			}
		}
	}
	if len(static.Signals)+len(browser.Signals) > 0 {
		out.Signals = map[string]recon.HostSignals{}
		for h, s := range browser.Signals {
			out.Signals[h] = s
		}
		for h, s := range static.Signals {
			out.Signals[h] = s
		}
	}
	return out
}
