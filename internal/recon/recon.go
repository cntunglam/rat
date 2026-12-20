// Package recon builds the attack surface: it crawls in-scope pages, harvests
// frontend JS assets for API endpoints and secret candidates, and merges
// endpoints from an OpenAPI spec.
package recon

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"gopkg.in/yaml.v3"
)

// maxDepth caps how many link hops from a start URL are crawled.
const maxDepth = 2

// SecretCandidate is a client-side secret-looking value. Value is kept raw:
// this is detection, not logging.
type SecretCandidate struct{ Value, Kind, SourceURL string }

// Subresource is one external-capable <script src> or <link rel=stylesheet href>
// tag observed in served HTML. URL is the raw src/href as written; Kind is
// "script" or "stylesheet"; HasIntegrity is true when the tag carries a
// non-empty integrity= attribute. The grader (checks.SRIFindings) decides which
// of these are cross-origin and unprotected.
type Subresource struct {
	URL          string
	Kind         string
	HasIntegrity bool
}

// Surface is the discovered attack surface.
type Surface struct {
	Endpoints       []string
	FrontendSecrets []SecretCandidate
	// Signals holds per-host fingerprint signals, keyed by host (host[:port]).
	Signals map[string]HostSignals
	// AuthRequired lists the absolute URLs the crawl reached that answered 401
	// to its ANONYMOUS request. They are the endpoints where an authentication
	// wall was actually observed, so the deterministic injection sweep plans
	// their probes as the primary account instead of anonymously. A 403 is
	// deliberately not recorded: it says "authenticated but forbidden", which a
	// plain credential upgrade does not resolve. Deduped, in crawl order.
	AuthRequired []string
}

// HostSignals are the raw tech-fingerprint signals observed for one host.
// Headers keeps raw name->value (Set-Cookie excluded; cookie names live in
// Cookies). Task-3 matching joins them as "Name: value".
type HostSignals struct {
	Headers    map[string]string
	Cookies    []string
	Metas      []string
	ScriptSrcs []string
	// Subresources are the external-capable script/stylesheet tags seen in the
	// served HTML, with their integrity-attribute presence; graded by SRIFindings.
	Subresources []Subresource
	FaviconHash  string
	// ProbePaths lists framework-telltale paths that answered 200.
	ProbePaths []string
	// Soft404 is true when a random nonexistent path answered 200: the host
	// answers 200 for everything, so path probes were skipped and any
	// favicon/path signal on it is unreliable.
	Soft404 bool
}

// probePaths is a deliberately small curated list of high-value framework
// telltales: WordPress, WordPress REST, Joomla, Spring Boot, ASP.NET ELMAH.
var probePaths = []string{"/wp-login.php", "/wp-json/", "/administrator/", "/actuator/health", "/elmah.axd"}

// probeCost is the per-host request cost: soft-404 canary + favicon + paths.
var probeCost = 2 + len(probePaths)

var (
	metaTagRe   = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	metaNameRe  = regexp.MustCompile(`(?is)\bname\s*=\s*["']generator["']`)
	metaContent = regexp.MustCompile(`(?is)\bcontent\s*=\s*["']([^"']*)["']`)
	scriptSrcRe = regexp.MustCompile(`(?is)<script\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']`)
	// The engine joins repeated Set-Cookie headers with a newline (httpengine.flatten),
	// and older callers may still pass a ", "-joined value, so accept either boundary.
	cookieNameRe = regexp.MustCompile(`(?:^|[,\n]\s?)([A-Za-z0-9_.\-]+)=`)

	// SRI subresource capture. The whole-tag sweeps are quote-aware so a '>'
	// inside an attribute value (e.g. onload="a>b") does not truncate the tag.
	// The `(?:^|[^-\w])` prefix stops src/href/rel/integrity from matching inside
	// a hyphenated attribute (data-src, data-integrity) — a word boundary alone
	// would, since '-' is a boundary. (RE2 has no lookbehind; the prefix consumes
	// one char but the captured value stays group 1.)
	scriptTagRe = regexp.MustCompile(`(?is)<script\b(?:"[^"]*"|'[^']*'|[^>])*>`)
	linkTagRe   = regexp.MustCompile(`(?is)<link\b(?:"[^"]*"|'[^']*'|[^>])*>`)
	srcAttrRe   = regexp.MustCompile(`(?is)(?:^|[^-\w])src\s*=\s*["']([^"']*)["']`)
	hrefAttrRe  = regexp.MustCompile(`(?is)(?:^|[^-\w])href\s*=\s*["']([^"']*)["']`)
	relAttrRe   = regexp.MustCompile(`(?is)(?:^|[^-\w])rel\s*=\s*["']([^"']*)["']`)
	integrityRe = regexp.MustCompile(`(?is)(?:^|[^-\w])integrity\s*=\s*["']([^"']*)["']`)

	// Inert contexts whose tags the browser never fetches: HTML comments and
	// <template> contents. Stripped before the subresource sweep so a
	// commented-out or templated <script>/<link> is not graded.
	htmlCommentRe   = regexp.MustCompile(`(?s)<!--.*?-->`)
	templateBlockRe = regexp.MustCompile(`(?is)<template\b.*?</template>`)
)

// relIsStylesheet reports whether a rel attribute activates a stylesheet by
// default: the whitespace-separated token set contains "stylesheet" and not
// "alternate" (an alternate stylesheet is inactive unless the user selects it).
func relIsStylesheet(rel string) bool {
	var stylesheet, alternate bool
	for _, tok := range strings.Fields(strings.ToLower(rel)) {
		switch tok {
		case "stylesheet":
			stylesheet = true
		case "alternate":
			alternate = true
		}
	}
	return stylesheet && !alternate
}

// tagHasIntegrity reports whether a tag carries a non-empty integrity attribute.
// An empty integrity ("") gives no protection, so it counts as absent.
func tagHasIntegrity(tag string) bool {
	m := integrityRe.FindStringSubmatch(tag)
	return m != nil && strings.TrimSpace(m[1]) != ""
}

// attrValue returns the first capture of re in tag, or "".
func attrValue(re *regexp.Regexp, tag string) string {
	if m := re.FindStringSubmatch(tag); m != nil {
		return m[1]
	}
	return ""
}

// addUniqueSub appends sub unless an entry with the same URL+Kind already exists.
func addUniqueSub(list []Subresource, sub Subresource) []Subresource {
	for i, x := range list {
		if x.URL == sub.URL && x.Kind == sub.Kind {
			// If any occurrence of this URL+Kind lacks integrity, the resource is
			// unprotected: keep the worse case so a mixed duplicate (one tag with
			// integrity, one without) still reports.
			list[i].HasIntegrity = x.HasIntegrity && sub.HasIntegrity
			return list
		}
	}
	return append(list, sub)
}

func addUnique(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func (c *collector) sig(host string) HostSignals {
	if c.out.Signals == nil {
		c.out.Signals = map[string]HostSignals{}
	}
	return c.out.Signals[host]
}

// captureSignals records header/cookie/meta/script signals from a fetched page.
func (c *collector) captureSignals(host string, headers map[string]string, body string, html bool) {
	hs := c.sig(host)
	isHTMLResp := strings.Contains(strings.ToLower(headers["Content-Type"]), "html")
	if c.htmlHdr == nil {
		c.htmlHdr = map[string]map[string]bool{}
	}
	if c.htmlHdr[host] == nil {
		c.htmlHdr[host] = map[string]bool{}
	}
	if hs.Headers == nil {
		hs.Headers = map[string]string{}
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Set-Cookie") {
			for _, m := range cookieNameRe.FindAllStringSubmatch(v, -1) {
				hs.Cookies = addUnique(hs.Cookies, m[1])
			}
			continue
		}
		// HTML responses are authoritative for the host's tech headers: they
		// overwrite values set by JS/asset responses (which may come from a
		// CDN); otherwise first value wins.
		_, have := hs.Headers[k]
		switch {
		case isHTMLResp && !c.htmlHdr[host][k]:
			hs.Headers[k] = v
			c.htmlHdr[host][k] = true
		case !have:
			hs.Headers[k] = v
		}
	}
	if html {
		for _, tag := range metaTagRe.FindAllString(body, -1) {
			if !metaNameRe.MatchString(tag) {
				continue
			}
			if m := metaContent.FindStringSubmatch(tag); m != nil {
				hs.Metas = addUnique(hs.Metas, strings.TrimSpace(m[1]))
			}
		}
		for _, m := range scriptSrcRe.FindAllStringSubmatch(body, -1) {
			hs.ScriptSrcs = addUnique(hs.ScriptSrcs, m[1])
		}
		// SRI subresources: external-capable <script src> and
		// <link rel=stylesheet href> tags, with integrity-attribute presence.
		// Comments and <template> contents are stripped first so inert tags (which
		// the browser never fetches) are not graded.
		srBody := templateBlockRe.ReplaceAllString(htmlCommentRe.ReplaceAllString(body, ""), "")
		for _, tag := range scriptTagRe.FindAllString(srBody, -1) {
			if src := attrValue(srcAttrRe, tag); src != "" {
				hs.Subresources = addUniqueSub(hs.Subresources, Subresource{
					URL: src, Kind: "script", HasIntegrity: tagHasIntegrity(tag),
				})
			}
		}
		for _, tag := range linkTagRe.FindAllString(srBody, -1) {
			if !relIsStylesheet(attrValue(relAttrRe, tag)) {
				continue
			}
			if href := attrValue(hrefAttrRe, tag); href != "" {
				hs.Subresources = addUniqueSub(hs.Subresources, Subresource{
					URL: href, Kind: "stylesheet", HasIntegrity: tagHasIntegrity(tag),
				})
			}
		}
	}
	c.out.Signals[host] = hs
}

// probe issues the bounded, scope-gated active probes for each host a page
// was fetched from. All requests go through the engine. Budget policy: a
// host is probed only if, after paying probeCost, at least half of the total
// budget would remain for the attack phases.
func (c *collector) probe(ctx context.Context, eng *httpengine.Engine, origins map[string]string) {
	hosts := make([]string, 0, len(origins))
	for h := range origins {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		if eng.RequestsRemaining()-probeCost < eng.MaxRequests()/2 {
			return
		}
		if errors.Is(c.probeHost(ctx, eng, h, origins[h]), httpengine.ErrBudget) {
			return
		}
	}
}

// probeHost probes one host, persisting whatever was captured even if the
// budget runs out part-way (ErrBudget is returned after persisting).
func (c *collector) probeHost(ctx context.Context, eng *httpengine.Engine, host, origin string) error {
	hs := c.sig(host)
	defer func() { c.out.Signals[host] = hs }()

	get := func(p string) (*finding.CapturedResponse, error) {
		ev, err := eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: origin + p})
		if err != nil {
			return nil, err
		}
		return &ev.Response, nil
	}
	// Soft-404 canary: a random nonexistent path.
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	canary, err := get("/" + hex.EncodeToString(rnd[:]))
	if errors.Is(err, httpengine.ErrBudget) {
		return err
	}
	if err == nil && canary.Status == 200 {
		hs.Soft404 = true
	}
	// Favicon: ignore HTML (a soft-404 page) and bodies identical to the canary.
	fav, err := get("/favicon.ico")
	if errors.Is(err, httpengine.ErrBudget) {
		return err
	}
	if err == nil && fav.Status == 200 && fav.Body != "" &&
		!strings.Contains(strings.ToLower(fav.Headers["Content-Type"]), "html") &&
		!(canary != nil && fav.Body == canary.Body) {
		sum := sha256.Sum256([]byte(fav.Body))
		hs.FaviconHash = hex.EncodeToString(sum[:])
	}
	if hs.Soft404 {
		return nil
	}
	for _, p := range probePaths {
		r, err := get(p)
		if errors.Is(err, httpengine.ErrBudget) {
			return err
		}
		if err == nil && r.Status == 200 {
			hs.ProbePaths = append(hs.ProbePaths, p)
		}
	}
	return nil
}

var (
	// linkRe keeps '#' inside the captured value so a hash-router link
	// (href="#/orders") is visible to Discover; the fragment is split off and
	// recorded separately (see IsHashRoute), never fetched.
	linkRe     = regexp.MustCompile(`(?i)\b(?:href|src|action)\s*=\s*["']([^"'>\s]+)`)
	pathLitRe  = regexp.MustCompile("[\"'`](/[A-Za-z0-9_\\-./{}:$]*[A-Za-z0-9_\\-}])[\"'`]")
	callArgRe  = regexp.MustCompile("(?:\\bfetch|\\baxios(?:\\.[A-Za-z]+)?)\\s*\\(\\s*[\"'`]([^\"'`\\s]+)[\"'`]")
	genericRe  = regexp.MustCompile(`(?i)(?:api[_-]?key|secret|token|passwd|password)["']?\s*[:=]\s*["']([^"'\s]{8,})["']`)
	specificRe = []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"aws_access_key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
		{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
		{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b`)},
		{"private_key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	}
)

type collector struct {
	endpoints map[string]bool
	secrets   map[string]bool // Value, to avoid duplicates across kinds
	out       Surface
	htmlHdr   map[string]map[string]bool // host -> header names already set from an HTML response
}

func (c *collector) endpoint(e string) {
	if e == "" || e == "/" || strings.HasPrefix(e, "//") || c.endpoints[e] {
		return
	}
	c.endpoints[e] = true
	c.out.Endpoints = append(c.out.Endpoints, e)
}

func (c *collector) secret(v, kind, src string) {
	if c.secrets[v] {
		return
	}
	c.secrets[v] = true
	c.out.FrontendSecrets = append(c.out.FrontendSecrets, SecretCandidate{Value: v, Kind: kind, SourceURL: src})
}

func (c *collector) harvestJS(body, src string) {
	for _, m := range pathLitRe.FindAllStringSubmatch(body, -1) {
		c.endpoint(m[1])
	}
	for _, m := range callArgRe.FindAllStringSubmatch(body, -1) {
		c.endpoint(m[1])
	}
	for _, s := range specificRe {
		for _, v := range s.re.FindAllString(body, -1) {
			c.secret(v, s.kind, src)
		}
	}
	for _, m := range genericRe.FindAllStringSubmatch(body, -1) {
		c.secret(m[1], "generic_secret", src)
	}
}

func isJS(u *url.URL) bool {
	e := strings.ToLower(path.Ext(u.Path))
	return e == ".js" || e == ".mjs"
}

// staticAssetExts are extensions for non-testable static assets that should not
// be surfaced as endpoints when harvested from a link's href/src/action.
var staticAssetExts = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".ico": true, ".webp": true, ".avif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".eot": true,
}

// IsStaticAsset reports whether u points at a non-testable static asset.
func IsStaticAsset(u *url.URL) bool {
	return staticAssetExts[strings.ToLower(path.Ext(u.Path))]
}

// IsHashRoute reports whether a URL fragment denotes a client-side (hash-router)
// route. Hash routers spell a route as a path ("#/orders", "#!/search") and often
// carry the route's own query inside the fragment ("#/search?q="). An in-page
// anchor ("#top", "#section-1") only re-selects part of the same document, and a
// bare root fragment ("/" or "!/") IS that document, so neither is a route. Both
// crawlers (this one and browserrecon.Harvest) use this one predicate, so
// "fragment route" means the same thing everywhere.
func IsHashRoute(fragment string) bool {
	switch fragment {
	case "", "/", "!/":
		return false
	}
	return strings.ContainsAny(fragment, "/?") || strings.HasPrefix(fragment, "!")
}

type item struct {
	url   string
	depth int
}

// Discover crawls startURLs (BFS, depth-limited) through the engine, so scope
// policy applies to every fetch; blocked URLs are skipped. Hash-router links
// (href="#/orders") are recorded as fragment endpoints without being fetched.
// JS assets are harvested for endpoints and secrets; apiSpecPath, if set, is
// merged in.
func Discover(ctx context.Context, eng *httpengine.Engine, startURLs []string, apiSpecPath string) (Surface, error) {
	return discoverAs(ctx, eng, startURLs, apiSpecPath, "")
}

// DiscoverAs crawls as a configured ACCOUNT instead of anonymously. An app behind
// a login serves a different surface to an authenticated caller — menus, admin
// routes, extra XHRs — so an anonymous-only crawl sees a fraction of a real
// target. The caller runs this in addition to Discover and merges the results.
func DiscoverAs(ctx context.Context, eng *httpengine.Engine, startURLs []string, apiSpecPath, accountID string) (Surface, error) {
	return discoverAs(ctx, eng, startURLs, apiSpecPath, accountID)
}

func discoverAs(ctx context.Context, eng *httpengine.Engine, startURLs []string, apiSpecPath, accountID string) (Surface, error) {
	// fetch issues one crawl request as the selected identity ("" = anonymous).
	fetch := func(rawURL string) (finding.Evidence, error) {
		if accountID == "" {
			return eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: rawURL})
		}
		return eng.Do(ctx, accountID, httpengine.Request{Method: "GET", URL: rawURL})
	}

	c := &collector{endpoints: map[string]bool{}, secrets: map[string]bool{}}
	seen := map[string]bool{}
	origins := map[string]string{} // host -> scheme://host of successfully fetched pages
	var queue []item
	for _, s := range startURLs {
		if !seen[s] {
			seen[s] = true
			queue = append(queue, item{s, 0})
		}
	}
crawl:
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return c.out, err
		}
		it := queue[0]
		queue = queue[1:]
		base, err := url.Parse(it.url)
		if err != nil {
			continue
		}
		ev, err := fetch(it.url)
		if err != nil {
			if errors.Is(err, httpengine.ErrBudget) {
				break crawl
			}
			// An anonymous 401 is the observation that marks this endpoint as
			// auth-gated; the injection sweep reads it from Surface.AuthRequired.
			// The engine still returns the response evidence alongside the error.
			if errors.Is(err, httpengine.ErrAuthFailed) && ev.Response.Status == 401 {
				c.out.AuthRequired = addUnique(c.out.AuthRequired, it.url)
			}
			continue // blocked, auth failure, network error: skip this URL
		}
		if ev.Response.Status >= 400 {
			continue
		}
		body := ev.Response.Body
		origins[base.Host] = base.Scheme + "://" + base.Host
		c.captureSignals(base.Host, ev.Response.Headers, body, !isJS(base))
		if isJS(base) {
			c.harvestJS(body, it.url)
			continue
		}
		for _, m := range linkRe.FindAllStringSubmatch(body, -1) {
			ref, err := url.Parse(m[1])
			if err != nil {
				continue
			}
			abs := base.ResolveReference(ref)
			if abs.Scheme != "http" && abs.Scheme != "https" {
				continue
			}
			// A hash-route fragment is a distinct client-side view of the same
			// document, so it is recorded as its own endpoint but never fetched:
			// the crawl URL keeps the fragment stripped (re-fetching the document
			// would only burn budget). The recorded form is path[?query]#route — a
			// valid relative reference, so url.Parse/ResolveReference and
			// query-param extraction downstream keep working. EscapedFragment
			// preserves the route's own percent-encoding, so an endpoint such as
			// "/#/off?pct=100%25" still parses and a value containing an escaped
			// "&" stays one parameter.
			route := ""
			if IsHashRoute(abs.Fragment) {
				route = abs.EscapedFragment()
			}
			// A bare "#..." reference points at the CURRENT document (already
			// crawled), so only its route is new surface — re-recording the
			// document path itself would just add noise.
			selfDoc := strings.HasPrefix(m[1], "#")
			abs.Fragment, abs.RawFragment = "", ""
			// Record same-origin links as endpoints. Anchor/form/src links are
			// otherwise crawled but never surfaced, so an endpoint reachable only
			// via <a href>/<form action> never reaches the attack surface. Keep
			// the query string so param-based checks can target it; skip static
			// assets, and let c.endpoint dedup. Cross-origin links are left to the
			// engine's scope enforcement and are not recorded as endpoints.
			if abs.Host == base.Host && !IsStaticAsset(abs) {
				ep := abs.Path
				if abs.RawQuery != "" {
					ep += "?" + abs.RawQuery
				}
				if !selfDoc {
					c.endpoint(ep)
				}
				if route != "" {
					c.endpoint(ep + "#" + route)
				}
			}
			next := abs.String()
			if seen[next] {
				continue
			}
			// JS assets are always fetched; pages only within the depth cap.
			if !isJS(abs) && it.depth+1 > maxDepth {
				continue
			}
			seen[next] = true
			queue = append(queue, item{next, it.depth + 1})
		}
		// Inline scripts carry endpoints/secrets too.
		c.harvestJS(body, it.url)
	}
	if ctx.Err() == nil {
		c.probe(ctx, eng, origins)
	}
	if apiSpecPath != "" {
		paths, err := specPaths(apiSpecPath)
		if err != nil {
			return c.out, err
		}
		for _, p := range paths {
			c.endpoint(p)
		}
	}
	return c.out, nil
}

func specPaths(file string) ([]string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read api spec: %w", err)
	}
	var doc struct {
		Paths map[string]struct {
			Get    *specOperation `yaml:"get"`
			Post   *specOperation `yaml:"post"`
			Put    *specOperation `yaml:"put"`
			Patch  *specOperation `yaml:"patch"`
			Delete *specOperation `yaml:"delete"`
			Head   *specOperation `yaml:"head"`
			// Path-level parameters apply to every operation below.
			Parameters []specParameter `yaml:"parameters"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil { // YAML parser also accepts JSON
		return nil, fmt.Errorf("parse api spec: %w", err)
	}
	out := make([]string, 0, len(doc.Paths))
	for p, item := range doc.Paths {
		// A spec declares its query parameters per operation (and sometimes at
		// path level), which is the only place those names are known when no
		// link or bundle contains them. They are folded into the endpoint as a
		// query string so the surface — and therefore the injection sweep —
		// carries them without a second endpoint representation.
		names := map[string]bool{}
		collect := func(ps []specParameter) {
			for _, prm := range ps {
				if strings.EqualFold(strings.TrimSpace(prm.In), "query") && strings.TrimSpace(prm.Name) != "" {
					names[prm.Name] = true
				}
			}
		}
		collect(item.Parameters)
		for _, op := range []*specOperation{item.Get, item.Post, item.Put, item.Patch, item.Delete, item.Head} {
			if op != nil {
				collect(op.Parameters)
			}
		}
		if len(names) == 0 {
			out = append(out, p)
			continue
		}
		qs := make([]string, 0, len(names))
		for n := range names {
			qs = append(qs, n+"=")
		}
		sort.Strings(qs)
		out = append(out, p+"?"+strings.Join(qs, "&"))
	}
	sort.Strings(out)
	return out, nil
}

// specOperation is one OpenAPI operation: only the parameters matter here.
type specOperation struct {
	Parameters []specParameter `yaml:"parameters"`
}

// specParameter is one OpenAPI parameter declaration.
type specParameter struct {
	Name string `yaml:"name"`
	In   string `yaml:"in"`
}

// HarvestScript extracts endpoint literals and secret candidates from a
// JavaScript body using the same patterns as Discover. src is recorded as the
// secrets' SourceURL.
func HarvestScript(body, src string) (endpoints []string, secrets []SecretCandidate) {
	c := &collector{endpoints: map[string]bool{}, secrets: map[string]bool{}}
	c.harvestJS(body, src)
	return c.out.Endpoints, c.out.FrontendSecrets
}

// AuthOnlyEndpoints returns the endpoints present in the AUTHENTICATED surface
// but absent from the anonymous one. By definition they are served only to a
// signed-in caller, so the caller records them as auth-gated (the injection sweep
// plans those as the authenticated variant). The comparison is plain set
// difference on the recorded endpoint strings, and the order is the authenticated
// surface's, so the result is deterministic.
func AuthOnlyEndpoints(anon, authSurface Surface) []string {
	have := make(map[string]bool, len(anon.Endpoints))
	for _, e := range anon.Endpoints {
		have[e] = true
	}
	var out []string
	for _, e := range authSurface.Endpoints {
		if have[e] {
			continue
		}
		have[e] = true // an authenticated surface may repeat an entry
		out = append(out, e)
	}
	return out
}
