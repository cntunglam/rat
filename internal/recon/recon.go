// Package recon builds the attack surface: it crawls in-scope pages, harvests
// frontend JS assets for API endpoints and secret candidates, and merges
// endpoints from an OpenAPI spec.
package recon

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/lamcao/aipentest/internal/httpengine"
	"gopkg.in/yaml.v3"
)

// maxDepth caps how many link hops from a start URL are crawled.
const maxDepth = 2

// SecretCandidate is a client-side secret-looking value. Value is kept raw:
// this is detection, not logging.
type SecretCandidate struct{ Value, Kind, SourceURL string }

// Surface is the discovered attack surface.
type Surface struct {
	Endpoints       []string
	FrontendSecrets []SecretCandidate
}

var (
	linkRe     = regexp.MustCompile(`(?i)\b(?:href|src|action)\s*=\s*["']([^"'#>\s]+)`)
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

func isStaticAsset(u *url.URL) bool {
	return staticAssetExts[strings.ToLower(path.Ext(u.Path))]
}

type item struct {
	url   string
	depth int
}

// Discover crawls startURLs (BFS, depth-limited) through the engine, so scope
// policy applies to every fetch; blocked URLs are skipped. JS assets are
// harvested for endpoints and secrets; apiSpecPath, if set, is merged in.
func Discover(ctx context.Context, eng *httpengine.Engine, startURLs []string, apiSpecPath string) (Surface, error) {
	c := &collector{endpoints: map[string]bool{}, secrets: map[string]bool{}}
	seen := map[string]bool{}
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
		ev, err := eng.DoAnonymous(httpengine.Request{Method: "GET", URL: it.url})
		if err != nil {
			if errors.Is(err, httpengine.ErrBudget) {
				break crawl
			}
			continue // blocked, auth failure, network error: skip this URL
		}
		if ev.Response.Status >= 400 {
			continue
		}
		body := ev.Response.Body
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
			abs.Fragment = ""
			// Record same-origin links as endpoints. Anchor/form/src links are
			// otherwise crawled but never surfaced, so an endpoint reachable only
			// via <a href>/<form action> never reaches the attack surface. Keep
			// the query string so param-based checks can target it; skip static
			// assets, and let c.endpoint dedup. Cross-origin links are left to the
			// engine's scope enforcement and are not recorded as endpoints.
			if abs.Host == base.Host && !isStaticAsset(abs) {
				ep := abs.Path
				if abs.RawQuery != "" {
					ep += "?" + abs.RawQuery
				}
				c.endpoint(ep)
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
		Paths map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil { // YAML parser also accepts JSON
		return nil, fmt.Errorf("parse api spec: %w", err)
	}
	out := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}
