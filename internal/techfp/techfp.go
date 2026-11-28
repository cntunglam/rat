// Package techfp turns recon fingerprint signals into per-host TechProfiles by
// matching them against the knowledge base (Detection A).
package techfp

import (
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/lamcao/aipentest/internal/kb"
	"github.com/lamcao/aipentest/internal/recon"
)

// TechProfile is the detected technology stack of one host.
type TechProfile struct {
	Host         string
	Server       string
	BackendLangs []string
	Frameworks   []string
	CMS          []string
	JSLibs       []string
	// Other holds technologies from Detection B whose category is unknown.
	Other      []string
	Confidence map[string]int
}

// Techs returns every detected technology, sorted and de-duplicated.
func (p TechProfile) Techs() []string {
	seen := map[string]bool{}
	var out []string
	add := func(ss ...string) {
		for _, s := range ss {
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	add(p.Server)
	add(p.BackendLangs...)
	add(p.Frameworks...)
	add(p.CMS...)
	add(p.JSLibs...)
	add(p.Other...)
	sort.Strings(out)
	return out
}

// Detect builds one TechProfile per host in signals. Empty or unmatched
// signals yield an empty profile (fail-open).
//
// Limitation: recon does not capture page bodies yet, so "body" rules are
// best-effort and only match against ScriptSrcs and generator Metas.
func Detect(signals map[string]recon.HostSignals, k *kb.KB) (map[string]TechProfile, error) {
	out := make(map[string]TechProfile, len(signals))
	var sigs []kb.Signature
	if k != nil {
		var err error
		if sigs, err = k.Signatures(); err != nil {
			return nil, err
		}
	}
	for host, hs := range signals {
		out[host] = detectHost(host, hs, sigs)
	}
	return out, nil
}

type techKey struct{ tech, category string }

func detectHost(host string, hs recon.HostSignals, sigs []kb.Signature) TechProfile {
	p := TechProfile{Host: host, Confidence: map[string]int{}}
	conf := map[techKey]int{}
	for _, s := range sigs {
		if !matches(s, hs) {
			continue
		}
		k := techKey{s.Tech, strings.ToLower(s.Category)}
		c := clamp(s.Confidence)
		// Noisy-or: independent signals reinforce each other, capped at 100.
		conf[k] = 100 - (100-conf[k])*(100-c)/100
	}
	bestServer := -1
	for k, c := range conf {
		switch k.category {
		case "web-server", "server", "webserver":
			// Server is single-valued: keep the most confident (ties by name).
			if c > bestServer || (c == bestServer && k.tech < p.Server) {
				bestServer, p.Server = c, k.tech
			}
			continue
		case "language", "backend", "lang":
			p.BackendLangs = append(p.BackendLangs, k.tech)
		case "framework":
			p.Frameworks = append(p.Frameworks, k.tech)
		case "cms":
			p.CMS = append(p.CMS, k.tech)
		case "js-library", "jslib", "js":
			p.JSLibs = append(p.JSLibs, k.tech)
		default:
			continue // unknown category: not bucketed
		}
		p.Confidence[k.tech] = max(p.Confidence[k.tech], c)
	}
	if p.Server != "" {
		p.Confidence[p.Server] = bestServer
	}
	for _, s := range []*[]string{&p.BackendLangs, &p.Frameworks, &p.CMS, &p.JSLibs} {
		sort.Strings(*s)
	}
	return p
}

func clamp(c int) int {
	return min(max(c, 0), 100)
}

// matches reports whether signature s is satisfied by the host's signals.
func matches(s kb.Signature, hs recon.HostSignals) bool {
	switch strings.ToLower(s.Source) {
	case "header":
		name, val, ok := strings.Cut(s.MatchValue, ":")
		if !ok {
			return false
		}
		name, val = strings.TrimSpace(name), strings.TrimSpace(val)
		for h, v := range hs.Headers {
			if strings.EqualFold(h, name) && matchText(s.MatchType, val, v) {
				return true
			}
		}
		return false
	case "cookie":
		return anyMatch(s, hs.Cookies)
	case "meta":
		return anyMatch(s, hs.Metas)
	case "body":
		// Only script srcs and generator metas are captured; not the full body.
		return anyMatch(s, hs.ScriptSrcs) || anyMatch(s, hs.Metas)
	case "path":
		// A soft-404 host answers 200 for everything: probes are meaningless.
		if hs.Soft404 {
			return false
		}
		return anyMatch(s, hs.ProbePaths)
	case "favicon":
		// Soft-404 hosts serve the same page for /favicon.ico: unreliable.
		if hs.Soft404 || hs.FaviconHash == "" {
			return false
		}
		return matchText(s.MatchType, s.MatchValue, hs.FaviconHash)
	}
	return false
}

func anyMatch(s kb.Signature, vals []string) bool {
	for _, v := range vals {
		if matchText(s.MatchType, s.MatchValue, v) {
			return true
		}
	}
	return false
}

// matchText applies a match type of pattern against value, case-insensitively.
// "equals"/"exact"/"exists" compare the whole value.
func matchText(mt, pattern, value string) bool {
	switch strings.ToLower(mt) {
	case "contains":
		return strings.Contains(strings.ToLower(value), strings.ToLower(pattern))
	case "equals", "exact", "exists":
		return strings.EqualFold(value, pattern)
	case "word":
		re := compiled(`(?i)\b` + regexp.QuoteMeta(pattern) + `\b`)
		return re != nil && re.MatchString(value)
	case "regex":
		re := compiled("(?i)" + pattern)
		return re != nil && re.MatchString(value)
	}
	return false
}

var reCache sync.Map // pattern -> *regexp.Regexp (nil for malformed patterns)

// compiled returns the compiled pattern, caching results (including failures)
// so each pattern is compiled once. Malformed patterns yield nil.
func compiled(pattern string) *regexp.Regexp {
	if v, ok := reCache.Load(pattern); ok {
		return v.(*regexp.Regexp)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		re = nil
	}
	reCache.Store(pattern, re)
	return re
}

// detectedConfidence is the confidence assigned to a technology reported by
// nuclei tech-detection (Detection B).
const detectedConfidence = 70

var (
	knownServers = setOf("nginx", "apache", "apache http server", "iis", "microsoft-iis", "lighttpd", "caddy", "litespeed", "openresty", "tomcat", "jetty")
	knownLangs   = setOf("php", "python", "ruby", "java", "node.js", "nodejs", "asp.net", "go", "perl")
	knownFrames  = setOf("django", "flask", "rails", "ruby on rails", "laravel", "spring", "spring boot", "express", "symfony", "struts", "next.js", "nuxt.js", "react", "angular", "vue.js", "vue")
	knownCMS     = setOf("wordpress", "drupal", "joomla", "magento", "ghost", "typo3", "shopify")
	knownJSLibs  = setOf("jquery", "bootstrap", "lodash", "moment.js", "d3", "backbone.js", "underscore.js")
)

func setOf(ss ...string) map[string]bool {
	m := make(map[string]bool, len(ss))
	for _, s := range ss {
		m[s] = true
	}
	return m
}

// MergeDetected folds Detection B's technology names into Detection A's
// per-host profiles without mutating the inputs. Techs already present
// (case-insensitive) have their confidence raised via noisy-or with
// detectedConfidence; new techs are bucketed by a small known-name table
// (unknown names go to Other). Confidence is never lowered. Hosts only in
// detected get a new profile.
func MergeDetected(profiles map[string]TechProfile, detected map[string][]string) map[string]TechProfile {
	out := make(map[string]TechProfile, len(profiles)+len(detected))
	for h, p := range profiles {
		out[h] = cloneProfile(p)
	}
	for host, techs := range detected {
		p, ok := out[host]
		if !ok {
			p = TechProfile{Host: host, Confidence: map[string]int{}}
		}
		for _, raw := range techs {
			name := strings.ToLower(strings.TrimSpace(raw))
			if name == "" {
				continue
			}
			if existing := findTech(p, name); existing != "" {
				p.Confidence[existing] = noisyOr(p.Confidence[existing], detectedConfidence)
				continue
			}
			switch {
			case knownServers[name] && p.Server == "":
				p.Server = name
			case knownServers[name]:
				// Server is single-valued and A's wins; B's extra server goes to Other.
				p.Other = append(p.Other, name)
			case knownLangs[name]:
				p.BackendLangs = append(p.BackendLangs, name)
			case knownFrames[name]:
				p.Frameworks = append(p.Frameworks, name)
			case knownCMS[name]:
				p.CMS = append(p.CMS, name)
			case knownJSLibs[name]:
				p.JSLibs = append(p.JSLibs, name)
			default:
				p.Other = append(p.Other, name)
			}
			p.Confidence[name] = max(p.Confidence[name], detectedConfidence)
		}
		for _, s := range []*[]string{&p.BackendLangs, &p.Frameworks, &p.CMS, &p.JSLibs, &p.Other} {
			sort.Strings(*s)
		}
		out[host] = p
	}
	return out
}

func noisyOr(a, b int) int { return 100 - (100-clamp(a))*(100-clamp(b))/100 }

// findTech returns the stored spelling of a tech (compared lowercase) or "".
func findTech(p TechProfile, lower string) string {
	for _, t := range p.Techs() {
		if strings.ToLower(t) == lower {
			return t
		}
	}
	return ""
}

func cloneProfile(p TechProfile) TechProfile {
	c := p
	c.BackendLangs = append([]string(nil), p.BackendLangs...)
	c.Frameworks = append([]string(nil), p.Frameworks...)
	c.CMS = append([]string(nil), p.CMS...)
	c.JSLibs = append([]string(nil), p.JSLibs...)
	c.Other = append([]string(nil), p.Other...)
	c.Confidence = make(map[string]int, len(p.Confidence))
	for k, v := range p.Confidence {
		c.Confidence[k] = v
	}
	return c
}
