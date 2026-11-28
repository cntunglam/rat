// Package netscan performs active network reconnaissance. Its DNS enumeration
// collects a host's records and brute-forces subdomains while filtering out
// phantom hits produced by wildcard DNS zones.
package netscan

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"net"
	"slices"
	"strings"
)

//go:embed wordlist.txt
var wordlistRaw string

// Resolver abstracts DNS lookups so production code uses the system resolver
// while tests use a FakeResolver.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupNS(ctx context.Context, host string) ([]string, error)
	LookupMX(ctx context.Context, host string) ([]string, error)
	LookupTXT(ctx context.Context, host string) ([]string, error)
}

// NetResolver is the production Resolver, delegating to a net.Resolver.
type NetResolver struct {
	r *net.Resolver
}

// Compile-time check that NetResolver satisfies Resolver.
var _ Resolver = (*NetResolver)(nil)

// NewNetResolver returns a NetResolver backed by net.DefaultResolver.
func NewNetResolver() *NetResolver {
	return &NetResolver{r: net.DefaultResolver}
}

// LookupHost resolves a host to its IP addresses.
func (n *NetResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return n.r.LookupHost(ctx, host)
}

// LookupCNAME resolves a host's canonical name.
func (n *NetResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	return n.r.LookupCNAME(ctx, host)
}

// LookupNS resolves a host's nameservers, returning their host strings.
func (n *NetResolver) LookupNS(ctx context.Context, host string) ([]string, error) {
	nss, err := n.r.LookupNS(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(nss))
	for _, ns := range nss {
		out = append(out, ns.Host)
	}
	return out, nil
}

// LookupMX resolves a host's mail exchangers, returning their host strings.
func (n *NetResolver) LookupMX(ctx context.Context, host string) ([]string, error) {
	mxs, err := n.r.LookupMX(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(mxs))
	for _, mx := range mxs {
		out = append(out, mx.Host)
	}
	return out, nil
}

// LookupTXT resolves a host's TXT records.
func (n *NetResolver) LookupTXT(ctx context.Context, host string) ([]string, error) {
	return n.r.LookupTXT(ctx, host)
}

// Subdomain is a resolved subdomain discovered during brute-forcing.
type Subdomain struct {
	Name  string
	IPs   []string
	CNAME string
}

// DNSResult is the output of DNSEnumerate. Records is keyed by record type
// ("A", "CNAME", "NS", "MX", "TXT").
type DNSResult struct {
	Records          map[string][]string
	Subdomains       []Subdomain
	WildcardDetected bool
	// WildcardIPs is the union of IPs the wildcard probes resolved to (sorted),
	// empty when no wildcard was detected. Callers that add names from other
	// sources (e.g. certificate transparency) use it with IsWildcardPhantom to
	// drop names that resolve only into the wildcard set.
	WildcardIPs []string
}

// wildcardProbes is how many random labels are resolved to detect a wildcard.
const wildcardProbes = 3

// DNSEnumerate collects host's DNS records, detects wildcard DNS, and
// brute-forces subdomains from words (plus any in-zone CNAME targets),
// dropping phantom hits caused by a wildcard zone.
func DNSEnumerate(ctx context.Context, r Resolver, host string, words []string) (DNSResult, error) {
	res := DNSResult{Records: map[string][]string{}}
	if err := ctx.Err(); err != nil {
		return res, err
	}

	// 1. Direct-record pass.
	candidates := map[string]struct{}{}
	if ips, err := r.LookupHost(ctx, host); err == nil && len(ips) > 0 {
		res.Records["A"] = ips
	} else if ctxErr := ctx.Err(); ctxErr != nil {
		return res, ctxErr
	}
	if cname, err := r.LookupCNAME(ctx, host); err == nil {
		cname = normalizeCNAME(cname, host)
		if cname != "" {
			res.Records["CNAME"] = []string{cname}
			if label := inZoneLabel(cname, host); label != "" {
				candidates[label] = struct{}{}
			}
		}
	} else if ctxErr := ctx.Err(); ctxErr != nil {
		return res, ctxErr
	}
	if nss, err := r.LookupNS(ctx, host); err == nil && len(nss) > 0 {
		res.Records["NS"] = nss
	}
	if mxs, err := r.LookupMX(ctx, host); err == nil && len(mxs) > 0 {
		res.Records["MX"] = mxs
	}
	if txts, err := r.LookupTXT(ctx, host); err == nil && len(txts) > 0 {
		res.Records["TXT"] = txts
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}

	// 2. Wildcard detection.
	wildcardIPs := map[string]struct{}{}
	wildcardCNAMEs := map[string]struct{}{}
	for i := 0; i < wildcardProbes; i++ {
		probe := randomLabel() + "." + host
		ips, err := r.LookupHost(ctx, probe)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return res, ctxErr
			}
			continue
		}
		for _, ip := range ips {
			wildcardIPs[ip] = struct{}{}
		}
		if cname, cerr := r.LookupCNAME(ctx, probe); cerr == nil {
			if cname = normalizeCNAME(cname, probe); cname != "" {
				wildcardCNAMEs[cname] = struct{}{}
			}
		}
	}
	res.WildcardDetected = len(wildcardIPs) > 0
	if res.WildcardDetected {
		res.WildcardIPs = make([]string, 0, len(wildcardIPs))
		for ip := range wildcardIPs {
			res.WildcardIPs = append(res.WildcardIPs, ip)
		}
		slices.Sort(res.WildcardIPs)
	}

	// 3. Brute pass over words plus CNAME-seeded candidates.
	for _, w := range words {
		w = strings.ToLower(strings.TrimSpace(w))
		if w != "" {
			candidates[w] = struct{}{}
		}
	}
	for label := range candidates {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		name := label + "." + host
		ips, err := r.LookupHost(ctx, name)
		if err != nil || len(ips) == 0 {
			continue
		}
		cname := ""
		if c, cerr := r.LookupCNAME(ctx, name); cerr == nil {
			cname = normalizeCNAME(c, name)
		}
		if res.WildcardDetected && isSubset(ips, wildcardIPs) && !cnameDiffers(cname, wildcardCNAMEs) {
			continue // phantom: every IP is within the wildcard set and CNAME matches.
		}
		res.Subdomains = append(res.Subdomains, Subdomain{Name: name, IPs: ips, CNAME: cname})
	}

	return res, nil
}

// normalizeCNAME lowercases a CNAME, strips the trailing dot, and returns ""
// when the result is empty or equal to the queried host (i.e. no real CNAME).
func normalizeCNAME(cname, host string) string {
	cname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cname), "."))
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if cname == "" || cname == host {
		return ""
	}
	return cname
}

// inZoneLabel returns the leftmost label of target when target is a direct
// child of host (target == "<label>.host"), else "".
func inZoneLabel(target, host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	suffix := "." + host
	if !strings.HasSuffix(target, suffix) {
		return ""
	}
	label := strings.TrimSuffix(target, suffix)
	if label == "" || strings.Contains(label, ".") {
		return "" // not a direct child.
	}
	return label
}

// IsWildcardPhantom reports whether ips is explained entirely by a wildcard
// zone: true iff wildcardIPs is non-empty AND every ip is within wildcardIPs.
// Callers use it to drop externally sourced names (e.g. CT) that resolve only
// into the wildcard set, which would otherwise flood a scan of a wildcard zone.
func IsWildcardPhantom(ips, wildcardIPs []string) bool {
	if len(wildcardIPs) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(wildcardIPs))
	for _, ip := range wildcardIPs {
		set[ip] = struct{}{}
	}
	return isSubset(ips, set)
}

// isSubset reports whether every ip in ips is present in set.
func isSubset(ips []string, set map[string]struct{}) bool {
	for _, ip := range ips {
		if _, ok := set[ip]; !ok {
			return false
		}
	}
	return true
}

// cnameDiffers reports whether cname is a non-empty name absent from the
// wildcard CNAME set.
func cnameDiffers(cname string, wildcardCNAMEs map[string]struct{}) bool {
	if cname == "" {
		return false
	}
	_, ok := wildcardCNAMEs[cname]
	return !ok
}

// randomLabel returns a random hex label for wildcard probing.
func randomLabel() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure is unexpected; a fixed-length placeholder keeps
		// the probe well-formed (it is still highly unlikely to exist).
		return "wildcardprobe00"
	}
	return hex.EncodeToString(b)
}

// DefaultWordlist returns the embedded subdomain wordlist: lowercased,
// deduplicated labels with blank and comment lines removed.
func DefaultWordlist() []string {
	seen := map[string]struct{}{}
	var out []string
	for _, line := range strings.Split(wordlistRaw, "\n") {
		line = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(line, "\r")))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, ok := seen[line]; ok {
			continue
		}
		seen[line] = struct{}{}
		out = append(out, line)
	}
	return out
}
