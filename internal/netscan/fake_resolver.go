package netscan

import (
	"context"
	"net"
	"strings"
)

// FakeResolver is a map-backed Resolver for tests, in this package and in
// later packages that depend on netscan. It performs no real DNS. All maps are
// optional; a nil map behaves as empty.
type FakeResolver struct {
	// Hosts maps a host to its A/AAAA answers.
	Hosts map[string][]string
	// CNAMEs maps a host to its canonical name.
	CNAMEs map[string]string
	// NS maps a host to its nameserver hosts.
	NS map[string][]string
	// MX maps a host to its mail-exchange hosts.
	MX map[string][]string
	// TXT maps a host to its TXT strings.
	TXT map[string][]string
	// HostErr forces LookupHost to return the given error for a host,
	// overriding Hosts and Wildcards.
	HostErr map[string]error
	// Wildcards simulates wildcard DNS zones: a host not found in Hosts that
	// has suffix "."+zone resolves to the zone's answers. Keyed by zone (the
	// apex, e.g. "example.com"), so only names under that zone are affected.
	Wildcards map[string][]string
}

// Compile-time check that FakeResolver satisfies Resolver.
var _ Resolver = (*FakeResolver)(nil)

// LookupHost returns a host's A/AAAA answers. Precedence: HostErr, then Hosts,
// then a matching wildcard zone, then NXDOMAIN.
func (f *FakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if err, ok := f.HostErr[host]; ok {
		return nil, err
	}
	if ips, ok := f.Hosts[host]; ok {
		return ips, nil
	}
	for zone, ips := range f.Wildcards {
		if strings.HasSuffix(host, "."+zone) {
			return ips, nil
		}
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// LookupCNAME returns a host's canonical name, or "" if none is configured.
func (f *FakeResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	return f.CNAMEs[host], nil
}

// LookupNS returns a host's nameserver hosts.
func (f *FakeResolver) LookupNS(_ context.Context, host string) ([]string, error) {
	return f.NS[host], nil
}

// LookupMX returns a host's mail-exchange hosts.
func (f *FakeResolver) LookupMX(_ context.Context, host string) ([]string, error) {
	return f.MX[host], nil
}

// LookupTXT returns a host's TXT strings.
func (f *FakeResolver) LookupTXT(_ context.Context, host string) ([]string, error) {
	return f.TXT[host], nil
}
