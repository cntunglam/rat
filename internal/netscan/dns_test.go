package netscan

import (
	"context"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func subNames(subs []Subdomain) []string {
	out := make([]string, 0, len(subs))
	for _, s := range subs {
		out = append(out, s.Name)
	}
	sort.Strings(out)
	return out
}

func TestDNSEnumerate_FiltersWildcard(t *testing.T) {
	// Any *.host resolves to the wildcard IP; api.host resolves to a distinct
	// IP and must survive. junk.host is a phantom and must be dropped.
	fr := &FakeResolver{
		Hosts:     map[string][]string{"api.host": {"5.6.7.8"}},
		Wildcards: map[string][]string{"host": {"1.2.3.4"}},
	}
	res, err := DNSEnumerate(context.Background(), fr, "host", []string{"api", "junk"})
	require.NoError(t, err)
	assert.True(t, res.WildcardDetected)
	assert.Equal(t, []string{"api.host"}, subNames(res.Subdomains))
}

func TestDNSEnumerate_SubsetCheckRequiresAllIPs(t *testing.T) {
	// A hit sharing one IP with the wildcard but also having a distinct IP is
	// NOT a subset, so it must be kept. This pins the all-IPs subset rule.
	fr := &FakeResolver{
		Hosts: map[string][]string{
			"api.host":  {"1.2.3.4", "9.9.9.9"},
			"junk.host": {"1.2.3.4"},
		},
		Wildcards: map[string][]string{"host": {"1.2.3.4"}},
	}
	res, err := DNSEnumerate(context.Background(), fr, "host", []string{"api", "junk"})
	require.NoError(t, err)
	assert.True(t, res.WildcardDetected)
	assert.Equal(t, []string{"api.host"}, subNames(res.Subdomains))
}

func TestDNSEnumerate_SelfReferentialCNAMEStillPhantom(t *testing.T) {
	// A phantom under a wildcard whose CNAME is just itself (as the real
	// resolver returns) must still be dropped.
	fr := &FakeResolver{
		CNAMEs:    map[string]string{"junk.host": "junk.host."},
		Wildcards: map[string][]string{"host": {"1.2.3.4"}},
	}
	res, err := DNSEnumerate(context.Background(), fr, "host", []string{"junk"})
	require.NoError(t, err)
	assert.True(t, res.WildcardDetected)
	assert.Empty(t, res.Subdomains)
}

func TestDNSEnumerate_NoWildcardKeepsResolving(t *testing.T) {
	fr := &FakeResolver{
		Hosts: map[string][]string{
			"www.host": {"10.0.0.1"},
			"api.host": {"10.0.0.2"},
		},
	}
	res, err := DNSEnumerate(context.Background(), fr, "host", []string{"www", "api", "nope"})
	require.NoError(t, err)
	assert.False(t, res.WildcardDetected)
	assert.Equal(t, []string{"api.host", "www.host"}, subNames(res.Subdomains))
}

func TestDNSEnumerate_CollectsRecords(t *testing.T) {
	fr := &FakeResolver{
		Hosts:  map[string][]string{"host": {"10.0.0.5"}},
		CNAMEs: map[string]string{"host": "canonical.example.net."},
		NS:     map[string][]string{"host": {"ns1.example.net.", "ns2.example.net."}},
		MX:     map[string][]string{"host": {"mail.example.net."}},
		TXT:    map[string][]string{"host": {"v=spf1 include:example.net ~all"}},
	}
	res, err := DNSEnumerate(context.Background(), fr, "host", nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.0.5"}, res.Records["A"])
	assert.Equal(t, []string{"canonical.example.net"}, res.Records["CNAME"])
	assert.Equal(t, []string{"ns1.example.net.", "ns2.example.net."}, res.Records["NS"])
	assert.Equal(t, []string{"mail.example.net."}, res.Records["MX"])
	assert.Equal(t, []string{"v=spf1 include:example.net ~all"}, res.Records["TXT"])
}

func TestDNSEnumerate_CNAMESeedsCandidate(t *testing.T) {
	// The apex CNAME points to an in-zone name; its label must be seeded as a
	// candidate and resolved, even though it is not in words.
	fr := &FakeResolver{
		Hosts:  map[string][]string{"edge.host": {"10.0.0.9"}},
		CNAMEs: map[string]string{"host": "edge.host."},
	}
	res, err := DNSEnumerate(context.Background(), fr, "host", nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"edge.host"}, res.Records["CNAME"])
	require.Len(t, res.Subdomains, 1)
	assert.Equal(t, "edge.host", res.Subdomains[0].Name)
	assert.Equal(t, []string{"10.0.0.9"}, res.Subdomains[0].IPs)
}

func TestDNSEnumerate_ContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fr := &FakeResolver{Hosts: map[string][]string{"host": {"10.0.0.1"}}}
	_, err := DNSEnumerate(ctx, fr, "host", []string{"www"})
	assert.ErrorIs(t, err, context.Canceled)
}

func TestDNSEnumerate_ExposesWildcardIPs(t *testing.T) {
	// A wildcard zone resolves the random probes to a fixed IP; that IP must be
	// exposed in WildcardIPs so callers can filter externally sourced phantoms.
	fr := &FakeResolver{
		Hosts:     map[string][]string{"host": {"9.9.9.9"}},
		Wildcards: map[string][]string{"host": {"1.2.3.4"}},
	}
	res, err := DNSEnumerate(context.Background(), fr, "host", []string{"api"})
	require.NoError(t, err)
	assert.True(t, res.WildcardDetected)
	assert.Equal(t, []string{"1.2.3.4"}, res.WildcardIPs)
}

func TestIsWildcardPhantom(t *testing.T) {
	wc := []string{"1.2.3.4", "5.6.7.8"}
	assert.True(t, IsWildcardPhantom([]string{"1.2.3.4"}, wc), "subset of wildcard set is a phantom")
	assert.True(t, IsWildcardPhantom([]string{"1.2.3.4", "5.6.7.8"}, wc))
	assert.False(t, IsWildcardPhantom([]string{"1.2.3.4", "9.9.9.9"}, wc), "a distinct IP makes it real")
	assert.False(t, IsWildcardPhantom([]string{"1.2.3.4"}, nil), "no wildcard set => never a phantom")
}

func TestDefaultWordlist_NonEmpty(t *testing.T) {
	words := DefaultWordlist()
	assert.Greater(t, len(words), 100)
	seen := map[string]struct{}{}
	for _, w := range words {
		assert.NotEmpty(t, w, "wordlist must contain no blank entries")
		_, dup := seen[w]
		assert.False(t, dup, "wordlist must contain no duplicates: %q", w)
		seen[w] = struct{}{}
	}
}
