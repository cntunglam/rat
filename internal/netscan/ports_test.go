package netscan

import (
	"context"
	"strings"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/toolexec"
	"github.com/stretchr/testify/require"
)

// hostXML wraps a set of <port> fragments in a single up host at addr.
func hostXML(addr, ports string) string {
	return `<host><status state="up"/><address addr="` + addr +
		`" addrtype="ipv4"/><ports>` + ports + `</ports></host>`
}

// nmapXML is a single-host nmaprun document.
func nmapXML(addr, ports string) []byte {
	return []byte(`<nmaprun>` + hostXML(addr, ports) + `</nmaprun>`)
}

// nmapXMLHosts is a multi-host nmaprun document.
func nmapXMLHosts(hosts ...string) []byte {
	return []byte(`<nmaprun>` + strings.Join(hosts, "") + `</nmaprun>`)
}

func portXML(proto, portid, state, name, product, version string) string {
	return portXMLm(proto, portid, state, name, product, version, "")
}

// portXMLm adds the nmap service detection "method" attr ("probed" | "table").
func portXMLm(proto, portid, state, name, product, version, method string) string {
	m := ""
	if method != "" {
		m = ` method="` + method + `"`
	}
	return `<port protocol="` + proto + `" portid="` + portid + `"><state state="` + state +
		`"/><service name="` + name + `" product="` + product + `" version="` + version + `"` + m + `/></port>`
}

// openScope allows any IP so tests exercise scanning, not scope filtering.
func openScope() *policy.Engine {
	return policy.New(config.Scope{InScope: []string{"0.0.0.0/0"}}, config.PolicyConfig{})
}

func fakeNmap(stdout []byte) *toolexec.FakeRunner {
	return &toolexec.FakeRunner{
		Avail:  map[string]bool{"nmap": true},
		Stdout: map[string][]byte{"nmap": stdout},
	}
}

func TestPortScan_FlagsSensitiveService(t *testing.T) {
	// A probe-confirmed (method="probed") sensitive service on a normal host is a
	// full-severity finding.
	t.Run("probe-confirmed is critical", func(t *testing.T) {
		xml := nmapXML("10.0.0.5", portXMLm("tcp", "5432", "open", "postgresql", "PostgreSQL DB", "14.2", "probed"))
		fr := fakeNmap(xml)

		got, skipped, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.5"}, ScanOpts{})
		require.NoError(t, err)
		require.False(t, skipped)
		require.Len(t, got, 1)
		require.Equal(t, "exposed-service", got[0].Class)
		require.Equal(t, "10.0.0.5:5432", got[0].Endpoint)
		require.Equal(t, "critical", got[0].Severity)
		require.Contains(t, strings.ToLower(got[0].Title), "postgresql")
		require.NotEmpty(t, got[0].Evidence)
		require.Contains(t, got[0].Evidence[0].Response.Body, "5432")
	})

	// The SAME postgres that nmap only GUESSED from the port (method="table", no
	// banner) on a NON-edge host is not probe-confirmed, so it is downgraded to
	// "low" and annotated as unverified — a bare open port is never critical.
	t.Run("table-guessed on non-edge host is low", func(t *testing.T) {
		xml := nmapXML("10.0.0.5", portXMLm("tcp", "5432", "open", "postgresql", "PostgreSQL DB", "14.2", "table"))
		fr := fakeNmap(xml)

		got, skipped, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.5"}, ScanOpts{})
		require.NoError(t, err)
		require.False(t, skipped)
		require.Len(t, got, 1)
		require.Equal(t, "10.0.0.5:5432", got[0].Endpoint)
		require.Equal(t, "low", got[0].Severity)
		require.Contains(t, strings.ToLower(got[0].Evidence[0].Note), "not banner-confirmed")
		require.Contains(t, got[0].Evidence[0].Note, "method=table")
	})
}

func TestPortScan_BareOpenPortNotFlagged(t *testing.T) {
	xml := nmapXML("10.0.0.5", portXML("tcp", "8080", "open", "http-proxy", "", ""))
	fr := fakeNmap(xml)

	got, skipped, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.5"}, ScanOpts{})
	require.NoError(t, err)
	require.False(t, skipped)
	require.Empty(t, got)
}

// edgeHostXML builds a 25-open-port edge host: 24 non-sensitive filler ports
// plus one redis described by the given detection method.
func edgeHostXML(redisMethod string) []byte {
	var b strings.Builder
	for p := 10000; p < 10024; p++ {
		b.WriteString(portXML("tcp", itoa(p), "open", "http", "", ""))
	}
	b.WriteString(portXMLm("tcp", "6379", "open", "redis", "Redis key-value store", "7.0.5", redisMethod))
	return nmapXML("10.0.0.9", b.String())
}

func TestPortScan_DowngradesLowConfidenceMatches(t *testing.T) {
	// Low-confidence (nmap only guessed redis from the port, method="table") on
	// an edge-fronted host => downgraded to "low" with the edge note.
	t.Run("table-guessed match on edge host is downgraded", func(t *testing.T) {
		fr := fakeNmap(edgeHostXML("table"))
		got, _, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.9"}, ScanOpts{})
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.Equal(t, "10.0.0.9:6379", got[0].Endpoint)
		require.Equal(t, "low", got[0].Severity)
		require.Contains(t, strings.ToLower(got[0].Evidence[0].Note), "edge")
	})

	// Probe-confirmed redis (a real banner) on the same edge host keeps its full
	// critical severity — a load balancer does not actually speak Redis.
	t.Run("probe-confirmed match on edge host keeps severity", func(t *testing.T) {
		fr := fakeNmap(edgeHostXML("probed"))
		got, _, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.9"}, ScanOpts{})
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.Equal(t, "10.0.0.9:6379", got[0].Endpoint)
		require.Equal(t, "critical", got[0].Severity)
	})
}

func TestPortScan_OracleTNSMatchOnly(t *testing.T) {
	// oracle-https is an HTTP server, not the DB listener: must NOT match.
	frHTTP := fakeNmap(nmapXML("10.0.0.5", portXMLm("tcp", "443", "open", "oracle-https", "Oracle HTTP Server", "12c", "probed")))
	got, _, err := PortScan(context.Background(), frHTTP, openScope(), []string{"10.0.0.5"}, ScanOpts{})
	require.NoError(t, err)
	require.Empty(t, got)

	// oracle-tns is the Oracle DB listener: must match critical.
	frTNS := fakeNmap(nmapXML("10.0.0.5", portXMLm("tcp", "1521", "open", "oracle-tns", "Oracle TNS listener", "11.2", "probed")))
	got, _, err = PortScan(context.Background(), frTNS, openScope(), []string{"10.0.0.5"}, ScanOpts{})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "critical", got[0].Severity)
	require.Contains(t, got[0].Title, "Oracle Database")
}

func TestPortScan_SkipsIPv6(t *testing.T) {
	// Host-only scope => CheckIP admits any IP; the v6 filter must still drop
	// them so nmap is never invoked.
	pol := policy.New(config.Scope{}, config.PolicyConfig{})
	fr := fakeNmap(nmapXML("::1", ""))

	got, skipped, err := PortScan(context.Background(), fr, pol, []string{"2001:db8::1", "::1"}, ScanOpts{})
	require.NoError(t, err)
	require.True(t, skipped)
	require.Empty(t, got)
	require.Empty(t, fr.Calls)
}

func TestPortScan_DeterministicOrder(t *testing.T) {
	// Two hosts, each with one sensitive service; findings must come back sorted
	// by IP then port regardless of map iteration order.
	xml := nmapXMLHosts(
		hostXML("10.0.0.9", portXMLm("tcp", "3306", "open", "mysql", "MySQL", "8.0", "probed")),
		hostXML("10.0.0.5", portXMLm("tcp", "5432", "open", "postgresql", "PostgreSQL DB", "14.2", "probed")),
	)
	fr := fakeNmap(xml)

	got, _, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.5", "10.0.0.9"}, ScanOpts{})
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, "10.0.0.5:5432", got[0].Endpoint)
	require.Equal(t, "10.0.0.9:3306", got[1].Endpoint)
}

func TestPortScan_SkipsWhenNmapAbsent(t *testing.T) {
	fr := &toolexec.FakeRunner{Avail: map[string]bool{"nmap": false}}

	got, skipped, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.5"}, ScanOpts{})
	require.NoError(t, err)
	require.True(t, skipped)
	require.Empty(t, got)
	require.Empty(t, fr.Calls)
}

func TestPortScan_RefusesOutOfScopeIP(t *testing.T) {
	pol := policy.New(config.Scope{
		InScope:    []string{"10.0.0.0/16"},
		OutOfScope: []string{"10.0.1.0/24"},
	}, config.PolicyConfig{})
	fr := fakeNmap(nmapXML("10.0.0.5", ""))

	ipA, ipB := "10.0.0.5", "10.0.1.9"
	_, _, err := PortScan(context.Background(), fr, pol, []string{ipA, ipB}, ScanOpts{})
	require.NoError(t, err)

	argv := strings.Join(flatten(fr.Calls), " ")
	require.Contains(t, argv, ipA)
	require.NotContains(t, argv, ipB)
}

func TestPortScan_MalformedXMLIgnored(t *testing.T) {
	fr := fakeNmap([]byte("this is not xml <<<>>>"))

	got, _, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.5"}, ScanOpts{})
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestPortScan_NonDestructiveFlags(t *testing.T) {
	fr := fakeNmap(nmapXML("10.0.0.5", ""))

	_, _, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.5"}, ScanOpts{})
	require.NoError(t, err)
	require.NotEmpty(t, fr.Calls)

	for _, call := range fr.Calls {
		argv := strings.Join(call, " ")
		require.Contains(t, argv, "-sT")
		require.Contains(t, argv, "-sV")
		require.Contains(t, argv, "--max-rate")
		require.NotContains(t, argv, "-A")
		require.NotContains(t, argv, "--script")
		require.NotContains(t, argv, "-sU")
	}
}

func TestPortScan_UDPFlagWhenPrivilegedRequested(t *testing.T) {
	orig := isPrivileged
	t.Cleanup(func() { isPrivileged = orig })

	// Privileged + opts.UDP => some invocation carries -sU.
	isPrivileged = func() bool { return true }
	fr := fakeNmap(nmapXML("10.0.0.5", ""))
	_, _, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.5"}, ScanOpts{UDP: true})
	require.NoError(t, err)
	require.Contains(t, strings.Join(flatten(fr.Calls), " "), "-sU")

	// Unprivileged + opts.UDP => UDP portion is skipped, no -sU, no error.
	isPrivileged = func() bool { return false }
	fr2 := fakeNmap(nmapXML("10.0.0.5", ""))
	_, _, err = PortScan(context.Background(), fr2, openScope(), []string{"10.0.0.5"}, ScanOpts{UDP: true})
	require.NoError(t, err)
	require.NotContains(t, strings.Join(flatten(fr2.Calls), " "), "-sU")
}

// A host that ignores ping probes must still be port-scanned: without -Pn nmap
// runs host discovery, marks such a host "down" and skips it entirely, which
// reads downstream as "scanned clean" — a false negative on a ping-filtered
// target. Every invocation (top-ports TCP, sensitive-ports TCP, full TCP, UDP)
// must therefore disable host discovery.
func TestBuildRuns_DisablesHostDiscovery(t *testing.T) {
	orig := isPrivileged
	t.Cleanup(func() { isPrivileged = orig })
	isPrivileged = func() bool { return true }

	cases := []struct {
		name string
		opts ScanOpts
	}{
		{"default", ScanOpts{}},
		{"full-tcp", ScanOpts{FullTCP: true}},
		{"udp", ScanOpts{UDP: true}},
	}
	for _, tc := range cases {
		runs := buildRuns([]string{"10.0.0.5"}, tc.opts)
		require.NotEmpty(t, runs, tc.name)
		for _, args := range runs {
			require.Contains(t, args, "-Pn", "%s: nmap must skip host discovery so a ping-filtered host is not silently skipped", tc.name)
			require.NotContains(t, args, "-sn", "%s: a ping-only scan proves nothing about open ports", tc.name)
		}
	}

	// The argv actually handed to the runner carries it too.
	fr := fakeNmap(nmapXML("10.0.0.5", ""))
	_, _, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.5"}, ScanOpts{UDP: true})
	require.NoError(t, err)
	require.NotEmpty(t, fr.Calls)
	for _, call := range fr.Calls {
		require.Contains(t, call, "-Pn")
	}
}

// --- small helpers ---

func flatten(calls [][]string) []string {
	var out []string
	for _, c := range calls {
		out = append(out, c...)
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
