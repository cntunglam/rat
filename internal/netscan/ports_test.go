package netscan

import (
	"context"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/lamcao/aipentest/internal/toolexec"
	"github.com/stretchr/testify/require"
)

// nmapXML wraps a set of <port> fragments in a single up host at addr.
func nmapXML(addr string, ports string) []byte {
	return []byte(`<nmaprun><host><status state="up"/><address addr="` + addr +
		`" addrtype="ipv4"/><ports>` + ports + `</ports></host></nmaprun>`)
}

func portXML(proto, portid, state, name, product, version string) string {
	return `<port protocol="` + proto + `" portid="` + portid + `"><state state="` + state +
		`"/><service name="` + name + `" product="` + product + `" version="` + version + `"/></port>`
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
	xml := nmapXML("10.0.0.5", portXML("tcp", "5432", "open", "postgresql", "PostgreSQL DB", "14.2"))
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
}

func TestPortScan_BareOpenPortNotFlagged(t *testing.T) {
	xml := nmapXML("10.0.0.5", portXML("tcp", "8080", "open", "http-proxy", "", ""))
	fr := fakeNmap(xml)

	got, skipped, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.5"}, ScanOpts{})
	require.NoError(t, err)
	require.False(t, skipped)
	require.Empty(t, got)
}

func TestPortScan_EdgeHostDowngradesNonSensitive(t *testing.T) {
	var b strings.Builder
	// 24 non-sensitive filler ports (10000..10023) + one sensitive redis = 25 open.
	for p := 10000; p < 10024; p++ {
		b.WriteString(portXML("tcp", itoa(p), "open", "http", "", ""))
	}
	b.WriteString(portXML("tcp", "6379", "open", "redis", "Redis key-value store", "7.0.5"))
	fr := fakeNmap(nmapXML("10.0.0.9", b.String()))

	got, _, err := PortScan(context.Background(), fr, openScope(), []string{"10.0.0.9"}, ScanOpts{})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "10.0.0.9:6379", got[0].Endpoint)
	require.Equal(t, "critical", got[0].Severity)
	require.Contains(t, strings.ToLower(got[0].Evidence[0].Note), "edge")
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
