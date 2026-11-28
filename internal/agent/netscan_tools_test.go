package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/llm"
	"github.com/lamcao/aipentest/internal/netscan"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/lamcao/aipentest/internal/recon"
	"github.com/lamcao/aipentest/internal/toolexec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ctStub is a canned netscan.HTTPDoer that returns a fixed crt.sh JSON body for
// any request, so CT discovery runs without touching the network.
type ctStub struct{ body string }

func (c ctStub) Do(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(c.body)),
		Header:     make(http.Header),
	}, nil
}

func findingOfClass(fs []finding.Finding, class string) *finding.Finding {
	for i := range fs {
		if fs[i].Class == class {
			return &fs[i]
		}
	}
	return nil
}

// TestRun_EnumerateDNSRecordsTakeover drives enumerate_dns end-to-end: a brute
// wordlist hit exercises the DNS path, a CT-discovered name (equal to the live
// httptest host, so CheckTakeover can reach it) with a dangling S3 CNAME
// produces a native-verified subdomain-takeover finding.
func TestRun_EnumerateDNSRecordsTakeover(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<Error><Code>NoSuchBucket</Code></Error>"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	host := u.Host // "127.0.0.1:PORT": carries the port CheckTakeover needs.

	w0 := netscan.DefaultWordlist()[0]
	bruteName := w0 + "." + host
	fake := &netscan.FakeResolver{
		Hosts: map[string][]string{
			host:      {"127.0.0.1"},
			bruteName: {"10.0.0.9"},
		},
		CNAMEs: map[string]string{
			host: "assets.mybucket.s3.us-east-1.amazonaws.com",
		},
	}
	ct := ctStub{body: `[{"name_value":"` + host + `"}]`}

	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 100)
	store := finding.NewStore()
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "enumerate_dns", nil)}},
		llm.Response{Text: "done"},
	)
	ag := New(p, eng, store, recon.Surface{}, nil, config.Budgets{}, pol, []string{host}, "", nil,
		NetworkOptions{EnableCT: true, Resolver: fake, CTDoer: ct}, PhaseOptions{})

	require.NoError(t, ag.Run(context.Background()))

	to := findingOfClass(store.List(), "subdomain-takeover")
	require.NotNil(t, to, "expected a subdomain-takeover finding in the store")
	assert.Equal(t, host, to.Endpoint)
	assert.False(t, to.Unverified, "native takeover finding must be verified")

	msg := toolMessages(p)
	assert.Contains(t, msg, bruteName, "DNS brute path should surface the discovered subdomain")
	assert.Contains(t, msg, `"takeovers_recorded":1`)
}

// TestRun_EnumerateDNSApexCNAMETakeover proves FOLD #5: the apex target host's
// own dangling CNAME is takeover-checked (not only subdomains / CT names).
func TestRun_EnumerateDNSApexCNAMETakeover(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<Error><Code>NoSuchBucket</Code></Error>"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	host := u.Host // "127.0.0.1:PORT"

	// Only the apex host resolves; it carries a dangling S3 CNAME. No brute hit,
	// no CT: the apex path is the only way this takeover is found.
	fake := &netscan.FakeResolver{
		Hosts:  map[string][]string{host: {"127.0.0.1"}},
		CNAMEs: map[string]string{host: "assets.mybucket.s3.us-east-1.amazonaws.com"},
	}
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 100)
	store := finding.NewStore()
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "enumerate_dns", nil)}},
		llm.Response{Text: "done"},
	)
	ag := New(p, eng, store, recon.Surface{}, nil, config.Budgets{}, pol, []string{host}, "", nil,
		NetworkOptions{EnableCT: false, Resolver: fake}, PhaseOptions{})

	require.NoError(t, ag.Run(context.Background()))

	to := findingOfClass(store.List(), "subdomain-takeover")
	require.NotNil(t, to, "expected an apex subdomain-takeover finding in the store")
	assert.Equal(t, host, to.Endpoint)
	assert.False(t, to.Unverified, "native takeover finding must be verified")
	assert.Contains(t, toolMessages(p), `"takeovers_recorded":1`)
}

// TestRun_EnumerateDNSDropsWildcardCTName proves FOLD #3: a CT-discovered name
// that resolves only into the wildcard set is a phantom and is neither recorded
// nor scanned.
func TestRun_EnumerateDNSDropsWildcardCTName(t *testing.T) {
	const host = "example.com"
	const realName = "real.example.com" // not in the wordlist; resolves off-wildcard
	fake := &netscan.FakeResolver{
		Hosts: map[string][]string{
			host:     {"9.9.9.9"},
			realName: {"8.8.8.8"}, // distinct from the wildcard IP => a true host
		},
		Wildcards: map[string][]string{host: {"1.2.3.4"}}, // every other *.example.com => 1.2.3.4
	}
	// One phantom CT name (resolves only into the wildcard set) and one real one.
	ct := ctStub{body: `[{"name_value":"phantom.example.com"},{"name_value":"` + realName + `"}]`}
	pol := policy.New(config.Scope{InScope: []string{host, "*." + host}}, config.PolicyConfig{})
	store := finding.NewStore()
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "enumerate_dns", nil)}},
		llm.Response{Text: "done"},
	)
	ag := New(p, httpengine.New(nil, pol, 100), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{"http://" + host}, "", nil, NetworkOptions{EnableCT: true, Resolver: fake, CTDoer: ct}, PhaseOptions{})

	require.NoError(t, ag.Run(context.Background()))

	msg := toolMessages(p)
	assert.Contains(t, msg, `"wildcard":true`, "the wildcard zone must be detected for the filter to apply")
	assert.Contains(t, msg, realName, "a CT name resolving off the wildcard set must survive")
	assert.NotContains(t, msg, "phantom.example.com", "a wildcard-phantom CT name must not be recorded")
	// The "not scanned" half: the phantom must not enter the scan set either.
	assert.NotContains(t, ag.discoveredHosts, "phantom.example.com")
	assert.Contains(t, ag.discoveredHosts, realName)
}

// TestRun_ScanPortsIncludesDiscoveredSubdomain proves FOLD #4: a subdomain found
// by enumerate_dns is resolved and scanned by a later scan_ports, not only the
// configured target hostnames.
func TestRun_ScanPortsIncludesDiscoveredSubdomain(t *testing.T) {
	w0 := netscan.DefaultWordlist()[0]
	sub := w0 + ".example.com"
	const subIP = "93.184.216.34"
	fake := &netscan.FakeResolver{Hosts: map[string][]string{
		"example.com": {"10.0.0.1"},
		sub:           {subIP},
	}}
	runner := &toolexec.FakeRunner{
		Avail:  map[string]bool{"nmap": true},
		Stdout: map[string][]byte{"nmap": []byte(`<nmaprun></nmaprun>`)},
	}
	pol := policy.New(config.Scope{InScope: []string{"example.com", "*.example.com"}}, config.PolicyConfig{})
	store := finding.NewStore()
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "enumerate_dns", nil)}},
		llm.Response{ToolCalls: []llm.ToolCall{call("2", "scan_ports", nil)}},
		llm.Response{Text: "done"},
	)
	ag := New(p, httpengine.New(nil, pol, 100), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{"example.com"}, "", runner, NetworkOptions{Resolver: fake}, PhaseOptions{})

	require.NoError(t, ag.Run(context.Background()))

	var argv []string
	for _, c := range runner.Calls {
		argv = append(argv, c...)
	}
	assert.Contains(t, strings.Join(argv, " "), subIP, "scan_ports should resolve and scan the discovered subdomain's IP")
}

// TestRun_ScanPortsRecordsSensitiveService drives scan_ports: a resolver maps
// the in-scope host to an in-scope IPv4, and a FakeRunner returns canned nmap
// XML with an open PostgreSQL port, yielding a verified exposed-service finding.
func TestRun_ScanPortsRecordsSensitiveService(t *testing.T) {
	const ip = "93.184.216.34"
	xml := `<?xml version="1.0"?><nmaprun><host>` +
		`<status state="up"/><address addr="` + ip + `" addrtype="ipv4"/>` +
		`<ports><port protocol="tcp" portid="5432"><state state="open"/>` +
		`<service name="postgresql" product="PostgreSQL DB" method="probed"/></port></ports>` +
		`</host></nmaprun>`

	fake := &netscan.FakeResolver{Hosts: map[string][]string{"db.example.com": {ip}}}
	runner := &toolexec.FakeRunner{
		Avail:  map[string]bool{"nmap": true},
		Stdout: map[string][]byte{"nmap": []byte(xml)},
	}
	pol := policy.New(config.Scope{InScope: []string{"db.example.com"}}, config.PolicyConfig{})
	store := finding.NewStore()
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "scan_ports", nil)}},
		llm.Response{Text: "done"},
	)
	ag := New(p, httpengine.New(nil, pol, 100), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{"db.example.com"}, "", runner, NetworkOptions{Resolver: fake}, PhaseOptions{})

	require.NoError(t, ag.Run(context.Background()))

	es := findingOfClass(store.List(), "exposed-service")
	require.NotNil(t, es, "expected an exposed-service finding in the store")
	assert.Equal(t, ip+":5432", es.Endpoint)
	assert.False(t, es.Unverified, "native port-scan finding must be verified")
}

// TestRun_NetworkToolsSkipGracefully proves both tools degrade cleanly: nmap
// absent, CT disabled, and a resolver that answers nothing. No findings, no
// crash, and the loop runs to completion.
func TestRun_NetworkToolsSkipGracefully(t *testing.T) {
	fake := &netscan.FakeResolver{} // every lookup is NXDOMAIN
	runner := &toolexec.FakeRunner{Avail: map[string]bool{}}
	pol := policy.New(config.Scope{InScope: []string{"a.test"}}, config.PolicyConfig{})
	store := finding.NewStore()
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "enumerate_dns", nil)}},
		llm.Response{ToolCalls: []llm.ToolCall{call("2", "scan_ports", nil)}},
		llm.Response{Text: "done"},
	)
	ag := New(p, httpengine.New(nil, pol, 100), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{"http://a.test"}, "", runner, NetworkOptions{EnableCT: false, Resolver: fake}, PhaseOptions{})

	require.NoError(t, ag.Run(context.Background()))
	assert.Empty(t, store.List(), "no findings should be recorded")
	assert.Equal(t, OutcomeCompleted, ag.Outcome())

	msg := toolMessages(p)
	assert.Contains(t, msg, `"skipped":true`, "scan_ports should report a skipped scan")
	assert.Contains(t, msg, `"takeovers_recorded":0`, "enumerate_dns should report no takeovers")
}
