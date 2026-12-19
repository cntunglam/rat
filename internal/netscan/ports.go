package netscan

import (
	"context"
	"encoding/xml"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/toolexec"
)

// ScanOpts controls the breadth of a port scan. Both false (the default) scans
// the top-1000 TCP ports plus the curated sensitive-port list.
type ScanOpts struct {
	FullTCP bool // scan all 65535 TCP ports (-p-) instead of the top 1000.
	UDP     bool // additionally run a UDP scan (requires privilege; see isPrivileged).
}

// isPrivileged reports whether the process can send raw packets (needed for
// nmap -sU). It is a package var so tests can stub the privilege gate without
// actually running as root.
var isPrivileged = func() bool { return os.Geteuid() == 0 }

// edgePortThreshold is the open-port count above which a host is treated as an
// edge/CDN/load-balancer front. Such a host often
// answers on every probed port (the fronting device, not the origin), so its
// non-sensitive opens carry no signal and its sensitive findings are annotated.
const edgePortThreshold = 20

// sensitiveScanPorts is the curated TCP port list always handed to nmap in
// addition to the top-1000 sweep, so a sensitive service on an off-list port is
// still probed. It intentionally includes default database ports (matched in
// findings by service fingerprint) and infrastructure/management ports (matched
// by port number).
var sensitiveScanPorts = []int{
	1433, 1521, 3306, 5432, 5984, 6379, 9042, 9200, 9300, 11211, 27017, // databases
	2375, 2376, 2379, 2380, 5601, 6443, 9090, 10250, 15672, // infra / management
}

// udpScanPorts is the curated UDP port set probed when a privileged UDP scan is
// requested.
var udpScanPorts = []int{53, 123, 161, 11211}

// sensitiveService classifies an exposed service. A port qualifies when its
// service name/product contains any of names (case-insensitive) OR its TCP port
// number is in ports. names is empty for services only recognized by port.
type sensitiveService struct {
	title    string
	severity string
	names    []string
	ports    []int
}

// sensitiveServices is the starter classification table (one place, extensible).
// Critical entries come first so a database recognized by name is reported as
// critical even when it also sits on a port another rule lists. Database entries
// are name-only to avoid port collisions; infrastructure entries are port-only
// because nmap rarely fingerprints them by name.
var sensitiveServices = []sensitiveService{
	// critical — data stores
	{title: "MySQL", severity: "critical", names: []string{"mysql"}},
	{title: "PostgreSQL", severity: "critical", names: []string{"postgres"}},
	{title: "Redis", severity: "critical", names: []string{"redis"}},
	{title: "MongoDB", severity: "critical", names: []string{"mongod"}},
	{title: "Memcached", severity: "critical", names: []string{"memcached"}},
	{title: "Elasticsearch", severity: "critical", names: []string{"elasticsearch"}},
	{title: "Cassandra", severity: "critical", names: []string{"cassandra"}},
	{title: "CouchDB", severity: "critical", names: []string{"couchdb"}},
	// oracle-tns is the Oracle DB listener; bare "oracle" would mislabel Oracle
	// HTTP Server / WebLogic / GlassFish (whose product strings contain "oracle").
	{title: "Oracle Database", severity: "critical", names: []string{"oracle-tns"}},
	{title: "Microsoft SQL Server", severity: "critical", names: []string{"ms-sql", "mssql"}},
	// critical — infrastructure control planes (port-only)
	{title: "Docker Engine API", severity: "critical", ports: []int{2375, 2376}},
	{title: "Kubernetes API server", severity: "critical", ports: []int{6443}},
	{title: "Kubelet API", severity: "critical", ports: []int{10250}},
	{title: "etcd", severity: "critical", ports: []int{2379, 2380}},
	// high — management/observability
	{title: "RabbitMQ", severity: "high", names: []string{"rabbitmq"}, ports: []int{15672}},
	{title: "Kibana", severity: "high", names: []string{"kibana"}, ports: []int{5601}},
	{title: "Grafana", severity: "high", names: []string{"grafana"}},
	{title: "Jenkins", severity: "high", names: []string{"jenkins"}},
	{title: "Prometheus", severity: "high", names: []string{"prometheus"}, ports: []int{9090}},
	{title: "Elasticsearch HTTP", severity: "high", ports: []int{9200}},
}

// --- nmap -oX XML model (only the fields we consume) ---

type nmapRun struct {
	XMLName xml.Name   `xml:"nmaprun"`
	Hosts   []nmapHost `xml:"host"`
}

type nmapHost struct {
	Status struct {
		State string `xml:"state,attr"`
	} `xml:"status"`
	Addresses []struct {
		Addr     string `xml:"addr,attr"`
		AddrType string `xml:"addrtype,attr"`
	} `xml:"address"`
	Ports struct {
		Port []nmapPort `xml:"port"`
	} `xml:"ports"`
}

type nmapPort struct {
	Protocol string `xml:"protocol,attr"`
	PortID   string `xml:"portid,attr"`
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Name    string `xml:"name,attr"`
		Product string `xml:"product,attr"`
		Version string `xml:"version,attr"`
		// Method is how nmap identified the service: "probed" (a real banner was
		// matched) or "table" (guessed from the port number, no banner).
		Method string `xml:"method,attr"`
	} `xml:"service"`
}

// openPort is a deduplicated open port on a single host.
type openPort struct {
	proto   string
	port    int
	name    string
	product string
	version string
	method  string // nmap service detection method: "probed" or "table".
}

// PortScan runs an edge-aware, non-aggressive nmap scan over the in-scope IPs
// and reports only credible exposed-service findings. A bare open port is never
// a finding; only an open port matching the sensitiveServices table is emitted.
//
// It returns skipped=true (and no findings/error) when nmap is unavailable or no
// IP passes scope. It performs several nmap invocations because a single -p
// cannot union the top-ports sweep with the sensitive-port list; results are
// merged and deduplicated per host. A non-zero nmap exit whose stdout still
// parses is honored (toolexec returns stdout on error); an error is returned
// only when nothing parsed and at least one invocation errored. Malformed XML is
// skipped without crashing.
func PortScan(ctx context.Context, r toolexec.Runner, pol *policy.Engine, ips []string, opts ScanOpts) ([]finding.Finding, bool, error) {
	if !r.Available("nmap") {
		return nil, true, nil
	}

	var scoped []string
	for _, ip := range ips {
		if !pol.CheckIP(ip) {
			continue
		}
		// IPv6 is a non-goal: nmap needs -6 for v6 targets, which buildRuns does
		// not pass, so a v6 IP would be silently skipped and look "scanned clean".
		// Drop v6 addresses outright instead.
		if parsed := net.ParseIP(ip); parsed == nil || parsed.To4() == nil {
			continue
		}
		scoped = append(scoped, ip)
	}
	if len(scoped) == 0 {
		return nil, true, nil
	}

	// Merge open ports across every invocation, deduplicated per (ip, proto, port).
	merged := map[string]map[string]openPort{}
	anyParsed := false
	var firstErr error

	for _, args := range buildRuns(scoped, opts) {
		stdout, _, runErr := r.Run(ctx, "nmap", args...)
		if runErr != nil && firstErr == nil {
			firstErr = runErr
		}
		var run nmapRun
		if err := xml.Unmarshal(stdout, &run); err != nil {
			continue // malformed / empty output from this invocation: skip it.
		}
		anyParsed = true
		for _, h := range run.Hosts {
			if h.Status.State != "" && h.Status.State != "up" {
				continue
			}
			ip := hostIP(h)
			if ip == "" {
				continue
			}
			byPort := merged[ip]
			if byPort == nil {
				byPort = map[string]openPort{}
				merged[ip] = byPort
			}
			for _, p := range h.Ports.Port {
				if p.State.State != "open" {
					continue
				}
				pid, err := strconv.Atoi(p.PortID)
				if err != nil {
					continue
				}
				key := p.Protocol + "/" + p.PortID
				byPort[key] = openPort{
					proto:   p.Protocol,
					port:    pid,
					name:    p.Service.Name,
					product: p.Service.Product,
					version: p.Service.Version,
					method:  p.Service.Method,
				}
			}
		}
	}

	if !anyParsed {
		if firstErr != nil {
			return nil, false, firstErr
		}
		return nil, false, nil // malformed XML, no run error: skip, no findings.
	}

	var findings []finding.Finding
	for ip, byPort := range merged {
		edge := len(byPort) > edgePortThreshold
		for _, p := range byPort {
			svc, matchedByName, desc, ok := classify(p)
			if !ok {
				continue // bare / non-sensitive open port is never a finding.
			}
			// A match is reported at full table severity ONLY when it is
			// probe-confirmed: nmap matched a real -sV banner (method "probed")
			// against a sensitive service name. A bare open port is never a
			// finding; likewise a service nmap merely GUESSED from the port number
			// (method "table"/empty, no banner) or a port-only match is not
			// evidence of that service, so it is downgraded to "low" on EVERY host
			// — not just edge hosts — and annotated as unverified.
			probeConfirmed := matchedByName && p.method == "probed"
			downgrade := !probeConfirmed
			findings = append(findings, buildFinding(ip, p, svc, desc, edge, downgrade))
		}
	}
	// Deterministic order: map iteration is random, so sort by IP then port.
	slices.SortFunc(findings, func(a, b finding.Finding) int {
		ai, ap := splitEndpoint(a.Endpoint)
		bi, bp := splitEndpoint(b.Endpoint)
		if c := strings.Compare(ai, bi); c != 0 {
			return c
		}
		return ap - bp
	})
	return findings, false, nil
}

// buildRuns assembles the per-invocation argument lists. The base is
// deliberately non-aggressive and rate-limited: a TCP connect scan with light
// service/version detection, no host discovery (-Pn: every target is scanned
// even when it ignores ping probes, so a ping-filtered host cannot be silently
// skipped and reported as clean), no scripts, no OS/aggressive probing.
func buildRuns(ips []string, opts ScanOpts) [][]string {
	base := []string{"-sT", "-sV", "-Pn", "-n", "-oX", "-", "--max-rate", "100", "-T3", "--version-intensity", "2"}
	mk := func(portFlags ...string) []string {
		args := append([]string{}, base...)
		args = append(args, portFlags...)
		return append(args, ips...)
	}

	var runs [][]string
	if opts.FullTCP {
		runs = append(runs, mk("-p-"))
	} else {
		// nmap cannot union --top-ports with an explicit -p in one call, so the
		// sensitive ports go in a second invocation.
		runs = append(runs, mk("--top-ports", "1000"))
		runs = append(runs, mk("-p", portCSV(sensitiveScanPorts)))
	}

	if opts.UDP && isPrivileged() {
		udp := []string{"-sU", "-sV", "-Pn", "-n", "-oX", "-", "--max-rate", "100", "-T3", "--version-intensity", "2", "-p", portCSV(udpScanPorts)}
		runs = append(runs, append(udp, ips...))
	}
	return runs
}

// classify matches an open port against the sensitiveServices table. It returns
// the matched rule, whether the match was by service name/product (matchedByName
// — as opposed to by port number), a human description of what matched, and
// whether anything matched. Port-number rules apply only to TCP.
func classify(p openPort) (svc sensitiveService, matchedByName bool, desc string, ok bool) {
	svcText := strings.ToLower(p.name + " " + p.product)
	for _, s := range sensitiveServices {
		for _, n := range s.names {
			if strings.Contains(svcText, n) {
				return s, true, fmt.Sprintf("service fingerprint %q", strings.TrimSpace(p.name+" "+p.product)), true
			}
		}
		if p.proto == "tcp" {
			for _, port := range s.ports {
				if port == p.port {
					return s, false, fmt.Sprintf("well-known %s port %d", s.title, p.port), true
				}
			}
		}
	}
	return sensitiveService{}, false, "", false
}

func buildFinding(ip string, p openPort, svc sensitiveService, desc string, edge, downgrade bool) finding.Finding {
	endpoint := fmt.Sprintf("%s:%d", ip, p.port)
	severity := svc.severity
	note := fmt.Sprintf("nmap found %s exposed on %s (matched by %s).", svc.title, endpoint, desc)
	switch {
	case downgrade:
		severity = "low"
		method := p.method
		if method == "" {
			method = "none"
		}
		note += fmt.Sprintf(" Service not banner-confirmed (nmap method=%s); port open but service identity unverified — verify manually.", method)
		if edge {
			note += fmt.Sprintf(" Host %s is also edge-fronted (more than %d open ports), so this is likely edge/LB noise.", ip, edgePortThreshold)
		}
	case edge:
		note += fmt.Sprintf(" Host %s is edge-fronted (more than %d open ports), but this service is probe-confirmed; verify it is the origin and not the fronting device.", ip, edgePortThreshold)
	}
	return finding.Finding{
		Title:       fmt.Sprintf("Exposed %s on %s", svc.title, endpoint),
		Class:       "exposed-service",
		Severity:    severity,
		Endpoint:    endpoint,
		Consequence: fmt.Sprintf("%s is reachable on %s. A %s service exposed to the network can leak or allow tampering with its data and is a common initial-access or lateral-movement target.", svc.title, endpoint, svc.title),
		Remediation: fmt.Sprintf("Restrict access to %s so it is reachable only from trusted hosts (firewall / security group / bind to a private interface) and require authentication; do not expose it directly to the network.", endpoint),
		Evidence: []finding.Evidence{{
			Response: finding.CapturedResponse{Body: portDetail(p)},
			Note:     note,
		}},
	}
}

// portDetail renders the nmap port/service line for evidence.
func portDetail(p openPort) string {
	detail := fmt.Sprintf("%s/%d open", p.proto, p.port)
	if p.name != "" {
		detail += " " + p.name
	}
	if p.product != "" {
		detail += " (" + p.product
		if p.version != "" {
			detail += " " + p.version
		}
		detail += ")"
	} else if p.version != "" {
		detail += " " + p.version
	}
	return detail
}

// hostIP returns the IPv4 address of a host, falling back to the first address.
func hostIP(h nmapHost) string {
	for _, a := range h.Addresses {
		if a.AddrType == "ipv4" {
			return a.Addr
		}
	}
	if len(h.Addresses) > 0 {
		return h.Addresses[0].Addr
	}
	return ""
}

// splitEndpoint splits an "ip:port" endpoint into its IP and numeric port.
func splitEndpoint(ep string) (string, int) {
	i := strings.LastIndex(ep, ":")
	if i < 0 {
		return ep, 0
	}
	port, _ := strconv.Atoi(ep[i+1:])
	return ep[:i], port
}

func portCSV(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}
