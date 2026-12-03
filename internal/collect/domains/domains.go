// Package domains is the "domains" connector: it builds the set of hosts
// the user owns (apex domains, listed hosts, CIDR ranges, targets handed
// over by other connectors, certificate SANs, and Certificate Transparency
// when the user opts in) and runs the read-only network probes against
// them: TLS (versions, cipher suites, key exchange, certificates, TLS 1.2
// DHE), SSH, OIDC/JWKS, SAML metadata and, opt-in, IKEv2.
//
// Ownership rule: a name is probed only if it is under an apex the user
// entered, or the user listed it, or another connector found it in the
// user's own account (a connector.Target). Names that turn up elsewhere
// (certificate SANs outside every apex) are reported in a note and never
// probed.
package domains

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/collect/external"
	"github.com/mvdmanish4/pq-inventory/internal/collect/ike"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/discover"
)

// Kind is the connector kind name.
const Kind = "domains"

// Config keys.
const (
	KeyApexes   = "apexes"
	KeyHosts    = "hosts"
	KeyCIDRs    = "cidrs"
	KeyCTLookup = "ct_lookup"
	KeyProbeIKE = "probe_ike"
	KeySAMLURLs = "saml_urls"
)

const (
	probeIKE = "ike"

	// maxSANRounds bounds how often newly found SANs are probed for more.
	maxSANRounds = 3
	// maxDiscovered bounds the names added by SAN expansion.
	maxDiscovered = 2000
	// resolveConcurrency bounds parallel DNS lookups and CIDR port checks.
	resolveConcurrency = 16
	portCheckTimeout   = 1500 * time.Millisecond
)

func init() {
	connector.Register(connector.Kind{Name: Kind, Guide: Guide, New: New})
}

// Connector implements connector.Connector and connector.TargetConsumer.
type Connector struct {
	apexes   []string
	hosts    []string
	cidrs    []string
	samlURLs []string
	ctLookup bool
	ikeOn    bool

	scanner  *external.Scanner
	resolver *discover.Resolver
	ct       *discover.CT
	limiter  *discover.Limiter
	ikeScan  func(ctx context.Context, host, port string, opt ike.Options) ([]asset.CryptoAsset, []asset.Note, error)
	// portOpen says whether a TCP port answers; used for CIDR hosts so that
	// silent addresses cost one short connect instead of a full probe.
	portOpen func(ctx context.Context, addr string) bool

	mu      sync.Mutex
	targets []connector.Target
}

// New builds a connector from a stored connection. It makes no network
// calls.
func New(c connector.Connection, d connector.Deps) (connector.Connector, error) {
	cfg := c.Config
	dc := &Connector{
		ctLookup: truthy(cfg[KeyCTLookup]),
		ikeOn:    truthy(cfg[KeyProbeIKE]),
		scanner:  external.New(),
		resolver: &discover.Resolver{},
		ct:       &discover.CT{HTTP: d.HTTP},
		limiter:  discover.NewLimiter(discover.DefaultHostsPerSecond),
		ikeScan:  ike.Scan,
	}
	dc.portOpen = func(ctx context.Context, addr string) bool {
		d := net.Dialer{Timeout: portCheckTimeout}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}
	for _, a := range splitList(cfg[KeyApexes]) {
		h := discover.CleanHost(stripURL(a))
		if h == "" || !strings.Contains(h, ".") || net.ParseIP(h) != nil {
			return nil, fmt.Errorf("domains: %q is not a domain name (enter an apex such as example.com)", a)
		}
		dc.apexes = appendUnique(dc.apexes, h)
	}
	for _, h := range splitList(cfg[KeyHosts]) {
		if _, err := parseHost(h); err != nil {
			return nil, fmt.Errorf("domains: %w", err)
		}
		dc.hosts = appendUnique(dc.hosts, h)
	}
	for _, r := range splitList(cfg[KeyCIDRs]) {
		if _, err := discover.ExpandCIDR(r, 0); err != nil {
			return nil, fmt.Errorf("domains: %w", err)
		}
		dc.cidrs = appendUnique(dc.cidrs, r)
	}
	for _, u := range splitList(cfg[KeySAMLURLs]) {
		pu, err := url.Parse(u)
		if err != nil || pu.Host == "" || pu.Scheme != "https" && pu.Scheme != "http" {
			return nil, fmt.Errorf("domains: %q is not a SAML metadata URL (it must start with https://)", u)
		}
		dc.samlURLs = appendUnique(dc.samlURLs, u)
	}
	return dc, nil
}

// Kind returns "domains".
func (c *Connector) Kind() string { return Kind }

// SetTargets receives the hosts other connectors found in the user's own
// accounts. They are owned by definition and are probed on the next
// Collect.
func (c *Connector) SetTargets(ts []connector.Target) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.targets = append([]connector.Target{}, ts...)
}

// item is one probe to run, with how the endpoint was found.
type item struct {
	probe    string // external.Probe* or probeIKE
	host     string
	port     string
	sni      string
	url      string
	exposure asset.Exposure // from a connector target; empty = ask DNS
	source   string
}

func (it item) key() string {
	return strings.Join([]string{it.probe, it.host, it.port, it.sni, it.url}, "|")
}

// parseHost turns a listed host into probes: "host" (TLS on 443, SSH on 22,
// JWKS), "host:port" (TLS on that port), "ssh://host[:port]" and
// "ike://host[:port]".
func parseHost(s string) ([]item, error) {
	if rest, ok := strings.CutPrefix(strings.TrimSpace(s), "ike://"); ok {
		host, port, err := net.SplitHostPort(rest)
		if err != nil {
			host, port = strings.Trim(rest, "[]"), ""
		}
		if host == "" || strings.ContainsAny(host, " /\\@") {
			return nil, fmt.Errorf("invalid host %q", s)
		}
		return []item{{probe: probeIKE, host: host, port: port}}, nil
	}
	t, err := external.ParseTarget(s, true, true)
	if err != nil {
		return nil, err
	}
	if net.ParseIP(t.Host) == nil && discover.CleanHost(t.Host) == "" {
		return nil, fmt.Errorf("invalid host %q", s)
	}
	var out []item
	if t.TLS {
		out = append(out, item{probe: external.ProbeTLS, host: t.Host, port: t.Port})
	}
	if t.SSH {
		port := "22"
		if !t.TLS && t.Port != "" {
			port = t.Port
		}
		out = append(out, item{probe: external.ProbeSSH, host: t.Host, port: port})
	}
	if t.JWKS {
		out = append(out, item{probe: external.ProbeJWKS, host: t.Host})
	}
	return out, nil
}

// run is the state of one Collect.
type run struct {
	c          *Connector
	seen       map[string]bool // item keys already queued
	names      map[string]bool // host names already considered
	notes      []asset.Note
	assets     []asset.CryptoAsset
	assetIDs   map[string]bool
	discovered []connector.Target
	res        map[string]discover.Resolution
}

func (r *run) note(target, probe, format string, args ...any) {
	r.notes = append(r.notes, asset.Note{Target: target, Probe: probe, Detail: fmt.Sprintf(format, args...)})
}

func (r *run) queue(batch *[]item, it item) {
	if r.seen[it.key()] {
		return
	}
	r.seen[it.key()] = true
	r.names[strings.ToLower(it.host)] = true
	*batch = append(*batch, it)
}

// discoveredName queues the default probes for a name found by discovery.
// SSH is not probed on discovered names: most are web endpoints, and a
// closed port 22 costs a full timeout each.
func (r *run) discoveredName(batch *[]item, name, source string) {
	if r.names[name] {
		return
	}
	r.queue(batch, item{probe: external.ProbeTLS, host: name, port: "443", source: source})
	r.queue(batch, item{probe: external.ProbeJWKS, host: name, source: source})
	r.discovered = append(r.discovered, connector.Target{Host: name, Port: "443", Probe: external.ProbeTLS, Source: source})
}

// Collect builds the target set and probes it. Unreachable hosts and
// skipped steps become notes; Collect itself does not fail.
func (c *Connector) Collect(ctx context.Context) (connector.Result, error) {
	c.mu.Lock()
	targets := append([]connector.Target{}, c.targets...)
	c.mu.Unlock()
	r := &run{c: c, seen: map[string]bool{}, names: map[string]bool{}, assetIDs: map[string]bool{}, res: map[string]discover.Resolution{}}
	var batch []item

	for _, a := range c.apexes {
		its, _ := parseHost(a)
		for _, it := range its {
			it.source = "apex domain"
			r.queue(&batch, it)
		}
	}
	for _, h := range c.hosts {
		its, err := parseHost(h)
		if err != nil {
			r.note(h, "domains", "%v", err)
			continue
		}
		for _, it := range its {
			it.source = "listed host"
			r.queue(&batch, it)
		}
	}
	for _, u := range c.samlURLs {
		r.queue(&batch, item{probe: external.ProbeSAML, url: u, host: urlHost(u), source: "listed SAML metadata URL"})
	}
	// Targets from other connectors: hosts in the user's own accounts.
	for _, t := range targets {
		it := item{probe: valueOr(t.Probe, external.ProbeTLS), host: strings.TrimSpace(t.Host), port: t.Port, sni: t.SNI,
			url: t.URL, exposure: t.Exposure, source: valueOr(t.Source, "connector target")}
		switch it.probe {
		case external.ProbeTLS:
			it.port = valueOr(it.port, "443")
		case external.ProbeSSH:
			it.port = valueOr(it.port, "22")
		case external.ProbeSAML, external.ProbeJWKS:
			if it.host == "" {
				it.host = urlHost(it.url)
			}
		case probeIKE:
		default:
			r.note(t.Host, it.probe, "unknown probe %q from %s; skipped", it.probe, it.source)
			continue
		}
		if it.host == "" || it.probe == external.ProbeSAML && it.url == "" {
			r.note(t.Host+t.URL, it.probe, "target from %s has no host or URL; skipped", it.source)
			continue
		}
		r.queue(&batch, it)
	}
	// Certificate Transparency, only when the user turned it on.
	if c.ctLookup {
		for _, a := range c.apexes {
			names, truncated, err := c.ct.Lookup(ctx, a)
			if err != nil {
				r.note(a, "ct", "Certificate Transparency lookup failed: %v", err)
				continue
			}
			before := len(batch)
			for _, n := range names {
				r.discoveredName(&batch, n, "crt.sh")
			}
			detail := fmt.Sprintf("Certificate Transparency (crt.sh, a third party that was sent the name %s) lists %d names under it; %d were new.", a, len(names), (len(batch)-before)/2)
			if truncated {
				detail += fmt.Sprintf(" The list was cut at %d names.", len(names))
			}
			r.note(a, "ct", "%s", detail)
		}
	}
	r.expandCIDRs(ctx, &batch)

	var notOwned []string
	for round := 0; len(batch) > 0 && ctx.Err() == nil; round++ {
		found := r.probe(ctx, batch)
		batch = nil
		for _, name := range discover.SANs(found) {
			if r.names[name] {
				continue
			}
			if !discover.Owned(name, c.apexes) {
				r.names[name] = true
				notOwned = append(notOwned, name)
				continue
			}
			if round+1 >= maxSANRounds || len(r.discovered) >= maxDiscovered {
				r.names[name] = true
				r.note(name, "discover", "found in a certificate but not probed: the discovery limit was reached")
				continue
			}
			r.discoveredName(&batch, name, "certificate SAN")
		}
	}
	if len(notOwned) > 0 {
		sort.Strings(notOwned)
		shown := notOwned
		more := ""
		if len(shown) > 20 {
			shown, more = shown[:20], fmt.Sprintf(" and %d more", len(notOwned)-20)
		}
		r.note("domains", "discover", "%d name(s) appear in your certificates but are not under an apex you entered, so they were not probed: %s%s. Add the apex if it is yours.",
			len(notOwned), strings.Join(shown, ", "), more)
	}
	for i := range r.discovered {
		if res, ok := r.res[r.discovered[i].Host]; ok {
			r.discovered[i].Exposure = res.Exposure
		}
	}
	sort.SliceStable(r.assets, func(i, j int) bool { return r.assets[i].Location < r.assets[j].Location })
	sort.SliceStable(r.notes, func(i, j int) bool { return r.notes[i].Target < r.notes[j].Target })
	return connector.Result{Assets: r.assets, Notes: r.notes, Targets: r.discovered}, nil
}

// expandCIDRs turns CIDR ranges into TLS and SSH probes for the addresses
// that answer on 443 or 22, at no more than the limiter's rate.
func (r *run) expandCIDRs(ctx context.Context, batch *[]item) {
	c := r.c
	for _, cidr := range c.cidrs {
		addrs, err := discover.ExpandCIDR(cidr, 0)
		if err != nil {
			r.note(cidr, "cidr", "%v", err)
			continue
		}
		var (
			mu    sync.Mutex
			wg    sync.WaitGroup
			open  []item
			hosts = map[string]bool{}
		)
		sem := make(chan struct{}, resolveConcurrency)
		for _, a := range addrs {
			if c.limiter.Wait(ctx) != nil {
				break
			}
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				ip := a.String()
				for _, p := range []struct{ port, probe string }{{"443", external.ProbeTLS}, {"22", external.ProbeSSH}} {
					if c.portOpen(ctx, net.JoinHostPort(ip, p.port)) {
						mu.Lock()
						open = append(open, item{probe: p.probe, host: ip, port: p.port, source: "CIDR " + cidr})
						hosts[ip] = true
						mu.Unlock()
					}
				}
			}()
		}
		wg.Wait()
		sort.Slice(open, func(i, j int) bool { return open[i].key() < open[j].key() })
		for _, it := range open {
			r.queue(batch, it)
			r.discovered = append(r.discovered, connector.Target{Host: it.host, Port: it.port, Probe: it.probe, Source: it.source})
		}
		r.note(cidr, "cidr", "%d of %d addresses answer on TCP 443 or 22 and were probed.", len(hosts), len(addrs))
	}
}

// probe resolves the batch's hosts, runs its probes and records the
// results. It returns the assets of this batch, for SAN expansion.
func (r *run) probe(ctx context.Context, batch []item) []asset.CryptoAsset {
	c := r.c
	// DNS: exposure and CNAME for every host not yet resolved.
	var toResolve []string
	for _, it := range batch {
		if _, ok := r.res[it.host]; !ok && it.host != "" {
			r.res[it.host] = discover.Resolution{}
			toResolve = append(toResolve, it.host)
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, resolveConcurrency)
	for _, h := range toResolve {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res := c.resolver.Resolve(ctx, h)
			mu.Lock()
			r.res[h] = res
			mu.Unlock()
		}()
	}
	wg.Wait()

	var probes []external.Probe
	var ikeItems []item
	unresolved := map[string]bool{}
	for _, it := range batch {
		res := r.res[it.host]
		if res.Err != nil && it.probe != external.ProbeSAML && !(it.probe == external.ProbeJWKS && it.url != "") {
			if !unresolved[it.host] {
				unresolved[it.host] = true
				r.note(it.host, "dns", "does not resolve (%s); not probed", it.source)
			}
			continue
		}
		exp, attrs := exposureFor(it, res)
		if it.probe == probeIKE {
			ikeItems = append(ikeItems, it)
			continue
		}
		p := external.Probe{Kind: it.probe, Host: it.host, Port: it.port, SNI: it.sni, URL: it.url, Exposure: exp, Attributes: attrs}
		if it.probe == external.ProbeTLS && res.ThirdParty() {
			// The provider terminates TLS: its settings are not the user's.
			p.Product = res.Vendor
			attrs["third_party_hosted"] = "true"
			attrs["upgrade_blocked"] = fmt.Sprintf("TLS for this name is terminated by %s (CNAME %s); its TLS settings are the provider's", res.Vendor, res.CNAME)
		}
		probes = append(probes, p)
	}
	found, notes := c.scanner.RunProbes(ctx, probes)
	r.notes = append(r.notes, notes...)

	// IKE: opt-in, and only for ike:// hosts and targets marked "ike".
	if len(ikeItems) > 0 && !c.ikeOn {
		hosts := make([]string, len(ikeItems))
		for i, it := range ikeItems {
			hosts[i] = it.host
		}
		r.note("domains", probeIKE, "IKE probing is off (probe_ike), so %d VPN endpoint(s) were not probed: %s", len(hosts), strings.Join(hosts, ", "))
	} else {
		for _, it := range ikeItems {
			if ctx.Err() != nil {
				break
			}
			exp, attrs := exposureFor(it, r.res[it.host])
			as, ns, err := c.ikeScan(ctx, it.host, valueOr(it.port, "500"), ike.Options{})
			r.notes = append(r.notes, ns...)
			if err != nil {
				r.note(net.JoinHostPort(it.host, valueOr(it.port, "500")), probeIKE, "%v", err)
			}
			for _, a := range as {
				if a.Exposure == "" || a.Exposure == asset.ExposureUnknown {
					a.Exposure = exp
				}
				if a.Attributes == nil {
					a.Attributes = map[string]string{}
				}
				for k, v := range attrs {
					if _, set := a.Attributes[k]; !set {
						a.Attributes[k] = v
					}
				}
				found = append(found, a)
			}
		}
	}
	for _, a := range found {
		if !r.assetIDs[a.ID] {
			r.assetIDs[a.ID] = true
			r.assets = append(r.assets, a)
		}
	}
	return found
}

// exposureFor picks the exposure of an endpoint: what the connector that
// found it said, else what DNS shows. The attribute exposure_source says
// which ("load balancer EXTERNAL", "public DNS A record", "private IP").
func exposureFor(it item, res discover.Resolution) (asset.Exposure, map[string]string) {
	attrs := map[string]string{"discovered_via": it.source}
	exp := res.Exposure
	if it.exposure != "" && it.exposure != asset.ExposureUnknown {
		exp = it.exposure
		attrs["exposure_source"] = it.source
	} else if res.ExposureSource != "" {
		attrs["exposure_source"] = res.ExposureSource
	}
	if exp == "" {
		exp = asset.ExposureUnknown
	}
	if res.CNAME != "" {
		attrs["cname"] = res.CNAME
	}
	return exp, attrs
}

// Check resolves the apexes and validates the settings. It probes nothing.
func (c *Connector) Check(ctx context.Context) []connector.Problem {
	var out []connector.Problem
	c.mu.Lock()
	nTargets := len(c.targets)
	c.mu.Unlock()
	if len(c.apexes)+len(c.hosts)+len(c.cidrs)+len(c.samlURLs)+nTargets == 0 {
		out = append(out, connector.Problem{
			Detail: "No apex domain, host, CIDR range or SAML URL is set, so only hosts found by other connections will be probed.",
			Fix:    "Add an apex domain you own, such as example.com.",
		})
	}
	for _, a := range c.apexes {
		if c.resolver.Resolve(ctx, a).Err == nil || c.resolver.Resolve(ctx, "www."+a).Err == nil {
			continue
		}
		out = append(out, connector.Problem{
			Detail: fmt.Sprintf("%s does not resolve in DNS (neither the apex nor www.%s).", a, a),
			Fix:    "Check the spelling. If the domain only has other records, list its hosts in the hosts field.",
		})
	}
	if c.ctLookup {
		out = append(out, connector.Problem{
			Detail: "Warning: Certificate Transparency lookup is on. Each scan sends your apex domain names (" + strings.Join(c.apexes, ", ") + ") to crt.sh, a third-party service. Nothing else leaves your network except the probes of your own hosts.",
			Fix:    "No action needed if that is acceptable. Set ct_lookup to false to keep scans fully local.",
		})
	}
	return out
}

// Guide describes the connect form and what each probe sends.
func Guide() connector.SetupGuide {
	return connector.SetupGuide{
		Kind:    Kind,
		Title:   "Domains and networks",
		Summary: "Probes the hosts you own from the outside, with no credentials: TLS, SSH, token-signing keys, SAML metadata and, if you turn it on, IPsec VPN gateways. Every probe is read-only and stops before any login.",
		Fields: []connector.Field{
			{Name: KeyApexes, Label: "Apex domains", Placeholder: "example.com, example.org",
				Help: "Domains you own, comma-separated. Names under them (from certificates, other connections, or Certificate Transparency if enabled) are probed too. Required unless you list hosts."},
			{Name: KeyHosts, Label: "Extra hosts", Placeholder: "mail.example.com:993, ssh://bastion.example.com, ike://vpn.example.com", Kind: "textarea",
				Help: "Specific endpoints you own: host (TLS on 443, SSH on 22, JWKS), host:port (TLS on that port), ssh://host[:port], ike://host[:port]."},
			{Name: KeyCIDRs, Label: "IP ranges", Placeholder: "203.0.113.0/24",
				Help: fmt.Sprintf("CIDR ranges you own. At most %d addresses per range (a /22), checked at %d addresses per second; only addresses that answer on TCP 443 or 22 are probed.", discover.DefaultMaxCIDRHosts, discover.DefaultHostsPerSecond)},
			{Name: KeySAMLURLs, Label: "SAML metadata URLs", Placeholder: "https://idp.example.com/saml/metadata",
				Help: "Full URLs of your identity provider's SAML metadata. There is no standard location, so none is guessed."},
			{Name: KeyCTLookup, Label: "Look up names in Certificate Transparency (sends your apex domains to crt.sh)", Kind: "checkbox",
				Help: "Off by default. When on, each scan asks crt.sh, a third-party service, for certificates issued under your apex domains, which sends those domain names to crt.sh. It is the only request pq-inventory makes to anything other than your own hosts."},
			{Name: KeyProbeIKE, Label: "Probe IPsec VPN gateways (IKEv2)", Kind: "checkbox",
				Help: "Off by default. When on, VPN gateways found by other connections and ike:// hosts get IKEv2 IKE_SA_INIT requests on UDP 500. No tunnel is established."},
		},
		Steps: []connector.SetupStep{
			{Title: "Enter what you own", Body: "Add your apex domains. Only names under them, hosts you list, and hosts found in your own cloud accounts by other connections are probed. Names seen elsewhere are listed in the scan notes and left alone."},
			{Title: "What the TLS probe sends", Body: "TLS handshakes, like a browser opening a connection and closing it: about ten with a current TLS client (one per key-exchange group, to see which the server accepts), then TLS 1.2 ClientHellos sent one at a time to list the cipher suites the server accepts (one per accepted suite) and its Diffie-Hellman group. The TLS 1.2 ones stop after the server's first reply, before any key is agreed. One HEAD request to / reads the Server header. No application data is sent."},
			{Title: "What the SSH probe sends", Body: "A connection to port 22 that reads the server's algorithm list and host keys, then closes before authentication. No login is attempted."},
			{Title: "What the JWKS and SAML probes send", Body: "HTTP GET requests for public documents: /.well-known/openid-configuration, the JWKS it names (or /.well-known/jwks.json), and the SAML metadata URLs you list."},
			{Title: "What the IKE probe sends (optional)", Body: "IKEv2 IKE_SA_INIT requests on UDP 500, one key-exchange group at a time, to learn which groups a VPN gateway accepts. It stops before authentication, so no security association is created."},
			{Title: "What leaves your network", Body: "Only the probes above, to your own hosts, and DNS lookups through your system resolver. The one exception is the Certificate Transparency lookup, which is off unless you turn it on."},
		},
	}
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' ' || r == ';' })
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// stripURL reduces "https://example.com/path" to "example.com".
func stripURL(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	return s
}

func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func valueOr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
