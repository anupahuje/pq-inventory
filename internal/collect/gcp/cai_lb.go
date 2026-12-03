package gcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path"
	"sort"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
)

// TLS 1.2-and-earlier cipher suites ("features") each SSL policy profile
// enables. Source: Cloud Load Balancing, "SSL policies for SSL and TLS
// protocols", table of features per profile
// (https://cloud.google.com/load-balancing/docs/ssl-policies-concepts),
// checked 2026-12. A CUSTOM profile lists its own features. The profile does
// not change TLS 1.3, which every profile negotiates.
var (
	featuresFIPS = []string{
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	}
	featuresRestricted = append([]string{
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	}, featuresFIPS...)
	featuresModern = append(append([]string{}, featuresRestricted...),
		"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA")
	featuresCompatible = append(append([]string{}, featuresModern...),
		"TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA")
)

// CNSA1TLS12Features are the SSL policy features that meet CNSA 1.0 for
// TLS 1.2 (RFC 9151 section 4.1: ECDHE with AES-256-GCM and SHA-384).
// Google front ends offer no DHE suite, so these two are the whole set.
var CNSA1TLS12Features = []string{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}

// ProfileFeatures returns the TLS 1.2-and-earlier features of a profile.
func ProfileFeatures(profile string, custom []string) []string {
	switch profile {
	case "", "COMPATIBLE":
		return featuresCompatible
	case "MODERN":
		return featuresModern
	case "RESTRICTED":
		return featuresRestricted
	case "FIPS_202205":
		return featuresFIPS
	}
	return custom
}

func cnsa1TLS12(minTLS string, features []string) string {
	switch minTLS {
	case "TLS_1_3":
		return "n/a" // no TLS 1.2 offered
	case "TLS_1_2":
	default:
		return "false"
	}
	if len(features) == 0 {
		return "false"
	}
	for _, f := range features {
		if f != CNSA1TLS12Features[0] && f != CNSA1TLS12Features[1] {
			return "false"
		}
	}
	return "true"
}

type fwdRule struct {
	Name                string            `json:"name"`
	IPAddress           string            `json:"IPAddress"`
	IPProtocol          string            `json:"IPProtocol"`
	PortRange           string            `json:"portRange"`
	Ports               []string          `json:"ports"`
	LoadBalancingScheme string            `json:"loadBalancingScheme"`
	Target              string            `json:"target"`
	Region              string            `json:"region"`
	Labels              map[string]string `json:"labels"`
}

func (f fwdRule) port() string {
	p := f.PortRange
	if p == "" && len(f.Ports) > 0 {
		p = f.Ports[0]
	}
	p, _, _ = strings.Cut(p, "-")
	return p
}

// schemeExposure maps a forwarding rule's loadBalancingScheme. Source:
// Compute Engine forwardingRules resource, loadBalancingScheme enum.
func schemeExposure(scheme string) asset.Exposure {
	switch scheme {
	case "EXTERNAL", "EXTERNAL_MANAGED":
		return asset.ExposureInternet
	case "INTERNAL", "INTERNAL_MANAGED", "INTERNAL_SELF_MANAGED":
		return asset.ExposureInternal
	}
	return asset.ExposureUnknown
}

func rulesExposure(rules []fwdRule) (asset.Exposure, string) {
	if len(rules) == 0 {
		return asset.ExposureUnknown, "no forwarding rule points at it"
	}
	exp := asset.ExposureUnknown
	var why []string
	for _, r := range rules {
		e := schemeExposure(r.LoadBalancingScheme)
		why = append(why, fmt.Sprintf("forwarding rule %s is %s (%s)", r.Name, r.LoadBalancingScheme, r.IPAddress))
		if e == asset.ExposureInternet || (e == asset.ExposureInternal && exp == asset.ExposureUnknown) {
			exp = e
		}
	}
	sort.Strings(why)
	return exp, strings.Join(why, "; ")
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		v = strings.TrimSuffix(strings.TrimSpace(v), ".")
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// detail fetches one resource from its own API when Cloud Asset Inventory
// did not carry a field. A disabled API or missing role is noted once.
func (s *caiScan) detail(ctx context.Context, api, role, u string, out any) bool {
	if s.down[api] {
		return false
	}
	err := s.get(ctx, u, nil, out)
	if err == nil {
		return true
	}
	var ae *apiError
	if errors.As(err, &ae) && (ae.HTTPStatus == http.StatusForbidden || ae.HTTPStatus == http.StatusUnauthorized) {
		s.down[api] = true
		if ae.Reason == "SERVICE_DISABLED" || ae.Reason == "accessNotConfigured" {
			s.note("detail-read", fmt.Sprintf("API %s is not enabled for the detail read; certificates whose PEM is missing from Cloud Asset Inventory are reported with algorithm unknown", api))
		} else {
			s.note("detail-read", fmt.Sprintf("the reader lacks %s for detail reads from %s; certificates whose PEM is missing from Cloud Asset Inventory are reported with algorithm unknown", role, api))
		}
	}
	return false
}

type lbProxy struct {
	src   caiAsset
	p     proxy
	rules []fwdRule
	hosts []string
}

func (s *caiScan) caiLoadBalancers(ctx context.Context) {
	// Forwarding rules by the proxy they target.
	rulesBy := map[string][]fwdRule{}
	for _, t := range []string{typeGlobalFwd, typeFwd} {
		for _, a := range s.byType[t] {
			var r fwdRule
			if a.decode(&r) && r.Target != "" {
				rulesBy[linkKey(r.Target)] = append(rulesBy[linkKey(r.Target)], r)
			}
		}
	}

	// Certificate Manager: map entries give hostnames and certificates per map.
	type cmEntry struct {
		Hostname     string   `json:"hostname"`
		Certificates []string `json:"certificates"`
	}
	mapHosts := map[string][]string{}
	mapCerts := map[string][]string{}
	for _, a := range s.byType[typeCMMapEntry] {
		var e cmEntry
		if !a.decode(&e) {
			continue
		}
		m, _, _ := strings.Cut(a.rel(), "/certificateMapEntries/")
		if e.Hostname != "" {
			mapHosts[m] = append(mapHosts[m], e.Hostname)
		}
		for _, c := range e.Certificates {
			mapCerts[m] = append(mapCerts[m], linkKey(c))
		}
	}

	// Compute SSL certificates.
	type sslCert struct {
		src   caiAsset
		c     sslCertificate
		hosts []string
	}
	certs := map[string]*sslCert{}
	for _, a := range s.byType[typeSSLCert] {
		sc := &sslCert{src: a}
		if !a.decode(&sc.c) {
			continue
		}
		if strings.TrimSpace(sc.c.Certificate) == "" && (sc.c.Type != "MANAGED" || sc.c.Managed.Status == "ACTIVE") {
			// Field missing from Cloud Asset Inventory: read it from Compute.
			var d sslCertificate
			if s.detail(ctx, "compute.googleapis.com", "roles/compute.viewer (compute.sslCertificates.get)", s.ep.Compute+"/compute/v1/"+resourcePath(a.rel()), &d) {
				sc.c.Certificate = d.Certificate
			}
		}
		sc.hosts = append(append([]string{}, sc.c.Managed.Domains...), sc.c.SubjectAlternativeNames...)
		if leaf, _, err := leafCertificate(sc.c.Certificate); err == nil {
			sc.hosts = append(sc.hosts, leaf.DNSNames...)
		}
		certs[a.rel()] = sc
	}

	policies := map[string]sslPolicy{}
	policySrc := map[string]caiAsset{}
	for _, a := range s.byType[typeSSLPolicy] {
		var p sslPolicy
		if a.decode(&p) {
			policies[a.rel()] = p
			policySrc[a.rel()] = a
		}
	}

	var proxies []*lbProxy
	for kind, t := range map[string]string{"targetHttpsProxies": typeHTTPSProxy, "targetSslProxies": typeSSLProxy} {
		for _, a := range s.byType[t] {
			lp := &lbProxy{src: a}
			if !a.decode(&lp.p) {
				continue
			}
			lp.p.Kind = kind
			lp.rules = rulesBy[a.rel()]
			for _, c := range lp.p.SSLCertificates {
				if sc := certs[linkKey(c)]; sc != nil {
					lp.hosts = append(lp.hosts, sc.hosts...)
				}
			}
			if lp.p.CertificateMap != "" {
				lp.hosts = append(lp.hosts, mapHosts[linkKey(lp.p.CertificateMap)]...)
			}
			lp.hosts = uniq(lp.hosts)
			proxies = append(proxies, lp)
		}
	}
	sort.Slice(proxies, func(i, j int) bool { return proxies[i].src.rel() < proxies[j].src.rel() })

	usedPolicy := map[string]bool{}
	certUsers := map[string][]*lbProxy{}
	for _, lp := range proxies {
		for _, c := range lp.p.SSLCertificates {
			certUsers[linkKey(c)] = append(certUsers[linkKey(c)], lp)
		}
		if lp.p.CertificateMap != "" {
			for _, c := range mapCerts[linkKey(lp.p.CertificateMap)] {
				certUsers[c] = append(certUsers[c], lp)
			}
		}
		var pol *sslPolicy
		if lp.p.SSLPolicy != "" {
			usedPolicy[linkKey(lp.p.SSLPolicy)] = true
			if p, ok := policies[linkKey(lp.p.SSLPolicy)]; ok {
				pol = &p
			}
		}
		s.endpointSummary(lp, pol)
		s.lbTargets(lp)
	}
	if len(proxies) > 0 {
		s.note("compute-ssl-policies", "Load balancer TLS settings come from the SSL policy and Google's documented profile tables "+
			"(https://cloud.google.com/load-balancing/docs/ssl-policies-concepts), not from a handshake. "+
			"The domains connector probes each load balancer address to confirm what is negotiated.")
	}

	// SSL policies no proxy uses: nothing serves them, but they are one
	// command away from use.
	for key, p := range policies {
		if usedPolicy[key] {
			continue
		}
		alg, finding := tlsAlgorithm(p.MinTLSVersion)
		if !finding {
			continue
		}
		s.add(policySrc[key], asset.CryptoAsset{
			Usage: asset.UsageProtocol, Algorithm: alg, Exposure: asset.ExposureUnknown, Confidence: asset.ConfidenceMedium,
			Product:  "Google Cloud Load Balancing (SSL policy)",
			Evidence: asset.Evidence{Observed: fmt.Sprintf("SSL policy %s: profile %s, minTlsVersion %s, not attached to any proxy", p.Name, p.Profile, p.MinTLSVersion)},
			Attributes: map[string]string{"system_type": asset.SystemTLS, "ssl_policy": p.Name, "ssl_profile": p.Profile, "profile": p.Profile,
				"min_tls_version": p.MinTLSVersion, "used_by": "none"},
		}, nil, "not attached to any target proxy")
	}

	// Certificates.
	exposureOfUsers := func(users []*lbProxy) (asset.Exposure, string, string) {
		if len(users) == 0 {
			return asset.ExposureUnknown, "not attached to any target proxy", ""
		}
		var rules []fwdRule
		var names []string
		for _, u := range users {
			rules = append(rules, u.rules...)
			names = append(names, u.p.id())
		}
		e, why := rulesExposure(rules)
		return e, why, strings.Join(uniq(names), ",")
	}
	var keys []string
	for k := range certs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sc := certs[k]
		exp, why, used := exposureOfUsers(certUsers[k])
		attrs := map[string]string{"type": sc.c.Type, "system_type": asset.SystemTLS}
		if used != "" {
			attrs["used_by"] = used
		}
		if sc.c.Managed.Status != "" {
			attrs["managed_status"] = sc.c.Managed.Status
		}
		s.certificate(sc.src, sc.c.Certificate, exp, attrs, nil, why, "Google Cloud Load Balancing (SSL certificate)")
	}
	for _, a := range s.byType[typeCMCert] {
		var cm struct {
			cmCertificate
			Labels map[string]string `json:"labels"`
		}
		if !a.decode(&cm) {
			continue
		}
		if strings.TrimSpace(cm.PEMCertificate) == "" && (cm.Managed == nil || cm.Managed.State == "ACTIVE") {
			var d cmCertificate
			if s.detail(ctx, "certificatemanager.googleapis.com", "roles/certificatemanager.viewer (certificatemanager.certs.get)", s.ep.CertificateManager+"/v1/"+resourcePath(a.rel()), &d) {
				cm.PEMCertificate = d.PEMCertificate
			}
		}
		attrs := map[string]string{"type": "SELF_MANAGED", "system_type": asset.SystemTLS}
		if cm.Managed != nil {
			attrs["type"] = "MANAGED"
			if cm.Managed.State != "" {
				attrs["managed_status"] = cm.Managed.State
			}
		}
		if cm.Scope != "" {
			attrs["scope"] = cm.Scope
		}
		exp, why, used := exposureOfUsers(certUsers[a.rel()])
		if used != "" {
			attrs["used_by"] = used
		}
		s.certificate(a, cm.PEMCertificate, exp, attrs, cm.Labels, why, "Google Cloud Certificate Manager")
	}
}

// certificate emits a certificate asset, or one with algorithm unknown when
// no PEM could be read.
func (s *caiScan) certificate(src caiAsset, pemText string, exp asset.Exposure, attrs map[string]string, labels map[string]string, why, product string) {
	ca, err := certAsset(src.rel(), pemText, exp, attrs)
	if err != nil {
		ca = asset.CryptoAsset{Location: src.rel(), Usage: asset.UsageCertificate, Algorithm: "unknown", Exposure: exp,
			Confidence: asset.ConfidenceLow, Attributes: attrs,
			Evidence: asset.Evidence{Observed: "certificate resource without a readable public certificate (" + err.Error() + ")"}}
	}
	ca.Product = product
	s.add(src, ca, labels, why)
}

// endpointSummary emits one asset per load balancer front end (target HTTPS
// or SSL proxy) saying which TLS versions and TLS 1.2 cipher suites its SSL
// policy allows. Attribute names are read by internal/report (TLS readiness).
func (s *caiScan) endpointSummary(lp *lbProxy, pol *sslPolicy) {
	name, profile, minTLS, pq := "default", "COMPATIBLE", "TLS_1_0", "DEFAULT"
	var custom, enabled []string
	observed := fmt.Sprintf("%s %s has no SSL policy; Google's default is profile COMPATIBLE, minimum TLS 1.0", lp.p.Kind, lp.p.Name)
	if lp.p.SSLPolicy != "" {
		name = path.Base(lp.p.SSLPolicy)
		if pol == nil {
			profile, minTLS = "unknown", ""
			observed = fmt.Sprintf("%s %s uses SSL policy %s, which was not in the inventory", lp.p.Kind, lp.p.Name, name)
		} else {
			profile, minTLS, custom, enabled = pol.Profile, pol.MinTLSVersion, pol.CustomFeatures, pol.EnabledFeatures
			if minTLS == "" {
				minTLS = "TLS_1_0"
			}
			if pol.PostQuantumKeyExchange != "" {
				pq = pol.PostQuantumKeyExchange
			}
			observed = fmt.Sprintf("%s %s uses SSL policy %s: profile %s, minTlsVersion %s", lp.p.Kind, lp.p.Name, name, profile, minTLS)
		}
	}
	alg, _ := tlsAlgorithm(minTLS)
	if minTLS == "TLS_1_3" {
		alg = "TLS-1.3"
	} else if minTLS == "" {
		alg = "unknown"
	}
	// enabledFeatures is the API's own list when present; else the
	// documented profile table.
	features := enabled
	if len(features) == 0 {
		features = ProfileFeatures(profile, custom)
	}
	var tls12 []string
	if minTLS != "TLS_1_3" {
		for _, f := range features {
			if !strings.HasPrefix(f, "TLS_AES_") && f != "TLS_CHACHA20_POLY1305_SHA256" { // TLS 1.3 suites
				tls12 = append(tls12, f)
			}
		}
	}
	exp, why := rulesExposure(lp.rules)
	var ips []string
	port := "443"
	for _, r := range lp.rules {
		ips = append(ips, r.IPAddress)
		if p := r.port(); p != "" {
			port = p
		}
	}
	ips = uniq(ips)
	b := func(v bool) string { return fmt.Sprint(v) }
	// X25519MLKEM768 is on by default on every load balancer that supports
	// SSL policies since October 2026 unless the policy says DEFERRED
	// (ssl-policies-concepts, "Post-quantum key exchange").
	pqOn := pq != "DEFERRED"
	groups := "X25519,P-256,P-384"
	if profile == "FIPS_202205" {
		groups = "P-256,P-384"
	}
	if pqOn {
		groups = "X25519MLKEM768," + groups
	}
	attrs := map[string]string{
		"system_type":               asset.SystemTLS,
		"role":                      "endpoint-summary",
		"kind":                      "load balancer",
		"ssl_policy":                name,
		"ssl_profile":               profile,
		"profile":                   profile,
		"min_tls_version":           minTLS,
		"custom_features":           strings.Join(custom, ","),
		"tls13_supported":           "true",
		"tls12_supported":           b(minTLS != "TLS_1_3"),
		"tls11_or_lower_supported":  b(minTLS == "TLS_1_0" || minTLS == "TLS_1_1"),
		"tls12_cipher_suites":       strings.Join(tls12, ","),
		"cnsa1_tls12_compliant":     cnsa1TLS12(minTLS, tls12),
		"pq_supported":              b(pqOn),
		"post_quantum_key_exchange": pq,
		"groups_accepted":           groups,
		"forwarding_rule_ips":       strings.Join(ips, ","),
		"hostnames":                 strings.Join(lp.hosts, ","),
		"proxy":                     lp.p.Name,
		"proxy_kind":                lp.p.Kind,
		"used_by":                   lp.p.id(),
		"tls_settings_source":       "SSL policy and Google's documented profile tables; not a handshake",
	}
	if minTLS == "" {
		for _, k := range []string{"tls12_supported", "tls11_or_lower_supported", "cnsa1_tls12_compliant", "tls12_cipher_suites"} {
			delete(attrs, k)
		}
	}
	// endpoint lets the report merge this with the external probe of the
	// same address. Set only when it is unambiguous.
	switch {
	case len(lp.hosts) == 1 && !strings.Contains(lp.hosts[0], "*"):
		attrs["endpoint"] = lp.hosts[0] + ":" + port
	case len(lp.hosts) == 0 && len(ips) == 1:
		attrs["endpoint"] = net.JoinHostPort(ips[0], port)
	}
	if pq == "DEFERRED" {
		s.note("compute-ssl-policies", fmt.Sprintf("SSL policy %s sets postQuantumKeyExchange DEFERRED: %s will not negotiate X25519MLKEM768 until October 2027. Set it to ENABLED.", name, lp.p.id()))
	}
	s.add(lp.src, asset.CryptoAsset{
		Usage: asset.UsageProtocol, Algorithm: alg, Exposure: exp, Confidence: asset.ConfidenceHigh,
		Product:    "Google Cloud Load Balancing",
		Evidence:   asset.Evidence{Observed: observed},
		Attributes: attrs,
	}, nil, why)
}

// lbTargets hands each forwarding rule address to the probes, with the
// server names of the attached certificates.
func (s *caiScan) lbTargets(lp *lbProxy) {
	for _, r := range lp.rules {
		if net.ParseIP(r.IPAddress) == nil {
			continue
		}
		t := connector.Target{Host: r.IPAddress, Port: r.port(), Probe: "tls",
			Exposure: schemeExposure(r.LoadBalancingScheme), Source: "load balancer " + r.Name}
		n := 0
		for _, h := range lp.hosts {
			if strings.Contains(h, "*") || n >= 25 {
				continue
			}
			t.SNI = h
			s.target(t)
			n++
		}
		if n == 0 {
			s.target(t)
		}
	}
}

// VPNCipherDoc is where Google documents the IKE proposals Cloud VPN makes.
const VPNCipherDoc = "https://cloud.google.com/network-connectivity/docs/vpn/concepts/supported-ike-ciphers"

// Cloud VPN's documented default Diffie-Hellman groups, in proposal order
// (VPNCipherDoc, checked 2026-12). None is post-quantum.
const (
	vpnIKEv2Groups = "14,modp_2048_224,modp_2048_256,5,15,16,18,2,modp_1024_160,19,20,21,31"
	vpnIKEv1Groups = "2"
)

func privateIP(ip string) bool {
	p := net.ParseIP(ip)
	return p != nil && (p.IsPrivate() || p.IsLinkLocalUnicast() || p.IsLoopback())
}

func (s *caiScan) caiVPN() {
	type iface struct {
		ID        any    `json:"id"`
		IPAddress string `json:"ipAddress"`
	}
	gwIPs := map[string][]string{} // HA VPN and external gateways, by resource key
	for _, a := range s.byType[typeVPNGateway] {
		var g struct {
			VPNInterfaces []iface `json:"vpnInterfaces"`
		}
		if a.decode(&g) {
			for _, i := range g.VPNInterfaces {
				gwIPs[a.rel()] = append(gwIPs[a.rel()], i.IPAddress)
			}
		}
	}
	for _, a := range s.byType[typeExtVPN] {
		var g struct {
			Interfaces []iface `json:"interfaces"`
		}
		if a.decode(&g) {
			for _, i := range g.Interfaces {
				gwIPs[a.rel()] = append(gwIPs[a.rel()], i.IPAddress)
			}
		}
	}
	// Classic VPN gateways get their address from forwarding rules.
	for _, a := range s.byType[typeFwd] {
		var r fwdRule
		if a.decode(&r) && strings.Contains(r.Target, "/targetVpnGateways/") {
			gwIPs[linkKey(r.Target)] = append(gwIPs[linkKey(r.Target)], r.IPAddress)
		}
	}

	type suite struct {
		Encryption []string `json:"encryption"`
		Integrity  []string `json:"integrity"`
		PRF        []string `json:"prf"`
		DH         []string `json:"dh"`
		PFS        []string `json:"pfs"`
	}
	for _, a := range s.byType[typeVPNTunnel] {
		var t struct {
			Name                string            `json:"name"`
			IKEVersion          int               `json:"ikeVersion"`
			PeerIP              string            `json:"peerIp"`
			PeerExternalGateway string            `json:"peerExternalGateway"`
			PeerGCPGateway      string            `json:"peerGcpGateway"`
			VPNGateway          string            `json:"vpnGateway"`
			TargetVPNGateway    string            `json:"targetVpnGateway"`
			Status              string            `json:"status"`
			Labels              map[string]string `json:"labels"`
			CipherSuite         *struct {
				Phase1 suite `json:"phase1"`
				Phase2 suite `json:"phase2"`
			} `json:"cipherSuite"`
			// sharedSecret and sharedSecretHash exist on the resource; this
			// struct has no field for them, so they are dropped on decode.
		}
		if !a.decode(&t) {
			continue
		}
		if t.IKEVersion == 0 {
			t.IKEVersion = 2 // API default
		}
		gw := t.VPNGateway
		kind := "HA VPN"
		if gw == "" {
			gw, kind = t.TargetVPNGateway, "Classic VPN"
		}
		local := uniq(gwIPs[linkKey(gw)])
		peers := []string{t.PeerIP}
		if t.PeerExternalGateway != "" {
			peers = append(peers, gwIPs[linkKey(t.PeerExternalGateway)]...)
		}
		peers = uniq(peers)

		attrs := map[string]string{
			"system_type":    asset.SystemIPsec,
			"ike_version":    fmt.Sprint(t.IKEVersion),
			"vpn_type":       kind,
			"gateway":        path.Base(gw),
			"peer_ips":       strings.Join(peers, ","),
			"gateway_ips":    strings.Join(local, ","),
			"cipher_source":  "Google's documented Cloud VPN defaults, not a handshake: " + VPNCipherDoc,
			"cipher_doc":     VPNCipherDoc,
			"pq_supported":   "false",
			"tunnel":         t.Name,
			"dh_groups":      vpnIKEv2Groups,
			"tunnel_status":  t.Status,
			"configured_dh":  "",
			"peer_gcp":       path.Base(t.PeerGCPGateway),
			"peer_external":  path.Base(t.PeerExternalGateway),
			"authentication": "pre-shared key (not read)",
		}
		// Algorithm: IKEv1 offers only group 2 (1024-bit MODP). IKEv2
		// offers a list and the peer picks, so the group in use is not
		// known from configuration unless the tunnel pins one.
		alg, bits, conf := "unknown", 0, asset.ConfidenceMedium
		if t.IKEVersion == 1 {
			alg, bits, conf = "DH-1024", 1024, asset.ConfidenceHigh
			attrs["dh_groups"] = vpnIKEv1Groups
		}
		if t.CipherSuite != nil && len(t.CipherSuite.Phase1.DH) > 0 {
			attrs["configured_dh"] = strings.Join(t.CipherSuite.Phase1.DH, ",")
			attrs["dh_groups"] = attrs["configured_dh"]
			attrs["cipher_source"] = "tunnel cipherSuite configuration"
			if len(t.CipherSuite.Phase1.DH) == 1 {
				if n, b := ikeGroup(t.CipherSuite.Phase1.DH[0]); n != "" {
					alg, bits, conf = n, b, asset.ConfidenceHigh
				}
			}
			if e := t.CipherSuite.Phase1.Encryption; len(e) > 0 {
				attrs["configured_encryption"] = strings.Join(e, ",")
			}
		}
		for k, v := range attrs {
			if v == "" || v == "." {
				delete(attrs, k)
			}
		}
		exp, why := asset.ExposureInternet, "VPN gateway with public address "+strings.Join(local, ",")
		switch {
		case len(local) == 0:
			exp, why = asset.ExposureInternet, "Cloud VPN gateways terminate IKE on a public address (gateway address not in the inventory)"
		case privateIP(local[0]):
			exp, why = asset.ExposureInternal, "HA VPN over Cloud Interconnect: gateway address "+local[0]+" is private"
		}
		s.add(a, asset.CryptoAsset{
			Usage: asset.UsageKeyExchange, Algorithm: alg, KeyBits: bits, Exposure: exp, Confidence: conf,
			Product: "Google Cloud VPN (" + kind + ")",
			Evidence: asset.Evidence{Observed: fmt.Sprintf("%s tunnel %s, IKEv%d, peer %s; Diffie-Hellman groups offered: %s",
				kind, t.Name, t.IKEVersion, strings.Join(peers, ","), attrs["dh_groups"])},
			Attributes: attrs,
		}, t.Labels, why)

		for _, ip := range append(append([]string{}, local...), peers...) {
			if net.ParseIP(ip) == nil {
				continue
			}
			e := asset.ExposureInternet
			if privateIP(ip) {
				e = asset.ExposureInternal
			}
			s.target(connector.Target{Host: ip, Probe: "ike", Exposure: e, Source: "vpn tunnel " + t.Name})
		}
	}
	if len(s.byType[typeVPNTunnel]) > 0 {
		s.note("vpn", "Cloud VPN cipher suites are Google's documented defaults ("+VPNCipherDoc+"): IKEv2 proposes MODP and ECP Diffie-Hellman groups "+
			"(14, 5, 15, 16, 18, 2, 19, 20, 21, 31 and three RFC 5114 groups) and the peer chooses; IKEv1 uses group 2 (1024-bit) only. "+
			"The document lists no post-quantum key exchange. The ike probe of each gateway address shows what is accepted.")
	}
}

// ikeGroup names a configured IKE Diffie-Hellman group. Cloud VPN writes
// them as "Group-14" or "modp_2048"; unknown spellings return "".
func ikeGroup(g string) (string, int) {
	g = strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "").Replace(g))
	g = strings.TrimPrefix(strings.TrimPrefix(g, "dh"), "group")
	switch g {
	case "2", "modp1024":
		return "DH-1024", 1024
	case "5", "modp1536":
		return "DH-1536", 1536
	case "14", "modp2048":
		return "DH-2048", 2048
	case "15", "modp3072":
		return "DH-3072", 3072
	case "16", "modp4096":
		return "DH-4096", 4096
	case "18", "modp8192":
		return "DH-8192", 8192
	case "19", "ecp256":
		return asset.ECDHP256, 256
	case "20", "ecp384":
		return asset.ECDHP384, 384
	case "21", "ecp521":
		return asset.ECDHP521, 521
	case "31", "curve25519":
		return asset.X25519, 256
	}
	return "", 0
}
