package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

// TLSEndpoint is one TLS server or load balancer, judged against NSA
// PP-26-4956 action 2, "Move TLS services to TLS 1.3 with approved crypto
// profiles": TLS 1.3, post-quantum or hybrid key exchange (RFC 10024) where
// available, weaker elliptic curves and deprecated DH groups removed, and
// TLS 1.2 per CNSA 1.0 (RFC 9151) only where TLS 1.3 is not possible.
type TLSEndpoint struct {
	Endpoint string `json:"endpoint"`
	Source   string `json:"source"`
	Kind     string `json:"kind"` // "server" or "load balancer"
	Exposure string `json:"exposure,omitempty"`
	Product  string `json:"product,omitempty"`

	TLS13  bool `json:"tls13"`
	TLS12  bool `json:"tls12"`
	Legacy bool `json:"legacy"` // TLS 1.1 or lower still accepted
	// PQ is "negotiated", "supported, not preferred" or "no".
	PQ         string   `json:"pq"`
	WeakGroups []string `json:"weak_groups,omitempty"`
	// CNSA1TLS12 is whether every TLS 1.2 suite the endpoint accepts is in
	// CNSA 1.0 (RFC 9151). Nil when not measured or TLS 1.2 is off.
	CNSA1TLS12 *bool `json:"cnsa1_tls12,omitempty"`
	// Policy is the configured policy, when a cloud connector read one
	// (GCP SSL policy name and profile, minimum version).
	Policy string `json:"policy,omitempty"`

	// Verdict is "ready", "upgrade", "tls12-cnsa" or "mitigation-plan".
	Verdict     string   `json:"verdict"`
	VerdictText string   `json:"verdict_text"`
	Steps       []string `json:"steps,omitempty"`
	Validate    string   `json:"validate"`
	Findings    []string `json:"findings,omitempty"` // asset IDs
}

// TLS verdicts.
const (
	VerdictReady          = "ready"
	VerdictUpgrade        = "upgrade"
	VerdictTLS12CNSA      = "tls12-cnsa"
	VerdictMitigationPlan = "mitigation-plan"
)

// strongClassical are classical key exchange groups that are not "weaker"
// in the advisory's sense: CNSA 1.0 allows ECDH on P-384 and DH of 3072 bits
// or more (RFC 9151); P-521 is not on the advisory's not-approved list
// (PP-26-4956 p.1), so it is not reported as weaker either.
var strongClassical = map[string]bool{
	"p-384": true, "secp384r1": true, "p-521": true, "secp521r1": true, "ecdh-p384": true, "ecdh-p521": true,
	"ffdhe3072": true, "ffdhe4096": true, "ffdhe6144": true, "ffdhe8192": true,
	"modp3072": true, "modp4096": true, "modp6144": true, "modp8192": true,
	"dh-3072": true, "dh-4096": true, "dh-6144": true, "dh-8192": true,
}

func isPQGroup(g string) bool {
	l := strings.ToLower(g)
	return strings.Contains(l, "mlkem") || strings.Contains(l, "ml-kem") || strings.Contains(l, "kyber") || strings.Contains(l, "x-wing") || strings.Contains(l, "xwing")
}

func truthy(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "yes", "1":
		return true, true
	case "false", "no", "0":
		return false, true
	}
	return false, false
}

// tlsKey returns the endpoint an asset belongs to, or "" when the asset is
// not about a TLS endpoint.
func tlsKey(a asset.CryptoAsset) string {
	if strings.HasPrefix(a.Location, "ssh://") || strings.HasPrefix(a.Location, "ike://") || strings.HasPrefix(a.Location, "udp://") {
		return ""
	}
	if a.Attributes["role"] == "endpoint-summary" {
		if e := a.Attributes["endpoint"]; e != "" {
			return e
		}
		return a.Location
	}
	if a.Source != asset.SourceExternal {
		return ""
	}
	if a.Usage == asset.UsageKeyExchange || a.Usage == asset.UsageProtocol {
		if strings.Contains(a.Location, "#") || strings.HasPrefix(a.Location, "http") {
			return ""
		}
		return a.Location
	}
	return ""
}

// BuildTLS groups findings by TLS endpoint and judges each one.
func BuildTLS(fs []policy.Finding) []TLSEndpoint {
	type acc struct {
		e       TLSEndpoint
		seen    map[string]bool
		weak    map[string]bool
		tls13   *bool
		tls12   *bool
		legacy  bool
		pq      string
		policy  []string
		cantFix string
	}
	byKey := map[string]*acc{}
	var order []string
	get := func(k string, a asset.CryptoAsset) *acc {
		x, ok := byKey[k]
		if !ok {
			x = &acc{e: TLSEndpoint{Endpoint: k, Source: string(a.Source), Kind: "server"}, seen: map[string]bool{}, weak: map[string]bool{}}
			byKey[k] = x
			order = append(order, k)
		}
		return x
	}
	setB := func(p **bool, v bool) {
		if *p == nil || v { // any "true" observation wins
			b := v
			*p = &b
		}
	}
	for _, f := range fs {
		a := f.Asset
		k := tlsKey(a)
		if k == "" {
			continue
		}
		x := get(k, a)
		if !x.seen[a.ID] {
			x.seen[a.ID] = true
			x.e.Findings = append(x.e.Findings, a.ID)
		}
		if x.e.Exposure == "" || a.Exposure == asset.ExposureInternet {
			x.e.Exposure = string(a.Exposure)
		}
		if x.e.Product == "" && a.Product != "" && !strings.Contains(a.Product, "certificate authority") {
			x.e.Product = a.Product
		}
		at := a.Attributes
		if k := at["kind"]; k != "" {
			x.e.Kind = k
		} else if a.Source == asset.SourceGCP && at["role"] == "endpoint-summary" {
			x.e.Kind = "load balancer"
		}
		if a.Source != asset.SourceExternal {
			x.e.Source = string(a.Source)
		}
		if v, ok := truthy(at["tls13_supported"]); ok {
			setB(&x.tls13, v)
		}
		if v, ok := truthy(at["tls12_supported"]); ok {
			setB(&x.tls12, v)
		}
		if v, ok := truthy(at["tls11_or_lower_supported"]); ok && v {
			x.legacy = true
		}
		if v, ok := truthy(at["cnsa1_tls12_compliant"]); ok {
			if x.e.CNSA1TLS12 == nil || !v { // any non-compliant observation wins
				b := v
				x.e.CNSA1TLS12 = &b
			}
		}
		switch strings.ToUpper(strings.ReplaceAll(at["min_tls_version"], "_", " ")) {
		case "TLS 1 0", "TLS 1 1", "TLS 1.0", "TLS 1.1":
			x.legacy = true
		}
		if p := at["ssl_policy"]; p != "" {
			s := "SSL policy " + p
			if pr := at["ssl_profile"]; pr != "" {
				s += " (profile " + pr + ")"
			}
			if m := at["min_tls_version"]; m != "" {
				s += ", minimum " + m
			}
			x.policy = append(x.policy, s)
		}
		if at["upgrade_blocked"] != "" {
			x.cantFix = at["upgrade_blocked"]
		}
		if m := at["tls_managed_by"]; m != "" && x.cantFix == "" {
			x.cantFix = "TLS is terminated by " + m + ", which does not let customers choose groups, versions or the certificate"
		}
		// Versions seen on the wire.
		if v := at["tls_version"]; v != "" {
			switch v {
			case "TLS 1.3":
				setB(&x.tls13, true)
			case "TLS 1.2":
				setB(&x.tls12, true)
				if x.tls13 == nil {
					f := false
					x.tls13 = &f
				}
			}
		}
		if a.Usage == asset.UsageProtocol {
			l := strings.ToLower(a.Algorithm)
			switch {
			case strings.Contains(l, "1.2"):
				setB(&x.tls12, true)
			case strings.Contains(l, "1.1"), strings.Contains(l, "1.0"), strings.Contains(l, "ssl"):
				x.legacy = true
			}
		}
		// Post-quantum key exchange.
		if a.Usage == asset.UsageKeyExchange || at["role"] == "endpoint-summary" || at["groups_accepted"] != "" {
			if at["role"] == "negotiated" && isPQGroup(a.Algorithm) {
				x.pq = "negotiated"
			} else if x.pq != "negotiated" && (at["pq_supported_not_negotiated"] == "true" || at["role"] == "accepted-not-preferred") {
				x.pq = "supported, not preferred"
			} else if x.pq == "" {
				if v, ok := truthy(at["pq_supported"]); ok {
					if v {
						x.pq = "supported, not preferred"
					} else {
						x.pq = "no"
					}
				}
			}
			groups := []string{}
			if a.Usage == asset.UsageKeyExchange && (at["role"] == "negotiated" || at["role"] == "accepted") {
				groups = append(groups, a.Algorithm)
			}
			for _, key := range []string{"groups_accepted", "tls12_groups_accepted"} {
				for _, g := range strings.Split(at[key], ",") {
					if g = strings.TrimSpace(g); g != "" {
						groups = append(groups, g)
					}
				}
			}
			// tls12_dhe is e.g. "DH-2048 ffdhe2048": below 3072 bits is weak.
			if d := strings.Fields(at["tls12_dhe"]); len(d) > 0 {
				var bits int
				fmt.Sscanf(strings.TrimPrefix(d[0], "DH-"), "%d", &bits)
				if bits > 0 && bits < 3072 {
					x.weak["DHE "+d[0]] = true
				}
			}
			for _, g := range groups {
				if !isPQGroup(g) && !strongClassical[strings.ToLower(g)] {
					x.weak[g] = true
				}
			}
		}
	}

	out := make([]TLSEndpoint, 0, len(order))
	for _, k := range order {
		x := byKey[k]
		e := x.e
		e.TLS13 = x.tls13 != nil && *x.tls13
		e.TLS12 = x.tls12 != nil && *x.tls12
		e.Legacy = x.legacy
		e.PQ = x.pq
		if e.PQ == "" {
			e.PQ = "no"
		}
		for g := range x.weak {
			e.WeakGroups = append(e.WeakGroups, g)
		}
		sort.Strings(e.WeakGroups)
		if !e.TLS12 {
			e.CNSA1TLS12 = nil
		}
		e.Policy = strings.Join(dedupe(x.policy), "; ")
		if x.cantFix == "" {
			x.cantFix = managedEdge(e.Product)
		}
		judgeTLS(&e, x.cantFix)
		out = append(out, e)
	}
	order2 := map[string]int{VerdictMitigationPlan: 0, VerdictUpgrade: 1, VerdictTLS12CNSA: 2, VerdictReady: 3}
	sort.SliceStable(out, func(i, j int) bool {
		if order2[out[i].Verdict] != order2[out[j].Verdict] {
			return order2[out[i].Verdict] < order2[out[j].Verdict]
		}
		if (out[i].Exposure == string(asset.ExposureInternet)) != (out[j].Exposure == string(asset.ExposureInternet)) {
			return out[i].Exposure == string(asset.ExposureInternet)
		}
		return out[i].Endpoint < out[j].Endpoint
	})
	return out
}

func dedupe(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// judgeTLS sets the verdict, the steps and the validation command.
func judgeTLS(e *TLSEndpoint, cantFix string) {
	host := e.Endpoint
	if e.Source == string(asset.SourceExternal) {
		e.Validate = fmt.Sprintf("pq-inventory scan --domains %s, then check that this endpoint shows \"ready\".", host)
	} else {
		e.Validate = "Run a scan again (or press Scan now on the dashboard) and check that this endpoint shows \"ready\"."
	}
	var steps []string
	if !e.TLS13 {
		steps = append(steps, "Enable TLS 1.3. Post-quantum key exchange exists only in TLS 1.3.")
	}
	switch e.PQ {
	case "no":
		steps = append(steps, "Enable hybrid post-quantum key exchange (X25519MLKEM768 or SecP384r1MLKEM1024, RFC 10024) once the server software supports it.")
	case "supported, not preferred":
		steps = append(steps, "Put the hybrid post-quantum group first in the server's group preference so it is chosen when the client offers it.")
	}
	if len(e.WeakGroups) > 0 {
		steps = append(steps, fmt.Sprintf("Remove the weaker key exchange groups (%s). The advisory says to remove weaker elliptic curve and deprecated Diffie-Hellman options; keep P-384 (CNSA 1.0) as the classical fallback. Clients without hybrid support then use P-384, so check your client population first.", strings.Join(e.WeakGroups, ", ")))
	}
	if e.Legacy {
		steps = append(steps, "Turn off TLS 1.1 and lower.")
	}
	if e.TLS12 && e.CNSA1TLS12 != nil && !*e.CNSA1TLS12 {
		steps = append(steps, "Limit TLS 1.2 to the CNSA 1.0 suites (RFC 9151): TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 and TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 with P-384, or DHE with 3072-bit groups.")
	}
	steps = append(steps, productSteps(e)...)

	switch {
	case e.TLS13 && e.PQ == "negotiated" && len(e.WeakGroups) == 0 && !e.Legacy:
		e.Verdict = VerdictReady
		e.VerdictText = "TLS 1.3 with hybrid post-quantum key exchange negotiated, and no weaker group or legacy version accepted."
		steps = nil
	case e.TLS13 && e.PQ == "negotiated" && cantFix != "":
		e.Verdict = VerdictMitigationPlan
		e.VerdictText = "TLS 1.3 with hybrid post-quantum key exchange is negotiated, but weaker groups or older versions remain and the TLS configuration is not yours to change. Record it in the mitigation plan and ask the provider. Reason: " + cantFix + "."
	case cantFix != "" || (!e.TLS13 && !e.TLS12):
		e.Verdict = VerdictMitigationPlan
		e.VerdictText = "Cannot reach TLS 1.3 or a CNSA 1.0 TLS 1.2 profile as observed. Record it in the mitigation plan with an owner and a date."
		if cantFix != "" {
			e.VerdictText += " Reason: " + cantFix + "."
		}
	case !e.TLS13 && e.TLS12 && e.CNSA1TLS12 != nil && *e.CNSA1TLS12 && len(e.WeakGroups) == 0 && !e.Legacy:
		e.Verdict = VerdictTLS12CNSA
		e.VerdictText = "TLS 1.2 limited to CNSA 1.0, which the advisory accepts where TLS 1.3 is not possible. Record why TLS 1.3 is not possible, and move to TLS 1.3 when it is."
	default:
		e.Verdict = VerdictUpgrade
		e.VerdictText = "Needs configuration changes to meet the advisory's TLS profile."
	}
	e.Steps = steps
}

// productSteps adds the concrete configuration for software the endpoint
// names, or for the cloud policy it uses.
func productSteps(e *TLSEndpoint) []string {
	var s []string
	p := strings.ToLower(e.Product)
	if strings.HasPrefix(e.Policy, "SSL policy ") || e.Source == string(asset.SourceGCP) {
		name := "POLICY"
		if strings.HasPrefix(e.Policy, "SSL policy ") {
			name = strings.Fields(strings.TrimPrefix(e.Policy, "SSL policy "))[0]
		}
		s = append(s, fmt.Sprintf("Google Cloud load balancer: gcloud compute ssl-policies update %s --profile=RESTRICTED --min-tls-version=1.2 (or a CUSTOM profile with only TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 and TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 for TLS 1.2). Google front ends offer TLS 1.3 and hybrid post-quantum key exchange to clients that support them; the SSL policy controls only what older clients can fall back to.", name))
		return s
	}
	switch {
	case strings.Contains(p, "nginx"):
		s = append(s, "nginx: ssl_protocols TLSv1.3 TLSv1.2; ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:secp384r1; ssl_prefer_server_ciphers on; (needs OpenSSL 3.5 or later for the hybrid groups).")
	case strings.Contains(p, "apache"), strings.Contains(p, "httpd"):
		s = append(s, "Apache httpd: SSLProtocol -all +TLSv1.3 +TLSv1.2; SSLOpenSSLConfCmd Groups X25519MLKEM768:SecP384r1MLKEM1024:secp384r1 (needs OpenSSL 3.5 or later).")
	case strings.Contains(p, "cloudflare"):
		s = append(s, "Cloudflare: set the minimum TLS version to 1.2 and enable TLS 1.3 in SSL/TLS > Edge Certificates; Cloudflare's edge already offers hybrid post-quantum key exchange.")
	case strings.Contains(p, "vercel"):
		s = append(s, "Vercel manages the TLS configuration of its edge. Record it in the mitigation plan if it does not meet the profile, and track the provider's roadmap.")
	case strings.Contains(p, "gws"), strings.Contains(p, "google frontend"), strings.Contains(p, "gfe"):
		s = append(s, "Google front end: configure the load balancer's SSL policy (gcloud compute ssl-policies update POLICY --profile=RESTRICTED --min-tls-version=1.2).")
	}
	return s
}

// managedEdge returns a reason when the Server header names a hosting
// platform whose TLS configuration customers cannot change.
func managedEdge(product string) string {
	p := strings.ToLower(product)
	for _, m := range []struct{ name, label string }{
		{"vercel", "Vercel"}, {"netlify", "Netlify"}, {"github.com", "GitHub Pages"},
	} {
		if strings.Contains(p, m.name) {
			return "TLS is terminated by " + m.label + ", which does not let customers choose groups or versions"
		}
	}
	return ""
}
