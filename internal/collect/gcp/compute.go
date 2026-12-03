package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// proxy is a target HTTPS or SSL proxy (the TLS-terminating part of a load
// balancer).
type proxy struct {
	Kind            string   `json:"-"` // targetHttpsProxies or targetSslProxies
	Name            string   `json:"name"`
	SelfLink        string   `json:"selfLink"`
	SSLPolicy       string   `json:"sslPolicy"`
	SSLCertificates []string `json:"sslCertificates"`
	CertificateMap  string   `json:"certificateMap"`
	Region          string   `json:"region"`
}

func (p proxy) id() string {
	if p.Region != "" {
		return "regions/" + path.Base(p.Region) + "/" + p.Kind + "/" + p.Name
	}
	return p.Kind + "/" + p.Name
}

// proxies is what scanProxies found.
type proxies struct {
	list []proxy
	// complete is false when a proxy list failed, so "no proxy uses this"
	// cannot be concluded.
	complete bool
}

// usersOf returns the proxies whose field (via sel) references link.
func (px proxies) usersOf(link string, sel func(proxy) []string) []proxy {
	k := linkKey(link)
	var out []proxy
	for _, p := range px.list {
		for _, l := range sel(p) {
			if l != "" && linkKey(l) == k {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

func names(ps []proxy) string {
	var n []string
	for _, p := range ps {
		n = append(n, p.id())
	}
	sort.Strings(n)
	return strings.Join(n, ",")
}

// exposureOf: global load balancers are internet-facing; regional ones may be
// internal, so their exposure is unknown.
func exposureOf(ps []proxy) asset.Exposure {
	if len(ps) == 0 {
		return asset.ExposureUnknown
	}
	for _, p := range ps {
		if p.Region == "" {
			return asset.ExposureInternet
		}
	}
	return asset.ExposureUnknown
}

// linkKey reduces a resource URL to "projects/...", so that links in
// different API versions or hosts compare equal.
func linkKey(u string) string {
	if i := strings.Index(u, "projects/"); i >= 0 {
		return u[i:]
	}
	return u
}

func (c *collector) computeURL(p string) string {
	return c.ep.Compute + "/compute/v1/projects/" + url.PathEscape(c.project) + "/" + p
}

// aggregated pages through an aggregatedList and passes each scope's raw
// item to add.
func aggregated[T any](ctx context.Context, c *collector, resource string, add func(scope string, items []T)) (unreachable []string, err error) {
	err = pages(ctx, func(tok string) (string, error) {
		var raw struct {
			Items         map[string]map[string]json.RawMessage `json:"items"`
			NextPageToken string                                `json:"nextPageToken"`
			Unreachables  []string                              `json:"unreachables"`
		}
		q := url.Values{"maxResults": {"500"}, "returnPartialSuccess": {"true"}}
		if tok != "" {
			q.Set("pageToken", tok)
		}
		if err := c.get(ctx, c.computeURL("aggregated/"+resource), q, &raw); err != nil {
			return "", err
		}
		scopes := make([]string, 0, len(raw.Items))
		for s := range raw.Items {
			scopes = append(scopes, s)
		}
		sort.Strings(scopes)
		for _, s := range scopes {
			if b, ok := raw.Items[s][resource]; ok {
				var items []T
				if err := json.Unmarshal(b, &items); err != nil {
					return "", err
				}
				add(s, items)
			}
		}
		unreachable = append(unreachable, raw.Unreachables...)
		return raw.NextPageToken, nil
	})
	return unreachable, err
}

// scanProxies lists target HTTPS proxies (global and regional) and target
// SSL proxies (global only).
func (c *collector) scanProxies(ctx context.Context) proxies {
	px := proxies{complete: true}
	unr, err := aggregated(ctx, c, "targetHttpsProxies", func(_ string, items []proxy) {
		for _, p := range items {
			p.Kind = "targetHttpsProxies"
			px.list = append(px.list, p)
		}
	})
	if err != nil {
		px.complete = false
		c.note("compute-proxies", "target HTTPS proxies: "+describe(err, "compute.googleapis.com", "compute.targetHttpsProxies.list"))
	}
	if len(unr) > 0 {
		px.complete = false
		c.note("compute-proxies", "target HTTPS proxies: some regions unreachable: "+strings.Join(unr, ", "))
	}
	err = pages(ctx, func(tok string) (string, error) {
		var r struct {
			Items         []proxy `json:"items"`
			NextPageToken string  `json:"nextPageToken"`
		}
		q := url.Values{"maxResults": {"500"}}
		if tok != "" {
			q.Set("pageToken", tok)
		}
		if err := c.get(ctx, c.computeURL("global/targetSslProxies"), q, &r); err != nil {
			return "", err
		}
		for _, p := range r.Items {
			p.Kind = "targetSslProxies"
			px.list = append(px.list, p)
		}
		return r.NextPageToken, nil
	})
	if err != nil {
		px.complete = false
		c.note("compute-proxies", "target SSL proxies: "+describe(err, "compute.googleapis.com", "compute.targetSslProxies.list"))
	}
	if len(px.list) > 0 {
		c.note("compute-ssl-policies", "Google front ends negotiate TLS key exchange themselves; SSL policies do not show the group. "+
			"Run pq-inventory with --domains for the load balancers' public hostnames to see the negotiated key exchange.")
	}
	return px
}

type sslPolicy struct {
	Name                   string   `json:"name"`
	SelfLink               string   `json:"selfLink"`
	Profile                string   `json:"profile"`
	MinTLSVersion          string   `json:"minTlsVersion"`
	CustomFeatures         []string `json:"customFeatures"`
	EnabledFeatures        []string `json:"enabledFeatures"`
	PostQuantumKeyExchange string   `json:"postQuantumKeyExchange"`
	Region                 string   `json:"region"`
}

// tlsAlgorithm maps an SSL policy minTlsVersion to a protocol finding name.
// TLS 1.3 gives no finding.
func tlsAlgorithm(min string) (string, bool) {
	switch min {
	case "", "TLS_1_0":
		return "TLS-1.0", true
	case "TLS_1_1":
		return "TLS-1.1", true
	case "TLS_1_2":
		return "TLS-1.2", true
	case "TLS_1_3":
		return "", false
	}
	return "unknown", true
}

func (c *collector) scanSSLPolicies(ctx context.Context, px proxies) {
	const probe = "compute-ssl-policies"
	var policies []sslPolicy
	unr, err := aggregated(ctx, c, "sslPolicies", func(_ string, items []sslPolicy) {
		policies = append(policies, items...)
	})
	if err != nil {
		c.note(probe, "SSL policies: "+describe(err, "compute.googleapis.com", "compute.sslPolicies.list"))
	}
	if len(unr) > 0 {
		c.note(probe, "SSL policies: some regions unreachable: "+strings.Join(unr, ", "))
	}
	for _, p := range policies {
		link := p.SelfLink
		loc := "gcp:" + c.project + "/sslPolicies/" + p.Name
		if p.Region != "" {
			loc = "gcp:" + c.project + "/regions/" + path.Base(p.Region) + "/sslPolicies/" + p.Name
			if link == "" {
				link = "projects/" + c.project + "/regions/" + path.Base(p.Region) + "/sslPolicies/" + p.Name
			}
		} else if link == "" {
			link = "projects/" + c.project + "/global/sslPolicies/" + p.Name
		}
		users := px.usersOf(link, func(x proxy) []string { return []string{x.SSLPolicy} })
		if p.PostQuantumKeyExchange == "DEFERRED" {
			c.note(probe, fmt.Sprintf("SSL policy %s sets postQuantumKeyExchange DEFERRED: load balancers using it will not negotiate X25519MLKEM768 until October 2027. Set it to ENABLED.", p.Name))
		}
		alg, finding := tlsAlgorithm(p.MinTLSVersion)
		if !finding {
			continue
		}
		minV := p.MinTLSVersion
		if minV == "" {
			minV = "TLS_1_0"
		}
		attrs := map[string]string{
			"profile":         p.Profile,
			"min_tls_version": minV,
			"ssl_policy":      p.Name,
		}
		if u := names(users); u != "" {
			attrs["used_by"] = u
		} else if px.complete {
			attrs["used_by"] = "none"
		}
		if p.PostQuantumKeyExchange != "" {
			attrs["post_quantum_key_exchange"] = p.PostQuantumKeyExchange
		}
		if len(p.CustomFeatures) > 0 {
			attrs["custom_features"] = strings.Join(p.CustomFeatures, ",")
		}
		c.emit(asset.CryptoAsset{
			Location:   loc,
			Usage:      asset.UsageProtocol,
			Algorithm:  alg,
			Exposure:   exposureOf(users),
			Confidence: asset.ConfidenceHigh,
			Evidence:   asset.Evidence{Observed: fmt.Sprintf("SSL policy %s: profile %s, minTlsVersion %s", p.Name, p.Profile, minV)},
			Attributes: attrs,
		})
	}

	// Proxies without an SSL policy use Google's default: profile
	// COMPATIBLE, minimum TLS 1.0.
	for _, p := range px.list {
		if p.SSLPolicy != "" {
			continue
		}
		c.emit(asset.CryptoAsset{
			Location:   "gcp:" + c.project + "/" + p.id() + " (default SSL policy)",
			Usage:      asset.UsageProtocol,
			Algorithm:  "TLS-1.0",
			Exposure:   exposureOf([]proxy{p}),
			Confidence: asset.ConfidenceHigh,
			Evidence:   asset.Evidence{Observed: fmt.Sprintf("%s %s has no SSL policy; Google's default allows TLS 1.0 (profile COMPATIBLE)", p.Kind, p.Name)},
			Attributes: map[string]string{
				"profile":         "COMPATIBLE",
				"min_tls_version": "TLS_1_0",
				"ssl_policy":      "none (Google default)",
				"used_by":         p.id(),
			},
		})
	}
}

type sslCertificate struct {
	Name     string `json:"name"`
	SelfLink string `json:"selfLink"`
	Type     string `json:"type"`
	// Certificate is the public certificate chain in PEM. The API never
	// returns the private key on read, and this struct has no field for it.
	Certificate string `json:"certificate"`
	Managed     struct {
		Domains []string `json:"domains"`
		Status  string   `json:"status"`
	} `json:"managed"`
	SubjectAlternativeNames []string `json:"subjectAlternativeNames"`
	ExpireTime              string   `json:"expireTime"`
	Region                  string   `json:"region"`
}

func (c *collector) scanSSLCertificates(ctx context.Context, px proxies) {
	const probe = "compute-ssl-certificates"
	var certs []sslCertificate
	unr, err := aggregated(ctx, c, "sslCertificates", func(_ string, items []sslCertificate) {
		certs = append(certs, items...)
	})
	if err != nil {
		c.note(probe, "SSL certificates: "+describe(err, "compute.googleapis.com", "compute.sslCertificates.list"))
	}
	if len(unr) > 0 {
		c.note(probe, "SSL certificates: some regions unreachable: "+strings.Join(unr, ", "))
	}
	for _, sc := range certs {
		loc := "gcp:" + c.project + "/sslCertificates/" + sc.Name
		if sc.Region != "" {
			loc = "gcp:" + c.project + "/regions/" + path.Base(sc.Region) + "/sslCertificates/" + sc.Name
		}
		users := px.usersOf(sc.SelfLink, func(x proxy) []string { return x.SSLCertificates })
		attrs := map[string]string{"type": sc.Type}
		if u := names(users); u != "" {
			attrs["used_by"] = u
		}
		if sc.Managed.Status != "" {
			attrs["managed_status"] = sc.Managed.Status
		}
		exp := asset.ExposureUnknown
		if len(users) > 0 {
			exp = asset.ExposureInternet
		}
		if strings.TrimSpace(sc.Certificate) == "" {
			c.note(probe, fmt.Sprintf("SSL certificate %s (%s, status %q) has no certificate yet; key algorithm not known", sc.Name, sc.Type, sc.Managed.Status))
			continue
		}
		a, err := certAsset(loc, sc.Certificate, exp, attrs)
		if err != nil {
			c.note(probe, fmt.Sprintf("SSL certificate %s: %v", sc.Name, err))
			continue
		}
		c.emit(a)
	}
}
