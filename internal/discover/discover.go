// Package discover finds hosts to probe and decides which of them the user
// owns: apex ownership, certificate SAN expansion, Certificate Transparency
// (opt-in), CIDR expansion and DNS resolution.
//
// Nothing here probes a host. The only outbound calls are DNS lookups
// through the system resolver and, when the caller opts in, one HTTPS GET
// per apex to crt.sh (see CT).
package discover

import (
	"net/netip"
	"sort"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// CleanHost lowercases a DNS name and strips a trailing dot, a leading
// wildcard label and surrounding space. It returns "" for anything that is
// not a plausible host name (RFC 1123 section 2.1 letters, digits, hyphens
// and dots; underscores are accepted because real zones use them).
func CleanHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "*.")
	if h == "" || len(h) > 253 {
		return ""
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return ""
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return ""
			}
		}
	}
	return h
}

// Owned reports whether host is one of the apexes or a name under one.
// The match is on whole labels: "notexample.com" is not under
// "example.com". IP addresses are never owned by an apex.
func Owned(host string, apexes []string) bool {
	h := CleanHost(host)
	if h == "" {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	for _, a := range apexes {
		a = CleanHost(a)
		// A single label ("com") is a public suffix, not an apex.
		if a == "" || !strings.Contains(a, ".") {
			continue
		}
		if h == a || strings.HasSuffix(h, "."+a) {
			return true
		}
	}
	return false
}

// SANs returns the DNS names found in the "sans" attribute of leaf
// certificate assets (set by the external collector), cleaned, with
// wildcards stripped to their parent name, deduplicated and sorted.
func SANs(assets []asset.CryptoAsset) []string {
	seen := map[string]bool{}
	for _, a := range assets {
		if a.Usage != asset.UsageCertificate || a.Attributes["chain_position"] != "leaf" {
			continue
		}
		for _, n := range strings.Split(a.Attributes["sans"], ",") {
			if h := CleanHost(n); h != "" {
				seen[h] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}
