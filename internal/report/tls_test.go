package report

import (
	"testing"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

func fnd(a asset.CryptoAsset) policy.Finding {
	a.Finalize()
	return policy.Finding{Asset: a}
}

func TestBuildTLSVerdicts(t *testing.T) {
	ext := asset.SourceExternal
	fs := []policy.Finding{
		// Ready: TLS 1.3, hybrid negotiated, nothing weaker.
		fnd(asset.CryptoAsset{Source: ext, Location: "a.test:443", Usage: asset.UsageKeyExchange, Algorithm: "X25519MLKEM768",
			Exposure: asset.ExposureInternet, Attributes: map[string]string{"role": "negotiated", "tls_version": "TLS 1.3", "groups_accepted": "X25519MLKEM768,ECDH-P384,ECDH-P521"}}),
		// Upgrade: TLS 1.3 but X25519 only and TLS 1.0 still on.
		fnd(asset.CryptoAsset{Source: ext, Location: "b.test:443", Usage: asset.UsageKeyExchange, Algorithm: "X25519",
			Attributes: map[string]string{"role": "negotiated", "tls_version": "TLS 1.3", "pq_supported": "false", "groups_accepted": "X25519,P-256"}}),
		fnd(asset.CryptoAsset{Source: ext, Location: "b.test:443", Usage: asset.UsageProtocol, Algorithm: "TLS-1.0"}),
		// TLS 1.2 per CNSA 1.0.
		fnd(asset.CryptoAsset{Source: ext, Location: "c.test:443", Usage: asset.UsageProtocol, Algorithm: "TLS-1.2",
			Attributes: map[string]string{"role": "endpoint-summary", "tls13_supported": "false", "tls12_supported": "true", "tls11_or_lower_supported": "false",
				"cnsa1_tls12_compliant": "true", "groups_accepted": "P-384", "tls12_groups_accepted": "P-384"}}),
		// Mitigation plan: nothing above TLS 1.1.
		fnd(asset.CryptoAsset{Source: ext, Location: "d.test:443", Usage: asset.UsageProtocol, Algorithm: "TLS-1.1",
			Attributes: map[string]string{"role": "endpoint-summary", "tls13_supported": "false", "tls12_supported": "false", "tls11_or_lower_supported": "true", "cnsa1_tls12_compliant": "n/a"}}),
		// SSH is not TLS.
		fnd(asset.CryptoAsset{Source: ext, Location: "ssh://a.test:22", Usage: asset.UsageKeyExchange, Algorithm: "curve25519-sha256"}),
	}
	got := map[string]TLSEndpoint{}
	for _, e := range BuildTLS(fs) {
		got[e.Endpoint] = e
	}
	if len(got) != 4 {
		t.Fatalf("want 4 endpoints, got %d: %+v", len(got), got)
	}
	want := map[string]string{"a.test:443": VerdictReady, "b.test:443": VerdictUpgrade, "c.test:443": VerdictTLS12CNSA, "d.test:443": VerdictMitigationPlan}
	for k, v := range want {
		if got[k].Verdict != v {
			t.Errorf("%s: verdict %q, want %q (%+v)", k, got[k].Verdict, v, got[k])
		}
	}
	b := got["b.test:443"]
	if !b.Legacy || b.PQ != "no" || len(b.WeakGroups) != 2 || len(b.Steps) == 0 {
		t.Errorf("b: %+v", b)
	}
	if got["a.test:443"].PQ != "negotiated" || len(got["a.test:443"].Steps) != 0 {
		t.Errorf("a: %+v", got["a.test:443"])
	}

	// A managed edge with weaker groups goes to the mitigation plan.
	m := BuildTLS([]policy.Finding{fnd(asset.CryptoAsset{Source: ext, Location: "e.test:443", Usage: asset.UsageKeyExchange, Algorithm: "X25519MLKEM768", Product: "Vercel",
		Attributes: map[string]string{"role": "negotiated", "tls_version": "TLS 1.3", "groups_accepted": "X25519MLKEM768,X25519"}})})
	if len(m) != 1 || m[0].Verdict != VerdictMitigationPlan {
		t.Errorf("managed edge: %+v", m)
	}
}
