package fix

import (
	"strings"
	"testing"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

func finding(t *testing.T, a asset.CryptoAsset) policy.Finding {
	t.Helper()
	p, err := policy.Load("interim-2026-12")
	if err != nil {
		t.Fatal(err)
	}
	a.Finalize()
	return policy.Finding{Asset: a, Classification: p.Classify(a)}
}

func TestRecipes(t *testing.T) {
	b, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		a      asset.CryptoAsset
		recipe string
		action string
	}{
		{asset.CryptoAsset{Source: "external", Location: "h:443", Usage: "key-exchange", Algorithm: "X25519",
			Attributes: map[string]string{"role": "negotiated", "pq_supported_not_negotiated": "true", "pq_groups_supported": "X25519MLKEM768"}},
			"tls-pq-not-preferred", ActionTLSConfig},
		{asset.CryptoAsset{Source: "external", Location: "h:443", Usage: "key-exchange", Algorithm: "X25519",
			Attributes: map[string]string{"role": "negotiated"}}, "tls-enable-pq", ActionUpgrade},
		{asset.CryptoAsset{Source: "external", Location: "h:443", Usage: "key-exchange", Algorithm: "ECDH-P256",
			Attributes: map[string]string{"role": "accepted"}}, "tls-remove-weak-groups", ActionTLSConfig},
		{asset.CryptoAsset{Source: "external", Location: "h:443", Usage: "key-exchange", Algorithm: "X25519MLKEM768",
			Attributes: map[string]string{"role": "negotiated"}}, "no-action", ActionNone},
		{asset.CryptoAsset{Source: "external", Location: "ssh://h:22", Usage: "key-exchange", Algorithm: "X25519",
			Attributes: map[string]string{"role": "negotiated"}}, "ssh-kex-negotiated", ActionUpgrade},
		{asset.CryptoAsset{Source: "external", Location: "h:443", Usage: "certificate", Algorithm: "ECDSA-P256",
			Attributes: map[string]string{"chain_position": "leaf", "not_after": "2027-01-01"}}, "cert-leaf-reissue", ActionCertificates},
		{asset.CryptoAsset{Source: "external", Location: "ca:R3", Usage: "certificate", Algorithm: "RSA-2048",
			Attributes: map[string]string{"chain_position": "intermediate"}}, "cert-ca-managed", ActionCannotFixYet},
		{asset.CryptoAsset{Source: "external", Location: "h:443", Usage: "protocol", Algorithm: "TLS-1.2"}, "tls-enable-13", ActionUpgrade},
		{asset.CryptoAsset{Source: "external", Location: "s.a.run.app:443", Usage: "key-exchange", Algorithm: "X25519",
			Attributes: map[string]string{"role": "accepted", "tls_managed_by": "Google Cloud Run"}}, "tls-managed-key-exchange", ActionCannotFixYet},
		{asset.CryptoAsset{Source: "external", Location: "s.a.run.app:443", Usage: "certificate", Algorithm: "ECDSA-P256",
			Attributes: map[string]string{"chain_position": "leaf", "not_after": "2027-01-01", "tls_managed_by": "Google Cloud Run"}}, "tls-managed-certificate", ActionCannotFixYet},
		{asset.CryptoAsset{Source: "repo", Location: "a.py:1", Usage: "signature", Algorithm: "RSA-1024"}, "generic-legacy", ActionUpgrade},
	}
	for _, c := range cases {
		f := b.For(finding(t, c.a))
		if f.RecipeID != c.recipe || f.Action != c.action {
			t.Errorf("%s %s %v: got %s/%s, want %s/%s", c.a.Location, c.a.Algorithm, c.a.Attributes, f.RecipeID, f.Action, c.recipe, c.action)
		}
		for _, s := range append(f.Steps, f.Title) {
			if strings.Contains(s, "{") && strings.Contains(s, "}") {
				t.Errorf("%s: unfilled placeholder in %q", f.RecipeID, s)
			}
		}
	}
}
