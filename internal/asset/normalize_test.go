package asset

import "testing"

func TestNormalize(t *testing.T) {
	cases := []struct {
		raw  string
		bits int
		want string
	}{
		{"prime256v1", 0, ECDSAP256},
		{"ecdsa-sha2-nistp256", 0, ECDSAP256},
		{"ES384", 0, ECDSAP384},
		{"secp521r1", 0, ECDSAP521},
		{"CurveP256", 0, ECDHP256},
		{"curve25519-sha256@libssh.org", 0, X25519},
		{"curve25519-sha256", 0, X25519},
		{"ssh-ed25519", 0, Ed25519},
		{"EdDSA", 0, Ed25519},
		{"X25519MLKEM768", 0, X25519MLKEM768},
		{"mlkem768x25519-sha256", 0, MLKEM768X25519SSH},
		{"sntrup761x25519-sha512@openssh.com", 0, SNTRUP761X25519},
		{"SecP384r1MLKEM1024", 0, SecP384r1MLKEM1024},
		{"ML-KEM-1024", 0, "ML-KEM-1024"},
		{"ml-dsa-65", 0, "ML-DSA-65"},
		{"RS256", 2048, "RSA-2048"},
		{"rsa", 0, "RSA"},
		{"RSA_4096", 0, "RSA-4096"},
		{"ssh-rsa", 3072, "RSA-3072"},
		{"ssh-dss", 1024, "DSA-1024"},
		{"diffie-hellman-group14-sha256", 0, "DH-2048"},
		{"diffie-hellman-group1-sha1", 0, "DH-1024"},
		{"ffdhe3072", 0, "DH-3072"},
		{"secp256k1", 0, Secp256k1},
		{"something-new", 0, "something-new"},
	}
	for _, c := range cases {
		if got := Normalize(c.raw, c.bits); got != c.want {
			t.Errorf("Normalize(%q, %d) = %q, want %q", c.raw, c.bits, got, c.want)
		}
	}
}

func TestFromJWK(t *testing.T) {
	if got := FromJWK("RSA", "", "RS256", 2048); got != "RSA-2048" {
		t.Errorf("got %q", got)
	}
	if got := FromJWK("EC", "P-256", "ES256", 0); got != ECDSAP256 {
		t.Errorf("got %q", got)
	}
	if got := FromJWK("OKP", "Ed25519", "EdDSA", 0); got != Ed25519 {
		t.Errorf("got %q", got)
	}
}

func TestFamily(t *testing.T) {
	for alg, fam := range map[string]string{
		"RSA-2048": "RSA", ECDSAP256: "ECDSA", X25519: "ECDH", Ed25519: "EdDSA",
		X25519MLKEM768: "hybrid-KEM", "ML-KEM-768": "ML-KEM", "ML-DSA-87": "ML-DSA", "DH-2048": "DH",
	} {
		if got := Family(alg); got != fam {
			t.Errorf("Family(%q) = %q, want %q", alg, got, fam)
		}
	}
}

func TestIDStable(t *testing.T) {
	a := CryptoAsset{Source: SourceExternal, Location: "x:443", Usage: UsageKeyExchange, Algorithm: X25519}
	b := a
	a.Finalize()
	b.Finalize()
	if a.ID != b.ID || len(a.ID) != 16 {
		t.Fatalf("unstable id %q %q", a.ID, b.ID)
	}
}
