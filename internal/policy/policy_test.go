package policy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

func mustLoad(t *testing.T, name string) *Profile {
	t.Helper()
	p, err := Load(name)
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	return p
}

func TestBuiltinProfilesLoadAndCite(t *testing.T) {
	names := BuiltinNames()
	if len(names) != 3 {
		t.Fatalf("want 3 built-in profiles, got %v", names)
	}
	for _, n := range names {
		p := mustLoad(t, n)
		if p.Name != n {
			t.Errorf("file %s declares profile %s", n, p.Name)
		}
		for _, r := range p.Rules {
			if r.Source == "" || (r.Basis != BasisGuidance && r.Basis != BasisInference) {
				t.Errorf("%s/%s lacks source or basis", n, r.ID)
			}
		}
	}
}

func TestValidateRejectsUncitedRule(t *testing.T) {
	_, err := Parse([]byte("profile: x\nversion: 1\nrules:\n  - id: a\n    match: {algorithm: [RSA-2048]}\n    status: at-risk\n    basis: guidance\n"))
	if err == nil || !strings.Contains(err.Error(), "source") {
		t.Fatalf("want missing-source error, got %v", err)
	}
	_, err = Parse([]byte("profile: x\nversion: 1\nrules:\n  - id: a\n    match: {algorithm: [RSA-2048]}\n    status: at-risk\n    basis: hunch\n    source: me\n"))
	if err == nil || !strings.Contains(err.Error(), "basis") {
		t.Fatalf("want basis error, got %v", err)
	}
}

func a(alg string, bits int) asset.CryptoAsset {
	return asset.CryptoAsset{Source: asset.SourceExternal, Location: "h:443", Usage: asset.UsageKeyExchange, Algorithm: alg, KeyBits: bits}
}

func TestClassifyProfiles(t *testing.T) {
	type tc struct {
		alg    string
		bits   int
		status Status
		basis  Basis
	}
	table := map[string][]tc{
		"interim-2026-12": {
			{"X25519", 0, StatusAtRisk, BasisGuidance},
			{"ECDSA-P256", 0, StatusAtRisk, BasisGuidance},
			{"Ed25519", 0, StatusAtRisk, BasisGuidance},
			{"BLS12-381", 0, StatusAtRisk, BasisGuidance},
			{"ECDSA-P521", 0, StatusStopgap, BasisGuidance},
			{"TLS-1.2", 0, StatusStopgap, BasisGuidance},
			{"TLS-1.0", 0, StatusLegacy, BasisGuidance},
			{"RSA-2048", 0, StatusAtRisk, BasisGuidance},
			{"RSA", 0, StatusAtRisk, BasisGuidance},
			{"RSA-1024", 0, StatusLegacy, BasisGuidance},
			{"RSA-4096", 0, StatusStopgap, BasisGuidance},
			{"ECDSA-P384", 0, StatusStopgap, BasisGuidance},
			{"X25519MLKEM768", 0, StatusPQReady, BasisGuidance},
			{"ML-DSA-65", 0, StatusPQReady, BasisGuidance},
			{"DH-2048", 0, StatusAtRisk, BasisGuidance},
			{"sntrup761x25519", 0, StatusStopgap, BasisInference},
			{"X-Wing", 0, StatusPQReady, BasisInference},
			{"brand-new-alg", 0, StatusUnknown, ""},
		},
		"cnsa-2.0": {
			{"ML-KEM-1024", 0, StatusPQReady, BasisGuidance},
			{"LMS", 0, StatusStopgap, BasisGuidance},
			{"X25519MLKEM768", 0, StatusStopgap, BasisGuidance},
			{"RSA-3072", 0, StatusStopgap, BasisGuidance},
			{"ECDSA-P384", 0, StatusStopgap, BasisGuidance},
			{"RSA-2048", 0, StatusAtRisk, BasisGuidance},
			{"X25519", 0, StatusAtRisk, BasisGuidance},
		},
		"nist-ir-8547": {
			{"RSA-2048", 0, StatusAtRisk, BasisGuidance},
			{"RSA", 0, StatusAtRisk, BasisGuidance},
			{"ECDSA-P256", 0, StatusStopgap, BasisGuidance},
			{"X25519", 0, StatusStopgap, BasisGuidance},
			{"DSA-2048", 0, StatusLegacy, BasisGuidance},
			{"ML-KEM-768", 0, StatusPQReady, BasisGuidance},
		},
	}
	for name, cases := range table {
		p := mustLoad(t, name)
		for _, c := range cases {
			got := p.Classify(a(c.alg, c.bits))
			if got.Status != c.status || got.Basis != c.basis {
				t.Errorf("%s: %s => %s/%s (rule %s), want %s/%s", name, c.alg, got.Status, got.Basis, got.RuleID, c.status, c.basis)
			}
		}
	}
}

func TestEvaluateRanksAndDedupes(t *testing.T) {
	p := mustLoad(t, "interim-2026-12")
	in := []asset.CryptoAsset{a("X25519MLKEM768", 0), a("RSA-1024", 0), a("X25519", 0), a("X25519", 0)}
	for i := range in {
		in[i].Exposure = asset.ExposureInternet
		in[i].Confidence = asset.ConfidenceHigh
		in[i].Finalize()
	}
	f := Evaluate(p, in, nil)
	if len(f) != 3 {
		t.Fatalf("want 3 findings after dedupe, got %d", len(f))
	}
	if f[0].Asset.Algorithm != "RSA-1024" || f[2].Asset.Algorithm != "X25519MLKEM768" {
		t.Fatalf("bad order: %s, %s, %s", f[0].Asset.Algorithm, f[1].Asset.Algorithm, f[2].Asset.Algorithm)
	}
	if f[2].Severity != SeverityNone || f[0].Severity != SeverityCritical || f[0].Rank != 1 {
		t.Fatalf("bad severity/rank: %+v", f[0])
	}
}

// The 256-bit curve rule must keep the inference visible: its status rests on
// the advisory, its explanation on an expert's reading.
func TestECC256RationaleIsInference(t *testing.T) {
	p := mustLoad(t, "interim-2026-12")
	for _, alg := range []string{"ECDSA-P256", "ECDH-P256", "X25519", "Ed25519"} {
		c := p.Classify(a(alg, 0))
		if c.RationaleBasis != BasisInference || c.RationaleSource == "" || c.Rationale == "" {
			t.Errorf("%s: rationale must be marked inference with a source, got %+v", alg, c)
		}
	}
}

func TestLMSCodeSigningPassesCNSA(t *testing.T) {
	p := mustLoad(t, "cnsa-2.0")
	x := a("LMS", 0)
	x.Usage = asset.UsageCodeSigning
	if c := p.Classify(x); c.Status != StatusPQReady {
		t.Fatalf("LMS code signing: %s", c.Status)
	}
}

func TestValidateRejectsRationaleWithoutBasis(t *testing.T) {
	_, err := Parse([]byte("profile: x\nversion: 1\nrules:\n  - id: a\n    match: {algorithm: [X25519]}\n    status: at-risk\n    basis: guidance\n    source: s\n    rationale: because\n"))
	if err == nil {
		t.Fatal("want error for rationale without rationale_basis")
	}
}

func TestIKEGroupsClassified(t *testing.T) {
	cases := map[string]map[string]Status{
		"interim-2026-12": {"DH-2048-224": StatusLegacy, "DH-3072": StatusStopgap, "DH-2048": StatusAtRisk, "ECDH-P384+ML-KEM-768": StatusPQReady, "X-Wing": StatusPQReady},
		"cnsa-2.0":        {"DH-1024-160": StatusLegacy, "ECDH-P384+ML-KEM-1024": StatusPQReady, "ECDH-P384+ML-KEM-768": StatusStopgap, "DH-3072": StatusStopgap},
		"nist-ir-8547":    {"DH-2048-256": StatusLegacy, "ECDH-P256+ML-KEM-768": StatusPQReady},
	}
	for prof, want := range cases {
		p, err := Load(prof)
		if err != nil {
			t.Fatal(err)
		}
		for alg, st := range want {
			a := asset.CryptoAsset{Algorithm: alg, Usage: asset.UsageKeyExchange}
			if n := asset.Family(alg); n == "DH" {
				fmt.Sscanf(strings.TrimPrefix(alg, "DH-"), "%d", &a.KeyBits)
			}
			if got := p.Classify(a).Status; got != st {
				t.Errorf("%s %s: %s, want %s", prof, alg, got, st)
			}
		}
	}
}

func TestEveryRuleHasATitle(t *testing.T) {
	for _, n := range BuiltinNames() {
		p := mustLoad(t, n)
		for _, r := range p.Rules {
			if strings.TrimSpace(r.Title) == "" {
				t.Errorf("%s: rule %s has no title", n, r.ID)
			}
		}
	}
}

func TestEveryProfileNamesItsSource(t *testing.T) {
	for _, name := range BuiltinNames() {
		p, err := Load(name)
		if err != nil {
			t.Fatal(err)
		}
		if p.BasedOn == "" || !strings.HasPrefix(p.BasedOnURL, "https://") {
			t.Errorf("profile %s: based_on and an https based_on_url are required", name)
		}
	}
}
