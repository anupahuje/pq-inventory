package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// CycloneDX 1.6 CBOM: one cryptographic-asset component per finding.

type cdxBOM struct {
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber"`
	Version      int            `json:"version"`
	Metadata     cdxMetadata    `json:"metadata"`
	Components   []cdxComponent `json:"components"`
}

type cdxMetadata struct {
	Timestamp  string        `json:"timestamp"`
	Tools      cdxTools      `json:"tools"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxTools struct {
	Components []cdxToolComponent `json:"components"`
}

type cdxToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxComponent struct {
	Type             string        `json:"type"`
	BOMRef           string        `json:"bom-ref"`
	Name             string        `json:"name"`
	CryptoProperties cdxCrypto     `json:"cryptoProperties"`
	Evidence         *cdxEvidence  `json:"evidence,omitempty"`
	Properties       []cdxProperty `json:"properties,omitempty"`
}

type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences"`
}

type cdxOccurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type cdxCrypto struct {
	AssetType                       string              `json:"assetType"`
	AlgorithmProperties             *cdxAlgorithm       `json:"algorithmProperties,omitempty"`
	CertificateProperties           *cdxCertificate     `json:"certificateProperties,omitempty"`
	ProtocolProperties              *cdxProtocol        `json:"protocolProperties,omitempty"`
	RelatedCryptoMaterialProperties *cdxRelatedMaterial `json:"relatedCryptoMaterialProperties,omitempty"`
	OID                             string              `json:"oid,omitempty"`
}

type cdxAlgorithm struct {
	Primitive                string   `json:"primitive"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	Curve                    string   `json:"curve,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	NISTQuantumSecurityLevel int      `json:"nistQuantumSecurityLevel"`
}

type cdxCertificate struct {
	SubjectName       string `json:"subjectName,omitempty"`
	IssuerName        string `json:"issuerName,omitempty"`
	NotValidAfter     string `json:"notValidAfter,omitempty"`
	CertificateFormat string `json:"certificateFormat"`
}

type cdxProtocol struct {
	Type    string `json:"type"`
	Version string `json:"version,omitempty"`
}

type cdxRelatedMaterial struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
	Size int    `json:"size,omitempty"`
}

// quantumLevel is the NIST post-quantum security category; 0 for classical.
func quantumLevel(alg string) int {
	switch {
	case strings.Contains(alg, "1024") && strings.Contains(alg, "KEM"), alg == "ML-DSA-87":
		return 5
	case strings.Contains(alg, "768") && strings.Contains(strings.ToUpper(alg), "KEM"), alg == "ML-DSA-65":
		return 3
	case alg == "ML-DSA-44":
		return 2
	case alg == "ML-KEM-512":
		return 1
	}
	return 0
}

func primitive(a asset.CryptoAsset) (prim string, funcs []string) {
	fam := asset.Family(a.Algorithm)
	switch a.Usage {
	case asset.UsageKeyExchange:
		switch fam {
		case "ML-KEM", "hybrid-KEM":
			return "kem", []string{"encapsulate", "decapsulate"}
		case "RSA":
			return "pke", []string{"encrypt", "decrypt"}
		}
		return "key-agree", []string{"keygen"}
	case asset.UsageKeyWrap:
		if fam == "RSA" {
			return "pke", []string{"encrypt", "decrypt"}
		}
		return "kem", []string{"encapsulate", "decapsulate"}
	}
	if fam == "unknown" {
		return "unknown", nil
	}
	return "signature", []string{"sign", "verify"}
}

func curveOf(alg string) string {
	switch alg {
	case asset.ECDSAP256, asset.ECDHP256:
		return "secp256r1"
	case asset.ECDSAP384, asset.ECDHP384:
		return "secp384r1"
	case asset.ECDSAP521, asset.ECDHP521:
		return "secp521r1"
	case asset.X25519, asset.Ed25519:
		return "Curve25519"
	case asset.Secp256k1, asset.ECDHSecp256k1:
		return "secp256k1"
	}
	return ""
}

// WriteCBOM writes a CycloneDX 1.6 cryptography bill of materials.
func WriteCBOM(w io.Writer, r *Report) error {
	seed := sha256.Sum256([]byte(r.GeneratedAt.String() + r.Version))
	h := hex.EncodeToString(seed[:16])
	bom := cdxBOM{
		BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		SerialNumber: fmt.Sprintf("urn:uuid:%s-%s-4%s-8%s-%s", h[0:8], h[8:12], h[13:16], h[17:20], h[20:32]),
		Metadata: cdxMetadata{
			Timestamp:  r.GeneratedAt.Format("2006-01-02T15:04:05Z"),
			Tools:      cdxTools{Components: []cdxToolComponent{{Type: "application", Name: "pq-inventory", Version: r.Version}}},
			Properties: []cdxProperty{{"pq-inventory:profile", fmt.Sprintf("%s v%d", r.Profile.Name, r.Profile.Version)}},
		},
		Components: []cdxComponent{},
	}
	for _, f := range r.Findings {
		a := f.Asset
		c := cdxComponent{Type: "cryptographic-asset", BOMRef: a.ID, Name: a.Algorithm}
		switch a.Usage {
		case asset.UsageCertificate:
			c.Name = "certificate " + a.Attributes["subject"]
			if a.Attributes["subject"] == "" {
				c.Name = "certificate " + a.Location
			}
			c.CryptoProperties = cdxCrypto{AssetType: "certificate", CertificateProperties: &cdxCertificate{
				SubjectName: a.Attributes["subject"], IssuerName: a.Attributes["issuer"], CertificateFormat: "X.509",
			}}
			if na := a.Attributes["not_after"]; na != "" {
				c.CryptoProperties.CertificateProperties.NotValidAfter = na + "T00:00:00Z"
			}
		case asset.UsageProtocol:
			proto, ver := "tls", strings.TrimPrefix(a.Algorithm, "TLS-")
			c.CryptoProperties = cdxCrypto{AssetType: "protocol", ProtocolProperties: &cdxProtocol{Type: proto, Version: ver}}
		default:
			prim, funcs := primitive(a)
			alg := &cdxAlgorithm{Primitive: prim, Curve: curveOf(a.Algorithm), CryptoFunctions: funcs, NISTQuantumSecurityLevel: quantumLevel(a.Algorithm)}
			if a.KeyBits > 0 {
				alg.ParameterSetIdentifier = fmt.Sprint(a.KeyBits)
			}
			c.CryptoProperties = cdxCrypto{AssetType: "algorithm", AlgorithmProperties: alg}
		}
		c.Evidence = &cdxEvidence{Occurrences: []cdxOccurrence{{Location: a.Location, Line: a.Line, AdditionalContext: a.Evidence.Observed}}}
		props := []cdxProperty{
			{"pq-inventory:source", string(a.Source)},
			{"pq-inventory:usage", string(a.Usage)},
			{"pq-inventory:algorithm", a.Algorithm},
			{"pq-inventory:status", string(f.Classification.Status)},
			{"pq-inventory:basis", string(f.Classification.Basis)},
			{"pq-inventory:severity", string(f.Severity)},
			{"pq-inventory:exposure", string(a.Exposure)},
		}
		if f.Classification.RationaleBasis != "" {
			props = append(props, cdxProperty{"pq-inventory:rationale_basis", string(f.Classification.RationaleBasis)})
		}
		if a.KeyBits > 0 {
			props = append(props, cdxProperty{"pq-inventory:key_bits", fmt.Sprint(a.KeyBits)})
		}
		if a.Fingerprint != "" {
			props = append(props, cdxProperty{"pq-inventory:public_key_fingerprint", a.Fingerprint})
		}
		if f.Fix != nil {
			props = append(props, cdxProperty{"pq-inventory:fix", f.Fix.Title})
		}
		c.Properties = props
		bom.Components = append(bom.Components, c)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}
