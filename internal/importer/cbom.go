package importer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// CycloneDX CBOM import (specVersion 1.6 and later). Only public-key
// cryptography becomes an asset; symmetric ciphers and hashes are counted in
// a note. Nothing is read from fields that could hold key material: the
// importer reads names, references, sizes, curves and locations only, and a
// file that contains a PEM private key is refused as a whole.

type bomDoc struct {
	BOMFormat   string         `json:"bomFormat"`
	SpecVersion string         `json:"specVersion"`
	Components  []bomComponent `json:"components"`
}

type bomComponent struct {
	Type       string         `json:"type"`
	BOMRef     string         `json:"bom-ref"`
	Name       string         `json:"name"`
	Crypto     *bomCrypto     `json:"cryptoProperties"`
	Evidence   *bomEvidence   `json:"evidence"`
	Properties []bomProperty  `json:"properties"`
	Components []bomComponent `json:"components"`
}

type bomProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type bomEvidence struct {
	Occurrences []struct {
		Location string `json:"location"`
		Line     int    `json:"line"`
	} `json:"occurrences"`
}

type bomCrypto struct {
	AssetType string `json:"assetType"`
	Algorithm *struct {
		Primitive              string `json:"primitive"`
		ParameterSetIdentifier string `json:"parameterSetIdentifier"`
		Curve                  string `json:"curve"`
	} `json:"algorithmProperties"`
	Certificate *struct {
		SubjectName           string `json:"subjectName"`
		IssuerName            string `json:"issuerName"`
		NotValidAfter         string `json:"notValidAfter"`
		SignatureAlgorithmRef string `json:"signatureAlgorithmRef"`
		SubjectPublicKeyRef   string `json:"subjectPublicKeyRef"`
	} `json:"certificateProperties"`
	Protocol *struct {
		Type    string `json:"type"`
		Version string `json:"version"`
	} `json:"protocolProperties"`
	Material *struct {
		Type         string `json:"type"`
		AlgorithmRef string `json:"algorithmRef"`
		Size         int    `json:"size"`
	} `json:"relatedCryptoMaterialProperties"`
}

// IsCBOM reports whether data looks like a CycloneDX document.
func IsCBOM(data []byte) bool {
	t := bytes.TrimSpace(data)
	return len(t) > 0 && t[0] == '{' && bytes.Contains(t[:min(len(t), 4096)], []byte(`"bomFormat"`))
}

// maxCBOMAssets bounds what one file can add.
const maxCBOMAssets = 20000

func (c bomComponent) prop(name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return strings.TrimSpace(p.Value)
		}
	}
	return ""
}

func parseCBOM(file string, data []byte) ([]asset.CryptoAsset, []asset.Note, error) {
	if bytes.Contains(data, []byte("PRIVATE KEY")) {
		return nil, nil, errors.New(errPrivateKey.Error())
	}
	var doc bomDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, errors.New("the file is not valid JSON")
	}
	if doc.BOMFormat != "CycloneDX" {
		return nil, nil, errors.New(`not a CycloneDX document ("bomFormat" must be "CycloneDX")`)
	}

	// Flatten nested components and index them by bom-ref.
	var all []bomComponent
	var walk func([]bomComponent)
	walk = func(cs []bomComponent) {
		for _, c := range cs {
			all = append(all, c)
			walk(c.Components)
		}
	}
	walk(doc.Components)
	byRef := map[string]bomComponent{}
	for _, c := range all {
		if c.BOMRef != "" {
			byRef[c.BOMRef] = c
		}
	}

	now := time.Now().UTC()
	var assets []asset.CryptoAsset
	var notes []asset.Note
	seen := map[string]bool{}
	skipped, crypto := 0, 0
	for _, c := range all {
		if c.Type != "cryptographic-asset" || c.Crypto == nil {
			continue
		}
		crypto++
		alg, bits, usage := c.resolve(byRef, 0)
		if alg == "" || asset.Family(alg) == "unknown" {
			skipped++
			continue
		}
		name := oneLine(c.Name)
		base := asset.CryptoAsset{
			Source: asset.SourceImport, Usage: usage, Algorithm: alg, KeyBits: bits,
			Exposure: asset.ExposureUnknown, Confidence: asset.ConfidenceMedium,
			Attributes: map[string]string{"declared": "true", "cbom": "true", "name": name},
		}
		switch asset.Exposure(c.prop("pq-inventory:exposure")) {
		case asset.ExposureInternet:
			base.Exposure = asset.ExposureInternet
		case asset.ExposureInternal:
			base.Exposure = asset.ExposureInternal
		}
		if ct := c.Crypto.Certificate; ct != nil {
			if ct.SubjectName != "" {
				base.Attributes["subject"] = oneLine(ct.SubjectName)
			}
			if ct.IssuerName != "" {
				base.Attributes["issuer"] = oneLine(ct.IssuerName)
			}
			if t, err := time.Parse(time.RFC3339, ct.NotValidAfter); err == nil {
				base.Attributes["not_after"] = t.UTC().Format(time.RFC3339)
			}
		}
		if fp := c.prop("pq-inventory:public_key_fingerprint"); fp != "" {
			base.Fingerprint = fp
		}
		locs := c.locations(file)
		for _, l := range locs {
			a := base
			a.Attributes = map[string]string{}
			for k, v := range base.Attributes {
				a.Attributes[k] = v
			}
			a.Location, a.Line = l.loc, l.line
			a.Evidence = asset.Evidence{Observed: fmt.Sprintf("declared in CycloneDX file %s: %s", file, short(name)), ObservedAt: now}
			a.Finalize()
			if seen[a.ID] {
				continue
			}
			seen[a.ID] = true
			assets = append(assets, a)
			if len(assets) >= maxCBOMAssets {
				notes = append(notes, asset.Note{Target: file, Probe: KindName, Detail: fmt.Sprintf("stopped after %d assets", maxCBOMAssets)})
				return assets, notes, nil
			}
		}
	}
	if crypto == 0 {
		notes = append(notes, asset.Note{Target: file, Probe: KindName, Detail: "the CycloneDX file has no cryptographic-asset components"})
	}
	if skipped > 0 {
		notes = append(notes, asset.Note{Target: file, Probe: KindName,
			Detail: fmt.Sprintf("%d cryptographic %s not public-key cryptography (symmetric ciphers, hashes) or could not be named, and %s skipped", skipped, plural(skipped, "asset is", "assets are"), plural(skipped, "was", "were"))})
	}
	return assets, notes, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

type bomLoc struct {
	loc  string
	line int
}

func (c bomComponent) locations(file string) []bomLoc {
	var out []bomLoc
	if c.Evidence != nil {
		for _, o := range c.Evidence.Occurrences {
			if l := oneLine(o.Location); l != "" {
				out = append(out, bomLoc{l, o.Line})
			}
		}
	}
	if len(out) == 0 {
		id := c.BOMRef
		if id == "" {
			id = c.Name
		}
		out = append(out, bomLoc{"cbom://" + file + "/" + oneLine(id), 0})
	}
	return out
}

// resolve returns the canonical algorithm, key size and usage of a
// component, following algorithm references at most a few levels deep.
func (c bomComponent) resolve(byRef map[string]bomComponent, depth int) (string, int, asset.Usage) {
	if depth > 4 || c.Crypto == nil {
		return "", 0, ""
	}
	// pq-inventory's own export carries the canonical name.
	if a := c.prop("pq-inventory:algorithm"); a != "" {
		bits, _ := strconv.Atoi(c.prop("pq-inventory:key_bits"))
		return a, bits, usageOr(asset.Usage(c.prop("pq-inventory:usage")), asset.UsageSignature)
	}
	ref := func(r string) (string, int) {
		if t, ok := byRef[r]; ok && r != c.BOMRef {
			a, b, _ := t.resolve(byRef, depth+1)
			return a, b
		}
		return "", 0
	}
	switch c.Crypto.AssetType {
	case "algorithm":
		p := c.Crypto.Algorithm
		bits, prim, curve := 0, "", ""
		if p != nil {
			bits, _ = strconv.Atoi(strings.TrimSpace(p.ParameterSetIdentifier))
			prim, curve = strings.ToLower(p.Primitive), p.Curve
		}
		alg := asset.Normalize(c.Name, bits)
		if asset.Family(alg) == "unknown" && curve != "" {
			alg = asset.Normalize(curve, 0)
		}
		if asset.Family(alg) == "unknown" {
			// "ML-KEM" with parameter set "768", "RSA" with "2048".
			if bits > 0 {
				alg = asset.Normalize(c.Name+"-"+strconv.Itoa(bits), bits)
			}
		}
		usage := asset.UsageSignature
		switch prim {
		case "kem", "key-agree":
			usage = asset.UsageKeyExchange
			alg = toECDH(alg)
		case "pke":
			usage = asset.UsageKeyWrap
		}
		usage = usageOr(asset.Usage(c.prop("pq-inventory:usage")), usage)
		return alg, bitsOf(alg, bits), usage
	case "certificate":
		ct := c.Crypto.Certificate
		if ct != nil {
			if a, b := ref(ct.SubjectPublicKeyRef); a != "" {
				return a, b, asset.UsageCertificate
			}
			if a, b := ref(ct.SignatureAlgorithmRef); a != "" {
				return a, b, asset.UsageCertificate
			}
		}
		return "", 0, asset.UsageCertificate
	case "related-crypto-material":
		m := c.Crypto.Material
		if m == nil {
			return "", 0, ""
		}
		switch m.Type {
		case "public-key", "private-key", "key", "signature", "digital-signature", "certificate":
		default:
			return "", 0, ""
		}
		a, b := ref(m.AlgorithmRef)
		if m.Size > 0 {
			b = m.Size
			if asset.Family(a) == "RSA" {
				a = asset.RSA(b)
			}
		}
		if a == "" {
			a = asset.Normalize(c.Name, m.Size)
		}
		return a, b, asset.UsageSignature
	case "protocol":
		p := c.Crypto.Protocol
		if p == nil || !strings.EqualFold(p.Type, "tls") || p.Version == "" {
			return "", 0, ""
		}
		return "TLS-" + strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(p.Version)), "TLS"), 0, asset.UsageProtocol
	}
	return "", 0, ""
}

func usageOr(u, def asset.Usage) asset.Usage {
	if usages[u] {
		return u
	}
	return def
}

// toECDH turns an ECDSA curve name into the key-agreement name.
func toECDH(alg string) string {
	switch alg {
	case asset.ECDSAP256:
		return asset.ECDHP256
	case asset.ECDSAP384:
		return asset.ECDHP384
	case asset.ECDSAP521:
		return asset.ECDHP521
	}
	return alg
}

func bitsOf(alg string, bits int) int {
	if asset.Family(alg) == "RSA" || asset.Family(alg) == "DH" || asset.Family(alg) == "DSA" {
		if n := strings.LastIndex(alg, "-"); n > 0 {
			if v, err := strconv.Atoi(alg[n+1:]); err == nil {
				return v
			}
		}
		return bits
	}
	return 0
}
