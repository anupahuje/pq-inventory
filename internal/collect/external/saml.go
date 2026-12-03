package external

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// SAML metadata probe: one HTTP GET of a metadata URL the user listed.
// There is no standard well-known path for SAML metadata, so no path is
// ever guessed. The document format is OASIS "Metadata for the OASIS
// Security Assertion Markup Language (SAML) V2.0" (saml-metadata-2.0-os):
// section 2.4.1.1 defines KeyDescriptor with use="signing"|"encryption",
// holding an XML Signature KeyInfo. Declared algorithms come from the
// metadata's own ds:Signature and from the "SAML v2.0 Metadata Profile for
// Algorithm Support Version 1.0" extension (alg:SigningMethod).

const (
	maxSAMLBytes    = 8 << 20
	maxSAMLEntities = 50
)

type samlAlg struct {
	Algorithm string `xml:"Algorithm,attr"`
}

type samlSignature struct {
	Method samlAlg `xml:"SignedInfo>SignatureMethod"`
}

type samlExtensions struct {
	Signing []samlAlg `xml:"SigningMethod"`
}

type samlKey struct {
	Use   string   `xml:"use,attr"`
	Certs []string `xml:"KeyInfo>X509Data>X509Certificate"`
}

type samlRole struct {
	Keys []samlKey      `xml:"KeyDescriptor"`
	Ext  samlExtensions `xml:"Extensions"`
}

type samlEntity struct {
	EntityID  string         `xml:"entityID,attr"`
	Signature *samlSignature `xml:"Signature"`
	Ext       samlExtensions `xml:"Extensions"`
	IDP       []samlRole     `xml:"IDPSSODescriptor"`
	SP        []samlRole     `xml:"SPSSODescriptor"`
	AA        []samlRole     `xml:"AttributeAuthorityDescriptor"`
}

type samlEntities struct {
	Signature *samlSignature `xml:"Signature"`
	Entities  []samlEntity   `xml:"EntityDescriptor"`
	Nested    []samlEntities `xml:"EntitiesDescriptor"`
}

func (s *Scanner) scanSAML(ctx context.Context, raw string, exp asset.Exposure, emit func(asset.CryptoAsset)) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("invalid SAML metadata URL %q", raw)
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml")
	req.Header.Set("User-Agent", "pq-inventory")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", raw, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSAMLBytes))
	if err != nil {
		return err
	}
	assets, err := SAMLAssets(raw, body, exp)
	if err != nil {
		return fmt.Errorf("%s: %w", raw, err)
	}
	for _, a := range assets {
		emit(a)
	}
	return nil
}

// SAMLAssets parses SAML metadata and returns one certificate asset per
// KeyDescriptor certificate and one signature asset per declared signature
// algorithm. Pure, so it is unit-tested. encoding/xml does not resolve
// external entities, so a hostile document cannot make it fetch anything.
func SAMLAssets(metadataURL string, body []byte, exp asset.Exposure) ([]asset.CryptoAsset, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	var entities []samlEntity
	var topSig *samlSignature
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, errors.New("not SAML metadata: no EntityDescriptor element")
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "EntityDescriptor":
			var e samlEntity
			if err := dec.DecodeElement(&e, &se); err != nil {
				return nil, fmt.Errorf("malformed SAML metadata: %w", err)
			}
			entities = []samlEntity{e}
		case "EntitiesDescriptor":
			var es samlEntities
			if err := dec.DecodeElement(&es, &se); err != nil {
				return nil, fmt.Errorf("malformed SAML metadata: %w", err)
			}
			topSig = es.Signature
			entities = flattenSAML(es, nil)
		default:
			return nil, fmt.Errorf("not SAML metadata: root element is %q", se.Name.Local)
		}
		break
	}
	if len(entities) > maxSAMLEntities {
		entities = entities[:maxSAMLEntities]
	}
	var out []asset.CryptoAsset
	seen := map[string]bool{}
	add := func(a asset.CryptoAsset) {
		a.Finalize()
		if !seen[a.ID] {
			seen[a.ID] = true
			out = append(out, a)
		}
	}
	for _, e := range entities {
		id := cleanText(e.EntityID, 200)
		roles := []struct {
			name  string
			roles []samlRole
		}{{"idp", e.IDP}, {"sp", e.SP}, {"attribute-authority", e.AA}}
		var signingAlgs []string // algorithms of the entity's signing certificates
		rsaBits := 0
		methods := map[string]string{} // URI -> where it was declared
		for _, m := range e.Ext.Signing {
			methods[m.Algorithm] = "SigningMethod extension"
		}
		for _, rg := range roles {
			for _, role := range rg.roles {
				for _, m := range role.Ext.Signing {
					methods[m.Algorithm] = "SigningMethod extension"
				}
				for _, k := range role.Keys {
					use := strings.ToLower(strings.TrimSpace(k.Use))
					if use != "signing" && use != "encryption" {
						// No use attribute: the key serves both purposes
						// (saml-metadata-2.0-os section 2.4.1.1).
						use = "signing+encryption"
					}
					for _, b64 := range k.Certs {
						der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(b64), ""))
						if err != nil {
							continue
						}
						c, err := x509.ParseCertificate(der)
						if err != nil {
							continue
						}
						alg, bits := asset.FromPublicKey(c.PublicKey)
						if strings.Contains(use, "signing") {
							signingAlgs = append(signingAlgs, alg)
							if asset.Family(alg) == "RSA" && (rsaBits == 0 || bits < rsaBits) {
								rsaBits = bits
							}
						}
						fp := asset.Fingerprint(c.RawSubjectPublicKeyInfo)
						notAfter := c.NotAfter.UTC().Format("2006-01-02")
						add(asset.CryptoAsset{
							Source: asset.SourceExternal, Usage: asset.UsageCertificate,
							Location:  fmt.Sprintf("%s#%s/%s/%s", metadataURL, rg.name, use, fp[7:23]),
							Algorithm: alg, KeyBits: bits, Exposure: exp, Confidence: asset.ConfidenceHigh,
							Fingerprint: fp, Product: "SAML " + rg.name + " " + id,
							Evidence: asset.Evidence{Observed: fmt.Sprintf("SAML %s %q publishes a %s certificate with a %s key, signed with %s, expiring %s.",
								rg.name, id, use, alg, c.SignatureAlgorithm, notAfter)},
							Attributes: map[string]string{
								"system_type":         asset.SystemIdentity,
								"saml_entity_id":      id,
								"saml_role":           rg.name,
								"use":                 use,
								"subject":             c.Subject.String(),
								"issuer":              c.Issuer.String(),
								"signature_algorithm": c.SignatureAlgorithm.String(),
								"not_after":           notAfter,
							},
						})
					}
				}
			}
		}
		for _, sig := range []*samlSignature{e.Signature, topSig} {
			if sig != nil && sig.Method.Algorithm != "" {
				methods[sig.Method.Algorithm] = "metadata signature"
			}
		}
		for uri, where := range methods {
			alg, bits := samlSignatureAlgorithm(uri, signingAlgs, rsaBits)
			if alg == "" {
				continue // HMAC or unknown: not public-key
			}
			frag := uri
			if i := strings.LastIndexAny(uri, "#/"); i >= 0 {
				frag = uri[i+1:]
			}
			add(asset.CryptoAsset{
				Source: asset.SourceExternal, Usage: asset.UsageSignature,
				Location:  fmt.Sprintf("%s#signature-method/%s", metadataURL, cleanText(frag, 60)),
				Algorithm: alg, KeyBits: bits, Exposure: exp, Confidence: asset.ConfidenceMedium,
				Product: "SAML entity " + id,
				Evidence: asset.Evidence{Observed: fmt.Sprintf("SAML entity %q declares signature algorithm %s (%s).",
					id, cleanText(uri, 120), where)},
				Attributes: map[string]string{
					"system_type":      asset.SystemIdentity,
					"saml_entity_id":   id,
					"role":             "saml-signature-method",
					"signature_method": cleanText(uri, 120),
					"declared_in":      where,
				},
			})
		}
	}
	// Map iteration above is unordered; keep output stable.
	sortAssets(out)
	return out, nil
}

func flattenSAML(es samlEntities, out []samlEntity) []samlEntity {
	out = append(out, es.Entities...)
	for _, n := range es.Nested {
		if len(out) > maxSAMLEntities {
			break
		}
		out = flattenSAML(n, out)
	}
	return out
}

// samlSignatureAlgorithm maps an XML Signature algorithm URI (XML Signature
// 1.1 section 6.4, RFC 9231 section 2.3) to a canonical name. The URI names
// the family and hash only, so the key size or curve comes from the
// entity's signing certificates when one of the same family is published.
func samlSignatureAlgorithm(uri string, signingAlgs []string, rsaBits int) (string, int) {
	u := strings.ToLower(uri)
	first := func(family string) string {
		for _, a := range signingAlgs {
			if asset.Family(a) == family {
				return a
			}
		}
		return ""
	}
	switch {
	case strings.Contains(u, "hmac"):
		return "", 0
	case strings.Contains(u, "ecdsa"):
		if a := first("ECDSA"); a != "" {
			return a, 0
		}
		return "ECDSA-unknown-curve", 0
	case strings.Contains(u, "ed25519"):
		return asset.Ed25519, 0
	case strings.Contains(u, "ed448"):
		return asset.Ed448, 0
	case strings.Contains(u, "rsa"):
		return asset.RSA(rsaBits), rsaBits
	case strings.Contains(u, "dsa"):
		return "DSA", 0
	}
	return "", 0
}

func cleanText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > limit {
		s = s[:limit]
	}
	return s
}

func sortAssets(as []asset.CryptoAsset) {
	for i := 1; i < len(as); i++ {
		for j := i; j > 0 && as[j].Location < as[j-1].Location; j-- {
			as[j], as[j-1] = as[j-1], as[j]
		}
	}
}
