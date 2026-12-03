package gcp

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// leafCertificate returns the first CERTIFICATE block of a PEM chain. Other
// block types are skipped without being parsed, so a private key that ended
// up in the field by mistake is never read.
func leafCertificate(pemText string) (*x509.Certificate, int, error) {
	rest := []byte(pemText)
	var leaf *x509.Certificate
	n := 0
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		n++
		if leaf == nil {
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, 0, fmt.Errorf("parse certificate: %w", err)
			}
			leaf = c
		}
	}
	if leaf == nil {
		return nil, 0, errors.New("no PEM certificate found")
	}
	return leaf, n, nil
}

// certAsset describes the leaf certificate of a PEM chain.
func certAsset(location, pemText string, exp asset.Exposure, attrs map[string]string) (asset.CryptoAsset, error) {
	cert, n, err := leafCertificate(pemText)
	if err != nil {
		return asset.CryptoAsset{}, err
	}
	alg, bits := asset.FromPublicKey(cert.PublicKey)
	if attrs == nil {
		attrs = map[string]string{}
	}
	attrs["chain_position"] = "leaf"
	attrs["not_after"] = cert.NotAfter.UTC().Format(time.DateOnly)
	attrs["signature_algorithm"] = cert.SignatureAlgorithm.String()
	attrs["subject"] = cert.Subject.String()
	attrs["issuer"] = cert.Issuer.String()
	if len(cert.DNSNames) > 0 {
		attrs["dns_names"] = strings.Join(cert.DNSNames, ",")
	}
	if n > 1 {
		attrs["chain_length"] = fmt.Sprint(n)
	}
	return asset.CryptoAsset{
		Location:    location,
		Usage:       asset.UsageCertificate,
		Algorithm:   alg,
		KeyBits:     bits,
		Exposure:    exp,
		Confidence:  asset.ConfidenceHigh,
		Fingerprint: asset.Fingerprint(cert.RawSubjectPublicKeyInfo),
		Evidence:    asset.Evidence{Observed: fmt.Sprintf("certificate %s, expires %s", cert.Subject.String(), attrs["not_after"])},
		Attributes:  attrs,
	}, nil
}

type cmCertificate struct {
	Name           string   `json:"name"`
	PEMCertificate string   `json:"pemCertificate"`
	SANDNSNames    []string `json:"sanDnsnames"`
	ExpireTime     string   `json:"expireTime"`
	Scope          string   `json:"scope"`
	Managed        *struct {
		State string `json:"state"`
	} `json:"managed"`
	UsedBy []struct {
		Name string `json:"name"`
	} `json:"usedBy"`
}

func (c *collector) scanCertificateManager(ctx context.Context) {
	const probe = "certificate-manager"
	var certs []cmCertificate
	var unreachable []string
	err := pages(ctx, func(tok string) (string, error) {
		var r struct {
			Certificates  []cmCertificate `json:"certificates"`
			NextPageToken string          `json:"nextPageToken"`
			Unreachable   []string        `json:"unreachable"`
		}
		q := url.Values{"pageSize": {"500"}}
		if tok != "" {
			q.Set("pageToken", tok)
		}
		u := c.ep.CertificateManager + "/v1/projects/" + url.PathEscape(c.project) + "/locations/-/certificates"
		if err := c.get(ctx, u, q, &r); err != nil {
			return "", err
		}
		certs = append(certs, r.Certificates...)
		unreachable = append(unreachable, r.Unreachable...)
		return r.NextPageToken, nil
	})
	if err != nil {
		c.note(probe, "Certificate Manager: "+describe(err, "certificatemanager.googleapis.com", "certificatemanager.certs.list"))
	}
	if len(unreachable) > 0 {
		sort.Strings(unreachable)
		c.note(probe, "Certificate Manager: some locations unreachable: "+strings.Join(unreachable, ", "))
	}
	for _, cm := range certs {
		attrs := map[string]string{"type": "SELF_MANAGED"}
		if cm.Managed != nil {
			attrs["type"] = "MANAGED"
			if cm.Managed.State != "" {
				attrs["managed_status"] = cm.Managed.State
			}
		}
		if cm.Scope != "" {
			attrs["scope"] = cm.Scope
		}
		var used []string
		for _, u := range cm.UsedBy {
			used = append(used, u.Name)
		}
		exp := asset.ExposureUnknown
		if len(used) > 0 {
			attrs["used_by"] = strings.Join(used, ",")
			exp = asset.ExposureInternet
		}
		if strings.TrimSpace(cm.PEMCertificate) == "" {
			c.note(probe, fmt.Sprintf("certificate %s has no PEM certificate yet; key algorithm not known", cm.Name))
			continue
		}
		a, err := certAsset(cm.Name, cm.PEMCertificate, exp, attrs)
		if err != nil {
			c.note(probe, fmt.Sprintf("certificate %s: %v", cm.Name, err))
			continue
		}
		c.emit(a)
	}
}
