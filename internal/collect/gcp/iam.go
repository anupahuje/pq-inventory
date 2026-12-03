package gcp

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/url"
	"path"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

type serviceAccount struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Disabled bool   `json:"disabled"`
}

// saKey is the subset of ServiceAccountKey the collector reads. It has no
// field for private key data: the list call does not return it, and if it
// ever did, json.Unmarshal would drop it.
type saKey struct {
	Name            string `json:"name"`
	KeyAlgorithm    string `json:"keyAlgorithm"`
	KeyOrigin       string `json:"keyOrigin"`
	KeyType         string `json:"keyType"`
	ValidAfterTime  string `json:"validAfterTime"`
	ValidBeforeTime string `json:"validBeforeTime"`
	Disabled        bool   `json:"disabled"`
	// PublicKeyData is a base64 X.509 PEM certificate, when the API includes it.
	PublicKeyData string `json:"publicKeyData"`
}

// saAlgorithm maps keyAlgorithm values.
func saAlgorithm(raw string) (string, int) {
	switch raw {
	case "KEY_ALG_RSA_1024":
		return "RSA-1024", 1024
	case "KEY_ALG_RSA_2048":
		return "RSA-2048", 2048
	}
	return "unknown", 0
}

func (c *collector) scanServiceAccountKeys(ctx context.Context) {
	const probe = "iam-service-account-keys"
	var accounts []serviceAccount
	err := pages(ctx, func(tok string) (string, error) {
		var r struct {
			Accounts      []serviceAccount `json:"accounts"`
			NextPageToken string           `json:"nextPageToken"`
		}
		q := url.Values{"pageSize": {"100"}}
		if tok != "" {
			q.Set("pageToken", tok)
		}
		if err := c.get(ctx, c.ep.IAM+"/v1/projects/"+url.PathEscape(c.project)+"/serviceAccounts", q, &r); err != nil {
			return "", err
		}
		accounts = append(accounts, r.Accounts...)
		return r.NextPageToken, nil
	})
	if err != nil {
		c.note(probe, "service accounts: "+describe(err, "iam.googleapis.com", "iam.serviceAccounts.list"))
		return
	}
	systemManaged := 0
	for _, sa := range accounts {
		if ctx.Err() != nil {
			return
		}
		name := sa.Name
		if name == "" {
			name = "projects/" + c.project + "/serviceAccounts/" + sa.Email
		}
		// One list call per account, all key types, so that system-managed
		// keys can be counted. Only key metadata and public keys come back.
		var r struct {
			Keys []saKey `json:"keys"`
		}
		if err := c.get(ctx, c.ep.IAM+"/v1/"+resourcePath(name)+"/keys", nil, &r); err != nil {
			c.note(probe, fmt.Sprintf("keys of %s: %s", sa.Email, describe(err, "iam.googleapis.com", "iam.serviceAccountKeys.list")))
			continue
		}
		for _, k := range r.Keys {
			if k.KeyType != "USER_MANAGED" {
				systemManaged++
				continue
			}
			alg, bits := saAlgorithm(k.KeyAlgorithm)
			attrs := map[string]string{
				"service_account": sa.Email,
				"key_id":          path.Base(k.Name),
				"key_algorithm":   k.KeyAlgorithm,
			}
			for key, v := range map[string]string{"valid_after": k.ValidAfterTime, "valid_before": k.ValidBeforeTime, "key_origin": k.KeyOrigin} {
				if v != "" {
					attrs[key] = v
				}
			}
			if k.Disabled {
				attrs["disabled"] = "true"
			}
			if sa.Disabled {
				attrs["service_account_disabled"] = "true"
			}
			a := asset.CryptoAsset{
				Location:  k.Name,
				Usage:     asset.UsageSignature,
				Algorithm: alg,
				KeyBits:   bits,
				// A downloaded key can be used from anywhere, but the key
				// itself is not served by an endpoint.
				Exposure:   asset.ExposureUnknown,
				Confidence: asset.ConfidenceHigh,
				Evidence:   asset.Evidence{Observed: fmt.Sprintf("user-managed key %s for %s (%s)", path.Base(k.Name), sa.Email, k.KeyAlgorithm)},
				Attributes: attrs,
			}
			if fp, pubAlg, pubBits := publicKeyInfo(k.PublicKeyData); fp != "" {
				a.Fingerprint = fp
				if alg == "unknown" {
					a.Algorithm, a.KeyBits = pubAlg, pubBits
				}
			}
			c.emit(a)
		}
	}
	if systemManaged > 0 {
		c.note(probe, fmt.Sprintf("%d Google-managed (SYSTEM_MANAGED) service account keys not listed as findings; Google rotates them", systemManaged))
	}
}

// publicKeyInfo reads the public certificate in publicKeyData, if present.
func publicKeyInfo(b64 string) (fingerprint, alg string, bits int) {
	if b64 == "" {
		return "", "", 0
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", "", 0
	}
	var der []byte
	if b, _ := pem.Decode(raw); b != nil {
		if b.Type != "CERTIFICATE" {
			return "", "", 0
		}
		der = b.Bytes
	} else {
		der = raw
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", "", 0
	}
	alg, bits = asset.FromPublicKey(cert.PublicKey)
	return asset.Fingerprint(cert.RawSubjectPublicKeyInfo), alg, bits
}
