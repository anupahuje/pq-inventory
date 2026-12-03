package gcp

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// kmsAlg is the canonical name of a Cloud KMS CryptoKeyVersionAlgorithm.
type kmsAlg struct {
	Name string
	Bits int
}

// kmsAlgorithms maps Cloud KMS CryptoKeyVersionAlgorithm values to canonical
// names. Source: Cloud KMS REST reference, CryptoKeyVersionAlgorithm
// (https://cloud.google.com/kms/docs/reference/rest/v1/CryptoKeyVersionAlgorithm),
// checked 2026-12. Symmetric and HMAC algorithms are in kmsSymmetric.
var kmsAlgorithms = map[string]kmsAlg{
	"RSA_SIGN_PSS_2048_SHA256":     {"RSA-2048", 2048},
	"RSA_SIGN_PSS_3072_SHA256":     {"RSA-3072", 3072},
	"RSA_SIGN_PSS_4096_SHA256":     {"RSA-4096", 4096},
	"RSA_SIGN_PSS_4096_SHA512":     {"RSA-4096", 4096},
	"RSA_SIGN_PKCS1_2048_SHA256":   {"RSA-2048", 2048},
	"RSA_SIGN_PKCS1_3072_SHA256":   {"RSA-3072", 3072},
	"RSA_SIGN_PKCS1_4096_SHA256":   {"RSA-4096", 4096},
	"RSA_SIGN_PKCS1_4096_SHA512":   {"RSA-4096", 4096},
	"RSA_SIGN_RAW_PKCS1_2048":      {"RSA-2048", 2048},
	"RSA_SIGN_RAW_PKCS1_3072":      {"RSA-3072", 3072},
	"RSA_SIGN_RAW_PKCS1_4096":      {"RSA-4096", 4096},
	"RSA_DECRYPT_OAEP_2048_SHA256": {"RSA-2048", 2048},
	"RSA_DECRYPT_OAEP_3072_SHA256": {"RSA-3072", 3072},
	"RSA_DECRYPT_OAEP_4096_SHA256": {"RSA-4096", 4096},
	"RSA_DECRYPT_OAEP_4096_SHA512": {"RSA-4096", 4096},
	"RSA_DECRYPT_OAEP_2048_SHA1":   {"RSA-2048", 2048},
	"RSA_DECRYPT_OAEP_3072_SHA1":   {"RSA-3072", 3072},
	"RSA_DECRYPT_OAEP_4096_SHA1":   {"RSA-4096", 4096},

	"EC_SIGN_P256_SHA256":      {asset.ECDSAP256, 256},
	"EC_SIGN_P384_SHA384":      {asset.ECDSAP384, 384},
	"EC_SIGN_SECP256K1_SHA256": {asset.Secp256k1, 256},
	"EC_SIGN_ED25519":          {asset.Ed25519, 256},

	// Classical KEMs (ECDH-based key encapsulation).
	"KEM_ECDH_P256": {asset.ECDHP256, 256},
	"KEM_ECDH_P384": {asset.ECDHP384, 384},
	// X-Wing: hybrid KEM combining X25519 and ML-KEM-768
	// (draft-connolly-cfrg-xwing-kem). No profile names it yet.
	"KEM_XWING": {"X-Wing", 0},

	"ML_KEM_768":  {"ML-KEM-768", 0},
	"ML_KEM_1024": {"ML-KEM-1024", 0},

	"PQ_SIGN_ML_DSA_44":                     {"ML-DSA-44", 0},
	"PQ_SIGN_ML_DSA_65":                     {"ML-DSA-65", 0},
	"PQ_SIGN_ML_DSA_87":                     {"ML-DSA-87", 0},
	"PQ_SIGN_ML_DSA_44_EXTERNAL_MU":         {"ML-DSA-44", 0},
	"PQ_SIGN_ML_DSA_65_EXTERNAL_MU":         {"ML-DSA-65", 0},
	"PQ_SIGN_ML_DSA_87_EXTERNAL_MU":         {"ML-DSA-87", 0},
	"PQ_SIGN_SLH_DSA_SHA2_128S":             {"SLH-DSA", 0},
	"PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256": {"SLH-DSA", 0},
}

// kmsSymmetric reports algorithms that are not public-key cryptography.
func kmsSymmetric(alg string) bool {
	switch {
	case alg == "GOOGLE_SYMMETRIC_ENCRYPTION", alg == "EXTERNAL_SYMMETRIC_ENCRYPTION",
		strings.HasPrefix(alg, "AES_"), strings.HasPrefix(alg, "HMAC_"):
		return true
	}
	return false
}

// MapKMSAlgorithm returns the canonical name of a Cloud KMS algorithm.
// skip is true for symmetric and HMAC algorithms. known is false for values
// not in the table; their name is then "unknown".
func MapKMSAlgorithm(raw string) (name string, bits int, skip, known bool) {
	if kmsSymmetric(raw) {
		return "", 0, true, true
	}
	if a, ok := kmsAlgorithms[raw]; ok {
		return a.Name, a.Bits, false, true
	}
	// Newer PQ values follow the same naming; map them by prefix but still
	// report them as not in the table.
	switch {
	case strings.HasPrefix(raw, "PQ_SIGN_SLH_DSA_"), strings.HasPrefix(raw, "PQ_SIGN_HASH_SLH_DSA_"):
		return "SLH-DSA", 0, false, false
	}
	return "unknown", 0, false, false
}

// kmsUsage maps a CryptoKey purpose to a usage. ok is false for purposes
// without public-key cryptography (ENCRYPT_DECRYPT, MAC, RAW_ENCRYPT_DECRYPT).
func kmsUsage(purpose string) (asset.Usage, bool) {
	switch purpose {
	case "ASYMMETRIC_SIGN":
		return asset.UsageSignature, true
	case "ASYMMETRIC_DECRYPT":
		return asset.UsageKeyWrap, true
	case "KEY_ENCAPSULATION":
		return asset.UsageKeyExchange, true
	}
	return "", false
}

type kmsVersion struct {
	Name            string `json:"name"`
	State           string `json:"state"`
	Algorithm       string `json:"algorithm"`
	ProtectionLevel string `json:"protectionLevel"`
}

type kmsKey struct {
	Name            string `json:"name"`
	Purpose         string `json:"purpose"`
	RotationPeriod  string `json:"rotationPeriod"`
	VersionTemplate struct {
		Algorithm       string `json:"algorithm"`
		ProtectionLevel string `json:"protectionLevel"`
	} `json:"versionTemplate"`
	Labels map[string]string `json:"labels"`
}

func (c *collector) scanKMS(ctx context.Context) {
	const probe = "kms"
	base := c.ep.KMS + "/v1/"
	var locations []string
	err := pages(ctx, func(tok string) (string, error) {
		var r struct {
			Locations []struct {
				Name string `json:"name"`
			} `json:"locations"`
			NextPageToken string `json:"nextPageToken"`
		}
		q := url.Values{"pageSize": {"100"}}
		if tok != "" {
			q.Set("pageToken", tok)
		}
		if err := c.get(ctx, base+"projects/"+url.PathEscape(c.project)+"/locations", q, &r); err != nil {
			return "", err
		}
		for _, l := range r.Locations {
			locations = append(locations, l.Name)
		}
		return r.NextPageToken, nil
	})
	if err != nil {
		c.note(probe, "Cloud KMS: "+describe(err, "cloudkms.googleapis.com", "cloudkms.locations.list"))
		return
	}

	var rings []string
	for _, loc := range locations {
		err := pages(ctx, func(tok string) (string, error) {
			var r struct {
				KeyRings []struct {
					Name string `json:"name"`
				} `json:"keyRings"`
				NextPageToken string `json:"nextPageToken"`
			}
			q := url.Values{"pageSize": {"1000"}}
			if tok != "" {
				q.Set("pageToken", tok)
			}
			if err := c.get(ctx, base+resourcePath(loc)+"/keyRings", q, &r); err != nil {
				return "", err
			}
			for _, k := range r.KeyRings {
				rings = append(rings, k.Name)
			}
			return r.NextPageToken, nil
		})
		if err != nil {
			d := describe(err, "cloudkms.googleapis.com", "cloudkms.keyRings.list")
			if strings.Contains(d, "not enabled") {
				// Same answer for every location: say it once.
				c.note(probe, "Cloud KMS: "+d)
				return
			}
			c.note(probe, fmt.Sprintf("Cloud KMS key rings in %s: %s", loc, d))
			if ctx.Err() != nil {
				return
			}
		}
	}

	unknown := map[string]bool{}
	for _, ring := range rings {
		var keys []kmsKey
		err := pages(ctx, func(tok string) (string, error) {
			var r struct {
				CryptoKeys    []kmsKey `json:"cryptoKeys"`
				NextPageToken string   `json:"nextPageToken"`
			}
			q := url.Values{"pageSize": {"1000"}}
			if tok != "" {
				q.Set("pageToken", tok)
			}
			if err := c.get(ctx, base+resourcePath(ring)+"/cryptoKeys", q, &r); err != nil {
				return "", err
			}
			keys = append(keys, r.CryptoKeys...)
			return r.NextPageToken, nil
		})
		if err != nil {
			c.note(probe, fmt.Sprintf("Cloud KMS keys in %s: %s", ring, describe(err, "cloudkms.googleapis.com", "cloudkms.cryptoKeys.list")))
			if ctx.Err() != nil {
				return
			}
			continue
		}
		for _, k := range keys {
			c.kmsKey(ctx, k, unknown)
		}
	}
	if len(unknown) > 0 {
		var names []string
		for n := range unknown {
			names = append(names, n)
		}
		sort.Strings(names)
		c.note(probe, "Cloud KMS algorithms not in pq-inventory's table, reported as algorithm unknown: "+strings.Join(names, ", "))
	}
}

func (c *collector) kmsKey(ctx context.Context, k kmsKey, unknown map[string]bool) {
	if _, ok := kmsUsage(k.Purpose); !ok {
		return // symmetric or MAC key
	}
	var versions []kmsVersion
	err := pages(ctx, func(tok string) (string, error) {
		var r struct {
			CryptoKeyVersions []kmsVersion `json:"cryptoKeyVersions"`
			NextPageToken     string       `json:"nextPageToken"`
		}
		q := url.Values{"pageSize": {"1000"}, "filter": {"state=ENABLED"}}
		if tok != "" {
			q.Set("pageToken", tok)
		}
		if err := c.get(ctx, c.ep.KMS+"/v1/"+resourcePath(k.Name)+"/cryptoKeyVersions", q, &r); err != nil {
			return "", err
		}
		versions = append(versions, r.CryptoKeyVersions...)
		return r.NextPageToken, nil
	})
	verErr := err != nil
	if verErr {
		c.note("kms", fmt.Sprintf("Cloud KMS versions of %s: %s; using the key's version template", k.Name,
			describe(err, "cloudkms.googleapis.com", "cloudkms.cryptoKeyVersions.list")))
	}
	for _, a := range kmsKeyAssets(k, versions, verErr, unknown) {
		c.emit(a)
	}
}

// kmsKeyAssets describes one asymmetric key: one asset per algorithm among
// its enabled versions, or the version template when none is enabled. It is
// shared by the direct API path and the Cloud Asset Inventory path.
func kmsKeyAssets(k kmsKey, versions []kmsVersion, verErr bool, unknown map[string]bool) []asset.CryptoAsset {
	usage, ok := kmsUsage(k.Purpose)
	if !ok {
		return nil
	}
	var out []asset.CryptoAsset
	// Group enabled versions by algorithm: one asset per key and algorithm.
	type group struct {
		raw, protection string
		count           int
	}
	groups := map[string]*group{}
	var order []string
	for _, v := range versions {
		if v.State != "" && v.State != "ENABLED" {
			continue
		}
		g, ok := groups[v.Algorithm]
		if !ok {
			g = &group{raw: v.Algorithm, protection: v.ProtectionLevel}
			groups[v.Algorithm] = g
			order = append(order, v.Algorithm)
		}
		g.count++
	}

	attrs := func(raw, protection, state string) map[string]string {
		m := map[string]string{
			"purpose":       k.Purpose,
			"kms_algorithm": raw,
			"state":         state,
		}
		if protection != "" {
			m["protection_level"] = protection
		}
		if k.RotationPeriod != "" {
			m["rotation_period"] = k.RotationPeriod
		}
		if t := k.VersionTemplate.Algorithm; t != "" && t != raw {
			m["template_algorithm"] = t
		}
		return m
	}
	mk := func(raw string, a map[string]string, observed string, conf asset.Confidence) {
		name, bits, skip, known := MapKMSAlgorithm(raw)
		if skip {
			return
		}
		if !known {
			unknown[raw] = true
		}
		ca := asset.CryptoAsset{
			Location:   k.Name,
			Usage:      usage,
			Algorithm:  name,
			KeyBits:    bits,
			Exposure:   asset.ExposureInternal,
			Confidence: conf,
			Evidence:   asset.Evidence{Observed: observed},
			Attributes: a,
		}
		ApplyLabels(&ca, k.Labels)
		out = append(out, ca)
	}

	if len(order) == 0 {
		state := "NO_ENABLED_VERSION"
		conf := asset.ConfidenceMedium
		if verErr {
			state = "UNKNOWN"
		}
		raw := k.VersionTemplate.Algorithm
		if raw == "" {
			return nil
		}
		mk(raw, attrs(raw, k.VersionTemplate.ProtectionLevel, state), "Cloud KMS key version template algorithm "+raw, conf)
		return out
	}
	for _, raw := range order {
		g := groups[raw]
		a := attrs(raw, g.protection, "ENABLED")
		a["enabled_versions"] = fmt.Sprint(g.count)
		mk(raw, a, fmt.Sprintf("Cloud KMS key with %d enabled version(s) using %s", g.count, raw), asset.ConfidenceHigh)
	}
	return out
}
