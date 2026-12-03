// Package asset defines CryptoAsset, the contract every collector emits and
// every later stage consumes, plus algorithm name normalization.
//
// A CryptoAsset never carries private key material. Keys are described by
// algorithm, size and public fingerprint only.
package asset

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// Source is the collector that found an asset.
type Source string

const (
	SourceExternal Source = "external"
	SourceRepo     Source = "repo"
	SourceGitHub   Source = "github"
	SourceGCP      Source = "gcp"
)

// Usage says what the key or algorithm is used for.
type Usage string

const (
	UsageKeyExchange  Usage = "key-exchange"
	UsageSignature    Usage = "signature"
	UsageCertificate  Usage = "certificate"
	UsageKeyWrap      Usage = "key-wrap"
	UsageHostKey      Usage = "host-key"
	UsageTokenSigning Usage = "token-signing"
	UsageCodeSigning  Usage = "code-signing"
	// UsageProtocol is a protocol version finding, e.g. TLS below 1.3.
	UsageProtocol Usage = "protocol"
)

// Tags raise priority (NSA PP-26-4956 p.1). They come from pq-inventory.yaml.
const (
	TagCritical         = "critical"
	TagLongLivedData    = "long-lived-data"
	TagWidelyDependedOn = "widely-depended-on"
)

// Exposure says who can reach the asset.
type Exposure string

const (
	ExposureInternet Exposure = "internet"
	ExposureInternal Exposure = "internal"
	ExposureUnknown  Exposure = "unknown"
)

// Confidence says how sure the collector is that the asset is real and in use.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// Evidence records what was observed and when.
type Evidence struct {
	Observed   string    `json:"observed"`
	ObservedAt time.Time `json:"observed_at"`
}

// CryptoAsset is one place where public-key cryptography is used.
type CryptoAsset struct {
	ID         string     `json:"id"`
	Source     Source     `json:"source"`
	Location   string     `json:"location"`
	Usage      Usage      `json:"usage"`
	Algorithm  string     `json:"algorithm"`
	KeyBits    int        `json:"key_bits,omitempty"`
	Exposure   Exposure   `json:"exposure"`
	Evidence   Evidence   `json:"evidence"`
	Confidence Confidence `json:"confidence"`

	// Fingerprint is "SHA256:<hex>" of the public key (SPKI DER or SSH wire
	// format). Never a private key.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Product is software and version when observed (SSH banner, library).
	Product string `json:"product,omitempty"`
	// Owner and Tags come from pq-inventory.yaml, CODEOWNERS or cloud labels.
	Owner string   `json:"owner,omitempty"`
	Tags  []string `json:"tags,omitempty"`
	// Path and Line are set for assets found in files (repo collector), so
	// that SARIF can point at the exact line.
	Path string `json:"path,omitempty"`
	Line int    `json:"line,omitempty"`
	// Attributes holds extra, non-secret facts (e.g. "negotiated": "X25519").
	Attributes map[string]string `json:"attributes,omitempty"`
}

// Finalize fills ID and defaults. Collectors call it before emitting.
func (a *CryptoAsset) Finalize() {
	if a.Exposure == "" {
		a.Exposure = ExposureUnknown
	}
	if a.Confidence == "" {
		a.Confidence = ConfidenceMedium
	}
	if a.Evidence.ObservedAt.IsZero() {
		a.Evidence.ObservedAt = time.Now().UTC()
	}
	a.ID = MakeID(a.Source, a.Location, a.Usage, a.Algorithm)
}

// MakeID is a stable hash of source + location + usage + algorithm.
func MakeID(src Source, location string, usage Usage, algorithm string) string {
	h := sha256.Sum256([]byte(strings.Join([]string{string(src), location, string(usage), algorithm}, "\x00")))
	return hex.EncodeToString(h[:8])
}

// Family returns the algorithm family of a normalized name, e.g. "RSA" for
// "RSA-2048", "ECDSA" for "ECDSA-P256", "hybrid-KEM" for "X25519MLKEM768".
func Family(alg string) string {
	switch {
	case strings.HasPrefix(alg, "RSA"):
		return "RSA"
	case strings.HasPrefix(alg, "ECDSA-"):
		return "ECDSA"
	case strings.HasPrefix(alg, "ECDH-"):
		return "ECDH"
	case alg == "X25519" || alg == "X448":
		return "ECDH"
	case alg == "Ed25519" || alg == "Ed448":
		return "EdDSA"
	case strings.HasPrefix(alg, "DSA"):
		return "DSA"
	case strings.HasPrefix(alg, "DH"):
		return "DH"
	case strings.Contains(alg, "MLKEM"), alg == "X-Wing":
		return "hybrid-KEM"
	case strings.HasPrefix(alg, "ML-KEM"):
		return "ML-KEM"
	case strings.HasPrefix(alg, "ML-DSA"):
		return "ML-DSA"
	case strings.HasPrefix(alg, "SLH-DSA"):
		return "SLH-DSA"
	case alg == "LMS" || alg == "XMSS":
		return "stateful-hash"
	case alg == "BLS12-381" || alg == "BN254":
		return "pairing"
	case strings.HasPrefix(alg, "TLS-") || strings.HasPrefix(alg, "SSL-"):
		return "protocol"
	}
	return "unknown"
}

// Note records a probe or collector step that produced no assets (skipped,
// unreachable, missing permission), so reports can say what was tried.
// Notes must never contain secrets.
type Note struct {
	Target string `json:"target"`
	Probe  string `json:"probe"`
	Detail string `json:"detail"`
}
