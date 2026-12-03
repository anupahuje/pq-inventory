package repo

import (
	"crypto"
	"crypto/dsa" //nolint:staticcheck // only to name DSA keys found in a repo
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"path"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// Key material handling. The rule for this file: private key bytes are only
// ever held in local variables long enough to call Public(). Nothing derived
// from them other than the algorithm, the size and the public fingerprint
// leaves these functions.

var (
	pemBegin = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]{1,40})-----`)
	// String-literal syntax around an embedded PEM line. A '+' is only
	// stripped next to a quote, since base64 itself uses '+'.
	quoteLeft  = regexp.MustCompile(`^(?:\+\s*)?["'\x60]`)
	quoteRight = regexp.MustCompile(`["'\x60]\s*[+,;)\\]?\s*$`)
	b64Run     = regexp.MustCompile(`[A-Za-z0-9+/=]{64,}`)
	sshPub     = regexp.MustCompile(`(?:^|[\s"'=:\x60])((?:ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+AAAA[0-9A-Za-z+/]+=*)`)
)

// codeExts are extensions of source files, to word evidence.
var codeExts = map[string]bool{}

func init() {
	for e := range langByExt {
		codeExts[e] = true
	}
}

func (s *scanner) scanPEM(rel, text string) {
	for _, loc := range pemBegin.FindAllStringSubmatchIndex(text, -1) {
		typ := text[loc[2]:loc[3]]
		line := lineAt(text, loc[0])
		endMarker := "-----END " + typ + "-----"
		rest := text[loc[0]:]
		if len(rest) > 64<<10 {
			rest = rest[:64<<10]
		}
		block := rest
		if i := strings.Index(rest, endMarker); i >= 0 {
			block = rest[:i+len(endMarker)]
		} else {
			block = ""
		}
		s.pemBlock(rel, line, typ, block)
	}
}

// cleanPEM undoes common ways a PEM block is embedded in source code:
// "\n" escapes, quotes, string concatenation and indentation.
func cleanPEM(block string) string {
	block = strings.ReplaceAll(block, `\r`, "")
	block = strings.ReplaceAll(block, `\n`, "\n")
	lines := strings.Split(block, "\n")
	for i, l := range lines {
		l = strings.TrimSpace(l)
		l = quoteLeft.ReplaceAllString(l, "")
		l = quoteRight.ReplaceAllString(l, "")
		lines[i] = l
	}
	return strings.Join(lines, "\n")
}

func (s *scanner) pemBlock(rel string, line int, typ, raw string) {
	var blk *pem.Block
	if raw != "" {
		blk, _ = pem.Decode([]byte(raw))
		if blk == nil {
			blk, _ = pem.Decode([]byte(cleanPEM(raw)))
		}
	}
	isPrivate := strings.Contains(typ, "PRIVATE KEY")
	if blk == nil {
		// Not decodable. Only report a private key header when key-like
		// base64 follows it; a header alone is usually documentation.
		if !isPrivate || raw == "" || !b64Run.MatchString(strings.NewReplacer(`\n`, "", "\n", "", " ", "", `"`, "", "'", "", "+", "").Replace(raw)) {
			return
		}
	}
	loc := fmt.Sprintf("%s:%d", rel, line)
	switch {
	case isPrivate:
		s.privateKey(rel, line, typ, blk)
	case typ == "CERTIFICATE" && blk != nil:
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return
		}
		alg, bits := asset.FromPublicKey(c.PublicKey)
		attrs := map[string]string{
			"key_format":          "x509-certificate",
			"signature_algorithm": c.SignatureAlgorithm.String(),
			"not_after":           c.NotAfter.UTC().Format("2006-01-02"),
		}
		if c.IsCA {
			attrs["is_ca"] = "true"
		}
		if cn := c.Subject.CommonName; cn != "" {
			attrs["subject_cn"] = cn
		}
		s.emit(asset.CryptoAsset{Path: rel, Line: line, Usage: asset.UsageCertificate, Algorithm: alg, KeyBits: bits,
			Confidence: asset.ConfidenceHigh, Fingerprint: asset.Fingerprint(c.RawSubjectPublicKeyInfo), Attributes: attrs,
			Evidence: asset.Evidence{Observed: fmt.Sprintf("Certificate (%s, expires %s) committed at %s", alg, attrs["not_after"], loc)}})
	case (typ == "PUBLIC KEY" || typ == "RSA PUBLIC KEY") && blk != nil:
		var pub any
		var err error
		if typ == "RSA PUBLIC KEY" {
			pub, err = x509.ParsePKCS1PublicKey(blk.Bytes)
		} else {
			pub, err = x509.ParsePKIXPublicKey(blk.Bytes)
		}
		if err != nil {
			return
		}
		alg, bits := asset.FromPublicKey(pub)
		spki, err := x509.MarshalPKIXPublicKey(pub)
		fp := ""
		if err == nil {
			fp = asset.Fingerprint(spki)
		}
		s.emit(asset.CryptoAsset{Path: rel, Line: line, Usage: usageFor(alg), Algorithm: alg, KeyBits: bits,
			Confidence: asset.ConfidenceHigh, Fingerprint: fp, Attributes: map[string]string{"key_format": "pem-public-key"},
			Evidence: asset.Evidence{Observed: fmt.Sprintf("Public key (%s) committed at %s", alg, loc)}})
	}
}

// usageFor guesses the usage of a bare key from its algorithm.
func usageFor(alg string) asset.Usage {
	if asset.Family(alg) == "ECDH" || asset.Family(alg) == "ML-KEM" {
		return asset.UsageKeyExchange
	}
	return asset.UsageSignature
}

// privateKey reports a committed private key. blk may be nil when the block
// could not be decoded; the type then comes from the header.
func (s *scanner) privateKey(rel string, line int, typ string, blk *pem.Block) {
	alg, bits, fp, format, encrypted := describePrivate(typ, blk)
	attrs := map[string]string{"private_key_in_repo": "true", "key_format": format, "file_path": rel}
	if encrypted {
		attrs["encrypted"] = "true"
	}
	if blk == nil {
		attrs["parsed"] = "false"
	}
	what := "Private key file"
	if codeExts[strings.ToLower(path.Ext(rel))] {
		what = "Private key embedded in source"
	}
	desc := alg
	if encrypted {
		desc += ", encrypted"
	}
	s.emit(asset.CryptoAsset{Path: rel, Line: line, Usage: usageFor(alg), Algorithm: alg, KeyBits: bits,
		Confidence: asset.ConfidenceHigh, Fingerprint: fp, Attributes: attrs,
		Evidence: asset.Evidence{Observed: fmt.Sprintf("%s (%s) committed at %s:%d", what, desc, rel, line)}})
}

// describePrivate returns only public facts about a private key.
func describePrivate(typ string, blk *pem.Block) (alg string, bits int, fp, format string, encrypted bool) {
	alg = "unknown"
	switch typ {
	case "RSA PRIVATE KEY":
		alg, format = "RSA", "pkcs1"
	case "EC PRIVATE KEY":
		format = "sec1"
	case "DSA PRIVATE KEY":
		alg, format = "DSA", "dsa"
	case "OPENSSH PRIVATE KEY":
		format = "openssh"
	case "ENCRYPTED PRIVATE KEY":
		return "unknown", 0, "", "pkcs8-encrypted", true
	default:
		format = "pkcs8"
	}
	if blk == nil {
		return alg, 0, "", format, false
	}
	if blk.Headers["Proc-Type"] != "" && strings.Contains(blk.Headers["Proc-Type"], "ENCRYPTED") {
		return alg, 0, "", format, true
	}

	var pub crypto.PublicKey
	switch typ {
	case "RSA PRIVATE KEY":
		if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
			pub = k.Public()
		}
	case "EC PRIVATE KEY":
		if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
			pub = k.Public()
		}
	case "OPENSSH PRIVATE KEY", "DSA PRIVATE KEY":
		k, err := ssh.ParseRawPrivateKey(pem.EncodeToMemory(blk))
		var pme *ssh.PassphraseMissingError
		switch {
		case errors.As(err, &pme):
			encrypted = true
			if pme.PublicKey != nil {
				return sshKeyFacts(pme.PublicKey, format, true)
			}
			return alg, 0, "", format, true
		case err != nil:
			return alg, 0, "", format, false
		}
		if d, ok := k.(*dsa.PrivateKey); ok {
			return asset.Normalize("dsa", d.P.BitLen()), d.P.BitLen(), "", format, false
		}
		if signer, ok := k.(interface{ Public() crypto.PublicKey }); ok {
			pub = signer.Public()
		}
		if typ == "OPENSSH PRIVATE KEY" && pub != nil {
			if sp, err := ssh.NewPublicKey(pub); err == nil {
				return sshKeyFacts(sp, format, false)
			}
		}
	default:
		if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
			if signer, ok := k.(interface{ Public() crypto.PublicKey }); ok {
				pub = signer.Public()
			}
		}
	}
	if pub == nil {
		return alg, 0, "", format, false
	}
	alg, bits = asset.FromPublicKey(pub)
	if spki, err := x509.MarshalPKIXPublicKey(pub); err == nil {
		fp = asset.Fingerprint(spki)
	}
	return alg, bits, fp, format, false
}

func sshKeyFacts(k ssh.PublicKey, format string, encrypted bool) (string, int, string, string, bool) {
	alg, bits := sshAlg(k)
	return alg, bits, ssh.FingerprintSHA256(k), format, encrypted
}

func sshAlg(k ssh.PublicKey) (string, int) {
	if cp, ok := k.(ssh.CryptoPublicKey); ok {
		if d, ok := cp.CryptoPublicKey().(*dsa.PublicKey); ok {
			return asset.Normalize("dsa", d.P.BitLen()), d.P.BitLen()
		}
		if alg, bits := asset.FromPublicKey(cp.CryptoPublicKey()); alg != "unknown" {
			return alg, bits
		}
	}
	return asset.Normalize(k.Type(), 0), 0
}

func (s *scanner) scanSSHPublic(rel, text string) {
	base := strings.ToLower(path.Base(rel))
	usage := asset.UsageSignature
	if strings.Contains(base, "known_hosts") || strings.Contains(base, "host") {
		usage = asset.UsageHostKey
	}
	for _, m := range sshPub.FindAllStringSubmatchIndex(text, -1) {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text[m[2]:m[3]]))
		if err != nil {
			continue
		}
		alg, bits := sshAlg(k)
		line := lineAt(text, m[2])
		s.emit(asset.CryptoAsset{Path: rel, Line: line, Usage: usage, Algorithm: alg, KeyBits: bits,
			Confidence: asset.ConfidenceHigh, Fingerprint: ssh.FingerprintSHA256(k),
			Attributes: map[string]string{"key_format": "openssh-public-key", "ssh_key_type": k.Type()},
			Evidence:   asset.Evidence{Observed: fmt.Sprintf("SSH public key (%s) committed at %s:%d", alg, rel, line)}})
	}
}

// jwkPrivateMembers are never decoded as values: only their presence is
// checked.
var jwkPrivateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "k", "priv", "oth"}

func (s *scanner) scanJWK(rel string, data []byte) {
	var keys []map[string]json.RawMessage
	var set struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(data, &set) == nil && len(set.Keys) > 0 {
		keys = set.Keys
	} else {
		var one map[string]json.RawMessage
		if json.Unmarshal(data, &one) == nil && one["kty"] != nil {
			keys = []map[string]json.RawMessage{one}
		} else if json.Unmarshal(data, &keys) != nil {
			return
		}
	}
	text := string(data)
	ktyOffsets := regexp.MustCompile(`"kty"`).FindAllStringIndex(text, -1)
	for i, raw := range keys {
		str := func(name string) string {
			var v string
			if m, ok := raw[name]; ok {
				_ = json.Unmarshal(m, &v)
			}
			return v
		}
		kty := str("kty")
		if kty == "" || strings.EqualFold(kty, "oct") {
			continue // symmetric keys are out of scope
		}
		bits := 0
		if strings.EqualFold(kty, "RSA") {
			if n, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(str("n"), "=")); err == nil {
				bits = new(big.Int).SetBytes(n).BitLen()
			}
		}
		alg := asset.FromJWK(kty, str("crv"), str("alg"), bits)
		private := false
		for _, m := range jwkPrivateMembers {
			if _, ok := raw[m]; ok {
				private = true
			}
		}
		line := 1
		if i < len(ktyOffsets) {
			line = lineAt(text, ktyOffsets[i][0])
		}
		usage := asset.UsageTokenSigning
		if str("use") == "enc" {
			usage = asset.UsageKeyWrap
		}
		attrs := map[string]string{"key_format": "jwk"}
		if v := str("kid"); v != "" {
			attrs["kid"] = v
		}
		if v := str("alg"); v != "" {
			attrs["jwt_alg"] = v
		}
		what := "JWK public key"
		if private {
			attrs["private_key_in_repo"] = "true"
			attrs["file_path"] = rel
			what = "Private key file"
		}
		s.emit(asset.CryptoAsset{Path: rel, Line: line, Usage: usage, Algorithm: alg, KeyBits: bits,
			Confidence: asset.ConfidenceHigh, Fingerprint: jwkThumbprint(kty, str), Attributes: attrs,
			Evidence: asset.Evidence{Observed: fmt.Sprintf("%s (%s) committed at %s:%d", what, alg, rel, line)}})
	}
}

// jwkThumbprint is the RFC 7638 thumbprint, from public members only.
func jwkThumbprint(kty string, str func(string) string) string {
	var m map[string]string
	switch strings.ToUpper(kty) {
	case "RSA":
		m = map[string]string{"e": str("e"), "kty": kty, "n": str("n")}
	case "EC":
		m = map[string]string{"crv": str("crv"), "kty": kty, "x": str("x"), "y": str("y")}
	case "OKP":
		m = map[string]string{"crv": str("crv"), "kty": kty, "x": str("x")}
	case "AKP":
		m = map[string]string{"alg": str("alg"), "kty": kty, "pub": str("pub")}
	default:
		return ""
	}
	b, _ := json.Marshal(m) // sorted keys, as RFC 7638 requires
	return asset.Fingerprint(b)
}
