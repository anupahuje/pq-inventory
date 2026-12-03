package repo

import (
	"regexp"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// lang is a source language the code rules understand.
type lang string

const (
	langGo     lang = "go"
	langPython lang = "python"
	langJS     lang = "javascript" // also TypeScript
)

// langByExt maps file extensions to languages.
var langByExt = map[string]lang{
	".go":  langGo,
	".py":  langPython,
	".pyi": langPython,
	".js":  langJS,
	".mjs": langJS,
	".cjs": langJS,
	".jsx": langJS,
	".ts":  langJS,
	".mts": langJS,
	".cts": langJS,
	".tsx": langJS,
}

// Algorithm placeholders a kind can carry. Everything else is a canonical
// algorithm name used as is.
const (
	algRSA   = "RSA"   // sized from the bits value: RSA-<bits>, or RSA
	algDSA   = "DSA"   // sized: DSA-<bits>
	algDH    = "DH"    // sized: DH-<bits>
	algEC    = "EC"    // curve from the value, signature naming (ECDSA-P256)
	algECDH  = "ECDH"  // curve from the value, key-exchange naming (ECDH-P256, X25519)
	algJWT   = "JWT"   // JOSE alg name from the value (RS256, ES384, EdDSA)
	algNamed = "NAMED" // Prefix + value, normalized (ML-KEM-768, TLS-1.2)
)

// kind says what a match means.
type kind struct {
	Alg   string
	Usage asset.Usage
	Conf  asset.Confidence
	// Prefix is prepended to the value for algNamed kinds.
	Prefix string
	// DefaultCurve applies to EC/ECDH kinds when no curve is found.
	DefaultCurve string
	// NeedValue drops the match when no bits/curve value is found. It keeps
	// generic patterns (e.g. a WebCrypto algorithm name used in a sign call)
	// from producing size-less noise.
	NeedValue bool
}

// rule is one pattern. The Anchor must match on the reported line. When
// Kinds is set, capture group 1 of the Anchor selects the kind (lowercased)
// and the value comes from Bits/Curve; otherwise Default applies and group 1,
// when present and non-empty, is the value. Bits and Curve are searched in
// the rest of the line and then in the next few lines, so that multi-line
// calls such as
//
//	generateKeyPairSync('rsa', {
//	    modulusLength: 2048,
//
// get their size.
type rule struct {
	ID      string
	Lang    lang
	Desc    string
	Gate    *regexp.Regexp // when set, the file must match it
	Anchor  *regexp.Regexp
	Kinds   map[string]kind
	Default kind
	Bits    *regexp.Regexp
	Curve   *regexp.Regexp
	// All reports every match of the Anchor on a line (lists of curves).
	All bool
	// Split splits the value on ':' and ',' into several algorithms
	// (e.g. Node's ecdhCurve: 'X25519:P-256').
	Split bool
	// Attr is added to every asset from this rule.
	Attr map[string]string
}

const jwtAlgs = `RS256|RS384|RS512|PS256|PS384|PS512|ES256K|ES256|ES384|ES512|EdDSA|Ed25519`

var (
	sig    = asset.UsageSignature
	kex    = asset.UsageKeyExchange
	cert   = asset.UsageCertificate
	tok    = asset.UsageTokenSigning
	proto  = asset.UsageProtocol
	high   = asset.ConfidenceHigh
	medium = asset.ConfidenceMedium
	low    = asset.ConfidenceLow

	jwtGate = regexp.MustCompile(`(?i)jwt|jose|jws`)
	// A JOSE alg string next to an alg/algorithm(s) key: PyJWT
	// algorithm="RS256", algorithms=["ES256"], jsonwebtoken { algorithm:
	// 'ES256' }, jose setProtectedHeader({ alg: 'EdDSA' }), {'alg': 'RS256'}.
	jwtKeyed = regexp.MustCompile(`\b(?:alg|algorithms?|signing_algorithm)\b["']?\s*[:=]\s*\[?\s*["'\x60](` + jwtAlgs + `)["'\x60]`)

	bitsKw = func(name string) *regexp.Regexp {
		return regexp.MustCompile(`\b` + name + `\s*[:=]\s*(\d{3,5})\b`)
	}
	namedCurveRe = regexp.MustCompile(`\bnamedCurve\s*:\s*["'\x60]([^"'\x60]+)["'\x60]`)
	pyCurveRe    = regexp.MustCompile(`\bec\.(SECP\w+|BrainpoolP\w+)\b`)
	goCurveRe    = regexp.MustCompile(`\belliptic\.(P224|P256|P384|P521)\(\)`)
)

// rules is the code-pattern table. Order matters only for readability:
// every rule is applied to every line of a file in its language.
var rules = []rule{
	// ---------------------------------------------------------------- Go
	{ID: "go-rsa-generate", Lang: langGo, Desc: "rsa.GenerateKey",
		Anchor:  regexp.MustCompile(`\brsa\.Generate(?:MultiPrime)?Key\([^,]*,\s*(?:\d+\s*,\s*)?(\d{3,5})?`),
		Default: kind{Alg: algRSA, Usage: sig, Conf: medium}},
	{ID: "go-rsa-oaep", Lang: langGo, Desc: "RSA encryption (rsa.EncryptOAEP / EncryptPKCS1v15)",
		Anchor:  regexp.MustCompile(`\brsa\.(?:EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15)\(`),
		Default: kind{Alg: algRSA, Usage: kex, Conf: high}},
	{ID: "go-rsa-sign", Lang: langGo, Desc: "RSA signature (rsa.SignPKCS1v15 / SignPSS)",
		Anchor:  regexp.MustCompile(`\brsa\.(?:SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\(`),
		Default: kind{Alg: algRSA, Usage: sig, Conf: high}},
	{ID: "go-ecdsa-generate", Lang: langGo, Desc: "ecdsa.GenerateKey",
		Anchor:  regexp.MustCompile(`\becdsa\.GenerateKey\(\s*(?:elliptic\.(P224|P256|P384|P521)\(\))?`),
		Default: kind{Alg: algEC, Usage: sig, Conf: high}, Curve: goCurveRe},
	{ID: "go-ed25519", Lang: langGo, Desc: "crypto/ed25519 key generation or signing",
		Anchor:  regexp.MustCompile(`\bed25519\.(?:GenerateKey|NewKeyFromSeed|Sign)\(`),
		Default: kind{Alg: asset.Ed25519, Usage: sig, Conf: high}},
	{ID: "go-ecdh", Lang: langGo, Desc: "crypto/ecdh curve",
		Anchor:  regexp.MustCompile(`\becdh\.(X25519|P256|P384|P521)\(\)`),
		Default: kind{Alg: algECDH, Usage: kex, Conf: high}, All: true},
	{ID: "go-tls-curve", Lang: langGo, Desc: "crypto/tls key-exchange group (tls.Config.CurvePreferences)",
		Gate:    regexp.MustCompile(`\bCurvePreferences\b`),
		Anchor:  regexp.MustCompile(`\btls\.(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519|CurveP256|CurveP384|CurveP521)\b`),
		Default: kind{Alg: algECDH, Usage: kex, Conf: high}, All: true,
		Attr: map[string]string{"setting": "tls.Config.CurvePreferences"}},
	{ID: "go-tls-maxversion", Lang: langGo, Desc: "tls.Config.MaxVersion below TLS 1.3",
		Anchor:  regexp.MustCompile(`\bMaxVersion\s*:\s*tls\.VersionTLS1([0-2])\b`),
		Default: kind{Alg: algNamed, Prefix: "TLS-1.", Usage: proto, Conf: high},
		Attr:    map[string]string{"setting": "tls.Config.MaxVersion"}},
	{ID: "go-debug-tlsmlkem", Lang: langGo, Desc: "//go:debug tlsmlkem=0 disables post-quantum TLS key exchange",
		Anchor:  regexp.MustCompile(`^//go:debug\s+tlsmlkem=0\b`),
		Default: kind{Alg: asset.X25519, Usage: kex, Conf: high},
		Attr:    map[string]string{"godebug": "tlsmlkem=0"}},
	{ID: "go-x509-create", Lang: langGo, Desc: "x509.CreateCertificate (key algorithm set elsewhere)",
		Anchor:  regexp.MustCompile(`\bx509\.CreateCertificate\(`),
		Default: kind{Alg: "unknown", Usage: cert, Conf: low}},
	{ID: "go-mlkem", Lang: langGo, Desc: "crypto/mlkem",
		Anchor:  regexp.MustCompile(`\bmlkem\.GenerateKey(768|1024)\(`),
		Default: kind{Alg: algNamed, Prefix: "ML-KEM-", Usage: kex, Conf: high}},
	{ID: "go-mldsa", Lang: langGo, Desc: "crypto/mldsa",
		Anchor:  regexp.MustCompile(`\bmldsa\.(MLDSA44|MLDSA65|MLDSA87)\(\)`),
		Default: kind{Alg: algNamed, Usage: sig, Conf: high}},
	{ID: "go-jwt", Lang: langGo, Desc: "JWT signing method",
		Anchor:  regexp.MustCompile(`\b(?:jwt\.SigningMethod|jose\.|jwa\.)(` + jwtAlgs + `)\b`),
		Default: kind{Alg: algJWT, Usage: tok, Conf: high}},
	{ID: "go-jwt-lookup", Lang: langGo, Desc: "JWT signing method by name",
		Anchor:  regexp.MustCompile(`\bGetSigningMethod\(\s*"(` + jwtAlgs + `)"`),
		Default: kind{Alg: algJWT, Usage: tok, Conf: high}},
	{ID: "go-pairing-bls", Lang: langGo, Desc: "pairing library import",
		Anchor:  regexp.MustCompile(`^\s*(?:import\s+)?(?:[\w.]+\s+)?"[^"\s]*/[^"\s]*(?:bls12-?381|supranational/blst)[^"\s]*"\s*$`),
		Default: kind{Alg: "BLS12-381", Usage: sig, Conf: medium}},
	{ID: "go-pairing-bn", Lang: langGo, Desc: "pairing library import",
		Anchor:  regexp.MustCompile(`^\s*(?:import\s+)?(?:[\w.]+\s+)?"[^"\s]*/(?:bn254|bn256|altbn128)(?:/[^"\s]*)?"\s*$`),
		Default: kind{Alg: "BN254", Usage: sig, Conf: medium}},

	// ------------------------------------------------------------ Python
	{ID: "py-rsa-generate", Lang: langPython, Desc: "cryptography rsa.generate_private_key",
		Anchor:  regexp.MustCompile(`\brsa\.generate_private_key\(\s*(?:\d+\s*,\s*(\d{3,5}))?`),
		Default: kind{Alg: algRSA, Usage: sig, Conf: medium}, Bits: bitsKw("key_size")},
	{ID: "py-ec-generate", Lang: langPython, Desc: "cryptography ec.generate_private_key",
		Anchor:  regexp.MustCompile(`\bec\.generate_private_key\(\s*(?:curve\s*=\s*)?(?:ec\.(SECP\w+|BrainpoolP\w+))?`),
		Default: kind{Alg: algEC, Usage: sig, Conf: medium}, Curve: pyCurveRe},
	{ID: "py-ecdh", Lang: langPython, Desc: "cryptography ec.ECDH key exchange",
		Anchor:  regexp.MustCompile(`\bexchange\(\s*ec\.ECDH\(\)`),
		Default: kind{Alg: algECDH, Usage: kex, Conf: medium, NeedValue: true}, Curve: pyCurveRe},
	{ID: "py-okp", Lang: langPython, Desc: "cryptography Ed25519/Ed448/X25519/X448 keys",
		Anchor: regexp.MustCompile(`\b(Ed25519|Ed448|X25519|X448)Private(?:Key)?\.(?:generate|from_private_bytes)\(`),
		Kinds: map[string]kind{
			"ed25519": {Alg: asset.Ed25519, Usage: sig, Conf: high},
			"ed448":   {Alg: asset.Ed448, Usage: sig, Conf: high},
			"x25519":  {Alg: asset.X25519, Usage: kex, Conf: high},
			"x448":    {Alg: asset.X448, Usage: kex, Conf: high},
		}},
	{ID: "py-rsa-oaep", Lang: langPython, Desc: "RSA-OAEP encryption",
		Anchor:  regexp.MustCompile(`\b(?:padding\.OAEP|PKCS1_OAEP\.new)\(`),
		Default: kind{Alg: algRSA, Usage: kex, Conf: medium}},
	{ID: "py-rsa-sign", Lang: langPython, Desc: "RSA signature padding (PSS / PKCS#1 v1.5)",
		Anchor:  regexp.MustCompile(`\b(?:padding\.PSS|pss\.new|pkcs1_15\.new)\(`),
		Default: kind{Alg: algRSA, Usage: sig, Conf: medium}},
	{ID: "py-dsa", Lang: langPython, Desc: "DSA key generation",
		Anchor:  regexp.MustCompile(`\b(?:dsa\.generate_private_key|DSA\.generate)\(\s*(?:key_size\s*=\s*|bits\s*=\s*)?(\d{3,5})?`),
		Default: kind{Alg: algDSA, Usage: sig, Conf: high}},
	{ID: "py-dh", Lang: langPython, Desc: "finite-field Diffie-Hellman parameters",
		Anchor:  regexp.MustCompile(`\bdh\.generate_parameters\(`),
		Default: kind{Alg: algDH, Usage: kex, Conf: high}, Bits: bitsKw("key_size")},
	{ID: "pycryptodome-rsa", Lang: langPython, Desc: "PyCryptodome RSA.generate",
		Anchor:  regexp.MustCompile(`\bRSA\.generate\(\s*(?:bits\s*=\s*)?(\d{3,5})?`),
		Default: kind{Alg: algRSA, Usage: sig, Conf: medium}},
	{ID: "pycryptodome-ecc", Lang: langPython, Desc: "PyCryptodome ECC.generate",
		Anchor:  regexp.MustCompile(`\bECC\.generate\(\s*curve\s*=\s*["']([^"']+)["']`),
		Default: kind{Alg: algEC, Usage: sig, Conf: medium}},
	{ID: "python-ecdsa", Lang: langPython, Desc: "python-ecdsa SigningKey.generate",
		Anchor:  regexp.MustCompile(`\bSigningKey\.generate\(\s*(?:curve\s*=\s*)?(?:ecdsa\.)?(NIST256p|NIST384p|NIST521p|SECP256k1|Ed25519)?`),
		Default: kind{Alg: algEC, Usage: sig, Conf: medium, DefaultCurve: "NIST192p"}},
	{ID: "paramiko-rsa", Lang: langPython, Desc: "paramiko RSAKey.generate",
		Anchor:  regexp.MustCompile(`\bRSAKey\.generate\(\s*(?:bits\s*=\s*)?(\d{3,5})?`),
		Default: kind{Alg: algRSA, Usage: sig, Conf: high}},
	{ID: "paramiko-key", Lang: langPython, Desc: "paramiko SSH key class",
		Anchor: regexp.MustCompile(`\bparamiko\.(RSAKey|ECDSAKey|Ed25519Key|DSSKey)\b`),
		Kinds: map[string]kind{
			"rsakey":     {Alg: algRSA, Usage: sig, Conf: medium},
			"ecdsakey":   {Alg: algEC, Usage: sig, Conf: medium, DefaultCurve: "P-256"},
			"ed25519key": {Alg: asset.Ed25519, Usage: sig, Conf: medium},
			"dsskey":     {Alg: algDSA, Usage: sig, Conf: medium},
		}, Curve: pyCurveRe},
	{ID: "py-ssl-ecdh-curve", Lang: langPython, Desc: "ssl.SSLContext.set_ecdh_curve",
		Anchor:  regexp.MustCompile(`\.set_ecdh_curve\(\s*["']([^"']+)["']`),
		Default: kind{Alg: algECDH, Usage: kex, Conf: high},
		Attr:    map[string]string{"setting": "set_ecdh_curve"}},
	{ID: "py-pairing-bls", Lang: langPython, Desc: "pairing library import",
		Anchor:  regexp.MustCompile(`^\s*(?:from|import)\s+(?:py_ecc\.(?:optimized_)?bls12_381|py_ecc\.bls|blspy|py_arkworks_bls12381|milagro_bls_binding)\b`),
		Default: kind{Alg: "BLS12-381", Usage: sig, Conf: medium}},
	{ID: "py-pairing-bn", Lang: langPython, Desc: "pairing library import",
		Anchor:  regexp.MustCompile(`^\s*(?:from|import)\s+py_ecc\.(?:optimized_)?bn128\b`),
		Default: kind{Alg: "BN254", Usage: sig, Conf: medium}},
	{ID: "py-jwt", Lang: langPython, Desc: "JWT alg setting", Gate: jwtGate,
		Anchor: jwtKeyed, Default: kind{Alg: algJWT, Usage: tok, Conf: high}},

	// ------------------------------------------------- JavaScript / TypeScript
	{ID: "node-generate-keypair", Lang: langJS, Desc: "crypto.generateKeyPair",
		Anchor: regexp.MustCompile(`\bgenerateKeyPair(?:Sync)?\(\s*["'\x60](rsa|rsa-pss|ec|ed25519|ed448|x25519|x448|dsa|dh)["'\x60]`),
		Kinds: map[string]kind{
			"rsa":     {Alg: algRSA, Usage: sig, Conf: medium},
			"rsa-pss": {Alg: algRSA, Usage: sig, Conf: high},
			"ec":      {Alg: algEC, Usage: sig, Conf: medium},
			"ed25519": {Alg: asset.Ed25519, Usage: sig, Conf: high},
			"ed448":   {Alg: asset.Ed448, Usage: sig, Conf: high},
			"x25519":  {Alg: asset.X25519, Usage: kex, Conf: high},
			"x448":    {Alg: asset.X448, Usage: kex, Conf: high},
			"dsa":     {Alg: algDSA, Usage: sig, Conf: high},
			"dh":      {Alg: algDH, Usage: kex, Conf: high},
		}, Bits: bitsKw("modulusLength"), Curve: namedCurveRe},
	{ID: "node-create-ecdh", Lang: langJS, Desc: "crypto.createECDH",
		Anchor:  regexp.MustCompile(`\bcreateECDH\(\s*["'\x60]([^"'\x60]+)["'\x60]`),
		Default: kind{Alg: algECDH, Usage: kex, Conf: high}},
	{ID: "node-create-dh", Lang: langJS, Desc: "crypto.createDiffieHellman",
		Anchor:  regexp.MustCompile(`\bcreateDiffieHellman\(\s*(\d{3,5})?`),
		Default: kind{Alg: algDH, Usage: kex, Conf: high}},
	{ID: "node-public-encrypt", Lang: langJS, Desc: "crypto.publicEncrypt (RSA)",
		Anchor:  regexp.MustCompile(`\bcrypto\.publicEncrypt\(`),
		Default: kind{Alg: algRSA, Usage: kex, Conf: medium}},
	{ID: "node-tls-ecdh-curve", Lang: langJS, Desc: "TLS ecdhCurve setting",
		Anchor:  regexp.MustCompile(`\becdhCurve\s*:\s*["'\x60]([^"'\x60]+)["'\x60]`),
		Default: kind{Alg: algECDH, Usage: kex, Conf: high}, Split: true,
		Attr: map[string]string{"setting": "ecdhCurve"}},
	{ID: "webcrypto", Lang: langJS, Desc: "WebCrypto algorithm",
		Anchor: regexp.MustCompile(`\bname\s*:\s*["'\x60](RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP|ECDSA|ECDH|Ed25519|X25519)["'\x60]`),
		Kinds: map[string]kind{
			"rsassa-pkcs1-v1_5": {Alg: algRSA, Usage: sig, Conf: high, NeedValue: true},
			"rsa-pss":           {Alg: algRSA, Usage: sig, Conf: high, NeedValue: true},
			"rsa-oaep":          {Alg: algRSA, Usage: kex, Conf: high, NeedValue: true},
			"ecdsa":             {Alg: algEC, Usage: sig, Conf: high, NeedValue: true},
			"ecdh":              {Alg: algECDH, Usage: kex, Conf: high, NeedValue: true},
			"ed25519":           {Alg: asset.Ed25519, Usage: sig, Conf: high},
			"x25519":            {Alg: asset.X25519, Usage: kex, Conf: high},
		}, Bits: bitsKw("modulusLength"), Curve: namedCurveRe},
	{ID: "noble-curves", Lang: langJS, Desc: "@noble curve import",
		Anchor: regexp.MustCompile(`["'\x60]@noble/(?:curves/)?(secp256k1|ed25519|ed448|p256|p384|p521|bls12-381|bn254)(?:\.js)?["'\x60]`),
		Kinds: map[string]kind{
			"secp256k1": {Alg: asset.Secp256k1, Usage: sig, Conf: medium},
			"ed25519":   {Alg: asset.Ed25519, Usage: sig, Conf: medium},
			"ed448":     {Alg: asset.Ed448, Usage: sig, Conf: medium},
			"p256":      {Alg: asset.ECDSAP256, Usage: sig, Conf: medium},
			"p384":      {Alg: asset.ECDSAP384, Usage: sig, Conf: medium},
			"p521":      {Alg: asset.ECDSAP521, Usage: sig, Conf: medium},
			"bls12-381": {Alg: "BLS12-381", Usage: sig, Conf: medium},
			"bn254":     {Alg: "BN254", Usage: sig, Conf: medium},
		}},
	{ID: "js-pairing-bls", Lang: langJS, Desc: "pairing library import",
		Anchor:  regexp.MustCompile(`["'\x60](?:@chainsafe/bls|@chainsafe/blst|bls-eth-wasm|@noble/bls12-381)["'\x60/]`),
		Default: kind{Alg: "BLS12-381", Usage: sig, Conf: medium}},
	{ID: "elliptic", Lang: langJS, Desc: "elliptic package curve",
		Anchor:  regexp.MustCompile(`\bnew\s+(?:EC|elliptic\.ec|EdDSA|elliptic\.eddsa)\(\s*["'\x60]([^"'\x60]+)["'\x60]`),
		Default: kind{Alg: algEC, Usage: sig, Conf: medium}},
	{ID: "forge-rsa", Lang: langJS, Desc: "node-forge pki.rsa.generateKeyPair",
		Anchor:  regexp.MustCompile(`\bpki\.rsa\.generateKeyPair\(\s*(\d{3,5})?`),
		Default: kind{Alg: algRSA, Usage: sig, Conf: medium}, Bits: bitsKw("bits")},
	{ID: "forge-ed25519", Lang: langJS, Desc: "node-forge ed25519.generateKeyPair",
		Anchor:  regexp.MustCompile(`\bpki\.ed25519\.generateKeyPair\(`),
		Default: kind{Alg: asset.Ed25519, Usage: sig, Conf: high}},
	{ID: "tweetnacl", Lang: langJS, Desc: "tweetnacl key pair",
		Anchor: regexp.MustCompile(`\bnacl\.(sign|box)\.keyPair\b`),
		Kinds: map[string]kind{
			"sign": {Alg: asset.Ed25519, Usage: sig, Conf: high},
			"box":  {Alg: asset.X25519, Usage: kex, Conf: high},
		}},
	{ID: "js-jwt", Lang: langJS, Desc: "JWT alg setting", Gate: jwtGate,
		Anchor: jwtKeyed, Default: kind{Alg: algJWT, Usage: tok, Conf: high}},
}
