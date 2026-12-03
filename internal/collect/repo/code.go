package repo

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// window is how many following lines are searched for a size or curve.
const window = 4

// googleAssertion marks code that signs JWT assertions for Google's OAuth
// token endpoint. Google accepts only RS256 there, so the fix differs.
var googleAssertion = regexp.MustCompile(`oauth2\.googleapis\.com/token|accounts\.google\.com/o/oauth2/token|www\.googleapis\.com/oauth2/v4/token`)

func (s *scanner) scanCode(rel string, l lang, text string) {
	lines := strings.Split(text, "\n")
	google := googleAssertion.MatchString(text)
	for _, r := range rules {
		if r.Lang != l {
			continue
		}
		if r.Gate != nil && !r.Gate.MatchString(text) {
			continue
		}
		for i, line := range lines {
			if len(line) > 4096 { // minified bundles: not worth the regex cost
				line = line[:4096]
			}
			ms := r.Anchor.FindAllStringSubmatchIndex(line, -1)
			if len(ms) == 0 {
				continue
			}
			if !r.All {
				ms = ms[:1]
			}
			for _, m := range ms {
				g1 := ""
				if len(m) >= 4 && m[2] >= 0 {
					g1 = line[m[2]:m[3]]
				}
				end := i + 1 + window
				if end > len(lines) {
					end = len(lines)
				}
				ctx := line[m[1]:] + "\n" + strings.Join(lines[i+1:end], "\n")
				for _, a := range r.resolve(g1, ctx) {
					a.Path = rel
					a.Line = i + 1
					a.Evidence.Observed = fmt.Sprintf("%s (%s) at %s:%d", r.Desc, a.Algorithm, rel, i+1)
					if a.Attributes == nil {
						a.Attributes = map[string]string{}
					}
					a.Attributes["rule"] = r.ID
					a.Attributes["language"] = string(l)
					for k, v := range r.Attr {
						a.Attributes[k] = v
					}
					if google && a.Usage == asset.UsageTokenSigning {
						a.Attributes["jwt_audience"] = "google-oauth"
					}
					s.emit(a)
				}
			}
		}
	}
}

// resolve turns one match into zero or more assets.
func (r rule) resolve(g1, ctx string) []asset.CryptoAsset {
	k := r.Default
	val := g1
	if r.Kinds != nil {
		var ok bool
		if k, ok = r.Kinds[strings.ToLower(g1)]; !ok {
			return nil
		}
		val = ""
	}
	if val == "" {
		switch k.Alg {
		case algRSA, algDSA, algDH:
			val = first(r.Bits, ctx)
		case algEC, algECDH:
			val = first(r.Curve, ctx)
		}
	}
	if val == "" && k.NeedValue {
		return nil
	}
	vals := []string{val}
	if r.Split {
		vals = strings.FieldsFunc(val, func(c rune) bool { return c == ':' || c == ',' })
	}
	var out []asset.CryptoAsset
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if r.Split && (v == "" || strings.EqualFold(v, "auto")) {
			continue
		}
		a := asset.CryptoAsset{Usage: k.Usage, Confidence: k.Conf}
		switch k.Alg {
		case algRSA, algDSA, algDH:
			bits, _ := strconv.Atoi(v)
			a.Algorithm = asset.Normalize(strings.ToLower(k.Alg), bits)
			if bits > 0 {
				a.KeyBits = bits
			} else if k.Conf == asset.ConfidenceHigh {
				a.Confidence = asset.ConfidenceMedium
			}
		case algEC, algECDH:
			if v == "" {
				v = k.DefaultCurve
			}
			a.Algorithm = curveAlg(v, k.Alg == algECDH)
			if strings.HasSuffix(a.Algorithm, "-unknown") && a.Confidence == asset.ConfidenceHigh {
				a.Confidence = asset.ConfidenceMedium
			}
		case algJWT:
			a.Algorithm = asset.Normalize(v, 0)
			a.Attributes = map[string]string{"jwt_alg": v}
		case algNamed:
			a.Algorithm = asset.Normalize(k.Prefix+v, 0)
		default:
			a.Algorithm = k.Alg
		}
		// Key agreement is key exchange whatever the rule says.
		if asset.Family(a.Algorithm) == "ECDH" && a.Usage == asset.UsageSignature {
			a.Usage = asset.UsageKeyExchange
		}
		out = append(out, a)
	}
	return out
}

func first(re *regexp.Regexp, s string) string {
	if re == nil {
		return ""
	}
	if m := re.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

// curveAliases covers library spellings asset.Normalize does not know.
var curveAliases = map[string]string{
	"nist192p": "ECDSA-P192", "p192": "ECDSA-P192", "secp192r1": "ECDSA-P192", "prime192v1": "ECDSA-P192",
	"nist224p": "ECDSA-P224", "p224": "ECDSA-P224", "secp224r1": "ECDSA-P224",
	"nist256p": asset.ECDSAP256, "nist384p": asset.ECDSAP384, "nist521p": asset.ECDSAP521,
	"secp256r1mlkem768": asset.SecP256r1MLKEM768,
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]`)

// curveAlg names a curve. With kex set, NIST curves get ECDH names.
func curveAlg(raw string, kex bool) string {
	if raw == "" {
		if kex {
			return "ECDH-unknown"
		}
		return "ECDSA-unknown"
	}
	alg, ok := curveAliases[nonAlnum.ReplaceAllString(strings.ToLower(raw), "")]
	if !ok {
		alg = asset.Normalize(raw, 0)
	}
	if alg == raw && asset.Family(alg) == "unknown" {
		alg = "ECDSA-" + raw // e.g. brainpoolP256r1: still elliptic, named as is
	}
	if kex {
		switch alg {
		case asset.ECDSAP256:
			return asset.ECDHP256
		case asset.ECDSAP384:
			return asset.ECDHP384
		case asset.ECDSAP521:
			return asset.ECDHP521
		case asset.Ed25519:
			return asset.X25519
		case asset.Ed448:
			return asset.X448
		case asset.Secp256k1:
			return asset.ECDHSecp256k1
		}
		if strings.HasPrefix(alg, "ECDSA-P") {
			return "ECDH-" + strings.TrimPrefix(alg, "ECDSA-")
		}
	}
	return alg
}
