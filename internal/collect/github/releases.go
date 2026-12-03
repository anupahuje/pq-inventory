package github

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// releasesChecked is how many of the newest releases are read per
// repository (one request).
const releasesChecked = 10

type release struct {
	TagName string `json:"tag_name"`
	Draft   bool   `json:"draft"`
	Assets  []struct {
		Name string `json:"name"`
	} `json:"assets"`
}

// sigKind describes one kind of signature file found on a release. Only the
// file name is read: release assets are never downloaded, so the algorithm
// is what the tool always or usually produces, and says so.
type sigKind struct {
	format string // attribute signature_format, and the last location segment
	tool   string
	mode   string // keyless | key | unknown
	alg    string
	bits   int
	conf   asset.Confidence
	basis  string // attribute algorithm_basis; empty when the tool has one algorithm
	what   string // for evidence
}

var (
	kindMinisign = sigKind{format: "minisign", tool: "minisign", mode: "key", alg: asset.Ed25519, bits: 256, conf: asset.ConfidenceHigh,
		what: "minisign signature (always Ed25519)"}
	kindSigstore = sigKind{format: "sigstore-bundle", tool: "cosign", mode: "keyless", alg: asset.ECDSAP256, bits: 256, conf: asset.ConfidenceMedium,
		basis: "Sigstore default, not observed", what: "Sigstore bundle"}
	kindCosignBundle = sigKind{format: "cosign-bundle", tool: "cosign", mode: "keyless", alg: asset.ECDSAP256, bits: 256, conf: asset.ConfidenceMedium,
		basis: "Sigstore default, not observed", what: "cosign bundle"}
	kindCosignCert = sigKind{format: "cosign-certificate", tool: "cosign", mode: "keyless", alg: asset.ECDSAP256, bits: 256, conf: asset.ConfidenceMedium,
		basis: "Sigstore default, not observed", what: "detached signature with a signing certificate next to it (cosign keyless layout)"}
	kindCosignKey = sigKind{format: "cosign-key", tool: "cosign", mode: "key", alg: asset.ECDSAP256, bits: 256, conf: asset.ConfidenceLow,
		basis: "cosign generate-key-pair default, not observed", what: "detached signature next to cosign.pub"}
	kindProvenance = sigKind{format: "in-toto-provenance", tool: "slsa-provenance", mode: "keyless", alg: asset.ECDSAP256, bits: 256, conf: asset.ConfidenceMedium,
		basis: "Sigstore default, not observed", what: "signed in-toto provenance"}
	kindOpenPGP = sigKind{format: "openpgp", tool: "gpg", mode: "key", alg: "unknown", conf: asset.ConfidenceLow,
		basis: "not read: the signature file would have to be downloaded", what: "OpenPGP signature (.asc)"}
	kindDetached = sigKind{format: "detached-signature", tool: "unknown", mode: "unknown", alg: "unknown", conf: asset.ConfidenceLow,
		basis: "not read: the file name does not say which tool signed", what: "detached signature (.sig)"}
)

// classifyReleaseAssets maps the asset names of one release to the kinds of
// signature files among them, with the first file name of each kind and the
// number of files.
func classifyReleaseAssets(names []string) (kinds []sigKind, example map[string]string, count map[string]int) {
	set := map[string]bool{}
	for _, n := range names {
		set[strings.ToLower(n)] = true
	}
	example, count = map[string]string{}, map[string]int{}
	hit := func(k sigKind, name string) {
		if count[k.format] == 0 {
			kinds = append(kinds, k)
			example[k.format] = name
		}
		count[k.format]++
	}
	hasCert := func(base string) bool {
		return set[base+".pem"] || set[base+".crt"] || set[base+".cert"] || set[base+".cer"]
	}
	for _, name := range names {
		n := strings.ToLower(name)
		ext := func(e string) (string, bool) { return strings.CutSuffix(n, e) }
		if _, ok := ext(".minisig"); ok {
			hit(kindMinisign, name)
		} else if _, ok := ext(".sigstore.json"); ok {
			hit(kindSigstore, name)
		} else if _, ok := ext(".sigstore"); ok {
			hit(kindSigstore, name)
		} else if _, ok := ext(".intoto.jsonl"); ok {
			hit(kindProvenance, name)
		} else if base, ok := ext(".bundle"); ok {
			// A git bundle has the same extension: only count a bundle that
			// sits next to the file it signs, or says cosign.
			if set[base] || strings.Contains(n, "cosign") {
				hit(kindCosignBundle, name)
			}
		} else if base, ok := ext(".asc"); ok {
			// Skip armored public keys published next to the release.
			if !set[base] && (strings.Contains(n, "key") || strings.Contains(n, "pub")) {
				continue
			}
			hit(kindOpenPGP, name)
		} else if base, ok := ext(".sig"); ok {
			switch {
			case hasCert(base) || hasCert(n):
				hit(kindCosignCert, name)
			case set["cosign.pub"]:
				hit(kindCosignKey, name)
			default:
				hit(kindDetached, name)
			}
		} else {
			// A certificate next to a binary, with no .sig of its own name.
			for _, e := range []string{".pem", ".crt", ".cert", ".cer"} {
				if base, ok := ext(e); ok && set[base] && !set[base+".sig"] && !strings.HasSuffix(base, ".sig") {
					hit(kindCosignCert, name)
				}
			}
		}
	}
	return kinds, example, count
}

// releases reads the newest releases of r and emits one code-signing asset
// per kind of signature file, taken from the newest release that has it.
func (s *scanner) releases(ctx context.Context, r repo) error {
	var rels []release
	u := s.c.url("/repos/"+esc(r.owner())+"/"+esc(r.Name)+"/releases", url.Values{"per_page": {strconv.Itoa(releasesChecked)}})
	if _, err := s.c.do(ctx, u, &rels); err != nil {
		// 404: no access to contents, or releases are turned off.
		if st := statusOf(err); !isRateLimited(err) && st == http.StatusNotFound {
			return nil
		}
		return err
	}
	done := map[string]bool{}
	for _, rel := range rels {
		if rel.Draft {
			continue
		}
		names := make([]string, 0, len(rel.Assets))
		for _, a := range rel.Assets {
			if a.Name != "" {
				names = append(names, a.Name)
			}
		}
		kinds, example, count := classifyReleaseAssets(names)
		for _, k := range kinds {
			if done[k.format] {
				continue
			}
			done[k.format] = true
			file := example[k.format]
			if len(file) > 200 {
				file = file[:200]
			}
			attrs := map[string]string{
				"repo": r.full(), "purpose": "release-signing", "system_type": asset.SystemCodeSigning,
				"tool": k.tool, "mode": k.mode, "signature_format": k.format,
				"release": rel.TagName, "example_file": file, "files": strconv.Itoa(count[k.format]),
			}
			if k.basis != "" {
				attrs["algorithm_basis"] = k.basis
			}
			if r.Archived {
				attrs["archived"] = "true"
			}
			s.emit(asset.CryptoAsset{
				Location:   fmt.Sprintf("github:%s/release-signatures/%s", r.full(), k.format),
				Usage:      asset.UsageCodeSigning,
				Algorithm:  k.alg,
				KeyBits:    k.bits,
				Exposure:   asset.ExposureInternet,
				Confidence: k.conf,
				Attributes: attrs,
				Evidence: asset.Evidence{Observed: fmt.Sprintf("%s on release %q of %s: %d file(s), e.g. %q (file names only, via GET /repos/{owner}/{repo}/releases)",
					k.what, rel.TagName, r.full(), count[k.format], file)},
			})
		}
	}
	return nil
}
