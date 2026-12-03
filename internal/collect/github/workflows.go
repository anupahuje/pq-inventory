package github

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

const workflowsDir = ".github/workflows"

type contentEntry struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Type     string `json:"type"`
	Size     int    `json:"size"`
	Content  string `json:"content"`
	Encoding string `json:"encoding"`
}

// workflows reads each workflow file through the contents API and emits a
// code-signing asset per signing step found.
func (s *scanner) workflows(ctx context.Context, r repo) error {
	base := "/repos/" + esc(r.owner()) + "/" + esc(r.Name) + "/contents/"
	var entries []contentEntry
	if _, err := s.c.get(ctx, base+escPath(workflowsDir), &entries); err != nil {
		// 404: no workflows directory; 409: empty repository.
		if st := statusOf(err); !isRateLimited(err) && (st == http.StatusNotFound || st == http.StatusConflict) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.Type != "file" || !(strings.HasSuffix(e.Name, ".yml") || strings.HasSuffix(e.Name, ".yaml")) {
			continue
		}
		path := e.Path
		if path == "" {
			path = workflowsDir + "/" + e.Name
		}
		var f contentEntry
		if _, err := s.c.get(ctx, base+escPath(path), &f); err != nil {
			if stopping(err) {
				return err
			}
			s.note("github:"+r.full()+"/"+path, "workflows", err.Error())
			continue
		}
		if f.Encoding != "base64" {
			s.note("github:"+r.full()+"/"+path, "workflows", "file not returned inline (too large for the contents API), skipped")
			continue
		}
		data, err := decodeB64(f.Content)
		if err != nil {
			s.note("github:"+r.full()+"/"+path, "workflows", "content is not valid base64, skipped")
			continue
		}
		s.workflowFile(r, path, string(data))
	}
	return nil
}

// workflowFile emits a code-signing asset per signing step in one workflow
// file. path is repository-relative.
func (s *scanner) workflowFile(r repo, path, src string) {
	for _, h := range detectSigning(src) {
		attrs := map[string]string{"repo": r.full(), "tool": h.tool, "purpose": "workflow-signing"}
		if h.mode != "" {
			attrs["mode"] = h.mode
		}
		if h.keyRef != "" {
			attrs["key_ref"] = h.keyRef
		}
		if h.assumed {
			attrs["algorithm_basis"] = "tool default, not observed"
		}
		if r.Archived {
			attrs["archived"] = "true"
		}
		s.emit(asset.CryptoAsset{
			Location:   fmt.Sprintf("github:%s/%s:%d", r.full(), path, h.line),
			Usage:      asset.UsageCodeSigning,
			Algorithm:  h.alg,
			KeyBits:    h.bits,
			Exposure:   asset.ExposureInternet,
			Confidence: h.conf,
			Path:       path,
			Line:       h.line,
			Evidence:   asset.Evidence{Observed: h.evidence},
			Attributes: attrs,
		})
	}
}

// hit is one signing step found in a workflow file.
type hit struct {
	line     int
	tool     string
	mode     string // keyless | key | unknown
	keyRef   string // kind of key reference for cosign --key (env, file, kms...)
	alg      string
	bits     int
	conf     asset.Confidence
	assumed  bool
	evidence string
}

var (
	reCosignCmd       = regexp.MustCompile(`\bcosign\s+(?:sign|sign-blob|attest|attest-blob)\b`)
	reCosignKey       = regexp.MustCompile(`(?:^|\s)--key(?:[=\s]+["']?([a-z0-9-]+://)?|$)`)
	reCosignInstaller = regexp.MustCompile(`uses:\s*["']?sigstore/cosign-installer@`)
	reSigstorePython  = regexp.MustCompile(`uses:\s*["']?sigstore/gh-action-sigstore-python@`)
	reAttest          = regexp.MustCompile(`uses:\s*["']?actions/attest(?:-build-provenance|-sbom)?@`)
	reGPGSign         = regexp.MustCompile(`\bgpg2?\s(?:.*\s)?(?:--sign|--detach-sign|--detach-sig|--clearsign|--clear-sign|-[a-zA-Z]*[sb][a-zA-Z]*)(?:\s|$|=)`)
	reGPGImport       = regexp.MustCompile(`uses:\s*["']?crazy-max/ghaction-import-gpg@`)
	reGitSign         = regexp.MustCompile(`\bgit\s+(?:commit|tag)\s(?:.*\s)?(?:-S\S*|-s|--gpg-sign\S*)(?:\s|$)`)
	reNotation        = regexp.MustCompile(`\bnotation\s+sign\b|uses:\s*["']?notaryproject/notation-action/sign@`)
	reJarsigner       = regexp.MustCompile(`\bjarsigner\b`)
	reSigntool        = regexp.MustCompile(`\bsigntool(?:\.exe)?["']?\s+sign\b`)
	reCodesign        = regexp.MustCompile(`\bcodesign\s(?:.*\s)?(?:-s|--sign)(?:\s|=)`)
	reCodesignImport  = regexp.MustCompile(`uses:\s*["']?apple-actions/import-codesign-certs@`)
	reMinisign        = regexp.MustCompile(`\bminisign\s(?:.*\s)?-[a-zA-Z]*S`)
	reRSABits         = regexp.MustCompile(`(?i)\brsa[-_:]?(\d{4})\b`)
	reKeySize         = regexp.MustCompile(`(?i)(?:-keysize|--key-size|--keysize)[=\s]+(\d{4})\b`)
)

// logicalLines joins shell continuation lines ("\" at end of line) so that
// flags on following lines are seen with their command. Each logical line
// keeps the 1-based number of its first physical line.
func logicalLines(src string) (lines []string, nums []int) {
	phys := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	for i := 0; i < len(phys); i++ {
		start := i
		cur := phys[i]
		for strings.HasSuffix(strings.TrimRight(cur, " \t"), "\\") && i+1 < len(phys) {
			cur = strings.TrimSuffix(strings.TrimRight(cur, " \t"), "\\") + " " + strings.TrimSpace(phys[i+1])
			i++
		}
		lines = append(lines, cur)
		nums = append(nums, start+1)
	}
	return lines, nums
}

func isComment(l string) bool {
	t := strings.TrimSpace(l)
	return strings.HasPrefix(t, "#")
}

// rsaFromLine returns RSA-<bits> with medium confidence when a size is
// visible on the line, otherwise "RSA" with low confidence (assumed).
func rsaFromLine(l string) (alg string, bits int, conf asset.Confidence, assumed bool) {
	for _, re := range []*regexp.Regexp{reRSABits, reKeySize} {
		if m := re.FindStringSubmatch(l); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil && n >= 1024 {
				return asset.RSA(n), n, asset.ConfidenceMedium, false
			}
		}
	}
	lower := strings.ToLower(l)
	switch {
	case strings.Contains(lower, "withecdsa"), strings.Contains(lower, "nistp256"), strings.Contains(lower, "es256"):
		return asset.ECDSAP256, 256, asset.ConfidenceLow, false
	case strings.Contains(lower, "nistp384"), strings.Contains(lower, "es384"):
		return asset.ECDSAP384, 384, asset.ConfidenceMedium, false
	case strings.Contains(lower, "ed25519"):
		return asset.Ed25519, 256, asset.ConfidenceMedium, false
	}
	return "RSA", 0, asset.ConfidenceLow, true
}

var (
	reSecretFlag = regexp.MustCompile(`(?i)((?:^|\s)(?:--?|/)(?:passphrase|password|pass|passwd|storepass|keypass|pw|p|token|secret)[a-z-]*)(?:[=\s:]+)("[^"]*"|'[^']*'|\S+)`)
	reLongBlob   = regexp.MustCompile(`[A-Za-z0-9+/=_-]{40,}`)
)

// sanitize shortens a workflow line for evidence and masks anything that
// could be a secret: values of password-like flags and long opaque strings.
func sanitize(l string) string {
	s := strings.TrimSpace(l)
	s = reSecretFlag.ReplaceAllString(s, "$1 [redacted]")
	s = reLongBlob.ReplaceAllString(s, "[redacted]")
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

// detectSigning finds signing steps in a workflow file.
func detectSigning(src string) []hit {
	lines, nums := logicalLines(src)
	var hits []hit
	add := func(h hit) { hits = append(hits, h) }
	cosignCmd := false
	for _, l := range lines {
		if !isComment(l) && reCosignCmd.MatchString(l) {
			cosignCmd = true
		}
	}
	for i, l := range lines {
		if isComment(l) {
			continue
		}
		n := nums[i]
		snippet := sanitize(l)
		switch {
		case reCosignCmd.MatchString(l):
			if m := reCosignKey.FindStringSubmatch(l); m != nil {
				ref := "file"
				if m[1] != "" {
					ref = strings.TrimSuffix(m[1], "://")
				}
				add(hit{line: n, tool: "cosign", mode: "key", keyRef: ref, alg: asset.ECDSAP256, bits: 256,
					conf: asset.ConfidenceLow, assumed: true,
					evidence: "cosign signs with a stored key (default key type ECDSA P-256; KMS keys may differ): " + snippet})
			} else {
				add(hit{line: n, tool: "cosign", mode: "keyless", alg: asset.ECDSAP256, bits: 256,
					conf:     asset.ConfidenceMedium,
					evidence: "cosign keyless signing (Sigstore Fulcio certificates are ECDSA P-256 by default): " + snippet})
			}
		case !cosignCmd && reCosignInstaller.MatchString(l):
			add(hit{line: n, tool: "cosign", mode: "unknown", alg: asset.ECDSAP256, bits: 256,
				conf: asset.ConfidenceLow, assumed: true,
				evidence: "cosign installed; no sign command seen in this file: " + snippet})
		case reSigstorePython.MatchString(l):
			add(hit{line: n, tool: "sigstore-python", mode: "keyless", alg: asset.ECDSAP256, bits: 256,
				conf: asset.ConfidenceMedium, evidence: "Sigstore keyless signing: " + snippet})
		case reAttest.MatchString(l):
			add(hit{line: n, tool: "github-artifact-attestations", mode: "keyless", alg: asset.ECDSAP256, bits: 256,
				conf:     asset.ConfidenceMedium,
				evidence: "GitHub artifact attestation, signed with a short-lived Sigstore certificate (ECDSA P-256 by default): " + snippet})
		case reGPGImport.MatchString(l):
			alg, bits, conf, assumed := rsaFromLine(l)
			add(hit{line: n, tool: "gpg", mode: "key", alg: alg, bits: bits, conf: conf, assumed: assumed,
				evidence: "GPG signing key imported into the workflow: " + snippet})
		case reGPGSign.MatchString(l):
			alg, bits, conf, assumed := rsaFromLine(l)
			add(hit{line: n, tool: "gpg", mode: "key", alg: alg, bits: bits, conf: conf, assumed: assumed,
				evidence: "GPG signature: " + snippet})
		case reGitSign.MatchString(l):
			alg, bits, conf, assumed := rsaFromLine(l)
			add(hit{line: n, tool: "git", mode: "key", alg: alg, bits: bits, conf: conf, assumed: assumed,
				evidence: "signed git commit or tag (GPG or SSH key; type not visible): " + snippet})
		case reNotation.MatchString(l):
			alg, bits, conf, assumed := rsaFromLine(l)
			add(hit{line: n, tool: "notation", mode: "key", alg: alg, bits: bits, conf: conf, assumed: assumed,
				evidence: "Notary Project signature: " + snippet})
		case reJarsigner.MatchString(l) && !strings.Contains(l, "-verify"):
			alg, bits, conf, assumed := rsaFromLine(l)
			add(hit{line: n, tool: "jarsigner", mode: "key", alg: alg, bits: bits, conf: conf, assumed: assumed,
				evidence: "Java archive signing: " + snippet})
		case reSigntool.MatchString(l):
			alg, bits, conf, assumed := rsaFromLine(l)
			add(hit{line: n, tool: "signtool", mode: "key", alg: alg, bits: bits, conf: conf, assumed: assumed,
				evidence: "Windows Authenticode signing: " + snippet})
		case reCodesign.MatchString(l), reCodesignImport.MatchString(l):
			alg, bits, conf, assumed := rsaFromLine(l)
			add(hit{line: n, tool: "codesign", mode: "key", alg: alg, bits: bits, conf: conf, assumed: assumed,
				evidence: "Apple code signing: " + snippet})
		case reMinisign.MatchString(l):
			add(hit{line: n, tool: "minisign", mode: "key", alg: asset.Ed25519, bits: 256,
				conf: asset.ConfidenceMedium, evidence: "minisign signature (always Ed25519): " + snippet})
		}
	}
	return hits
}
