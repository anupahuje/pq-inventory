package repo

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// Runtime versions. Only claims verified against the Go distribution are
// findings:
//
//   - Go 1.24 turned on X25519MLKEM768 by default (GODEBUG tlsmlkem, "Changed:
//     24" in internal/godebugs/table.go; doc/godebug.md). The go line of a
//     main module's go.mod selects the GODEBUG defaults, so a module that says
//     "go 1.23" keeps post-quantum TLS key exchange off even when built with a
//     newer toolchain.
//   - SecP384r1MLKEM1024 (the CNSA 2.0 hybrid) is in crypto/tls from Go 1.26
//     (api/go1.26.txt).
//
// Node.js and Python versions are recorded as notes only.
const goPQDefaultMinor = 24

var (
	goDirective = regexp.MustCompile(`(?m)^go\s+1\.(\d+)(?:\.\d+)?\s*$`)
	goModMLKEM  = regexp.MustCompile(`(?m)^\s*(?:godebug\s+)?tlsmlkem=([01])\b`)
	pyCryptoPin = regexp.MustCompile(`(?mi)(?:^|["'\s,\[])cryptography\s*([=<>~!]=?\s*[0-9][0-9A-Za-z.*]*)`)
	pyCryptoDep = regexp.MustCompile(`(?mi)(?:^|["'\s,\[])cryptography\b`)
)

func (s *scanner) scanGoMod(rel, text string) {
	m := goDirective.FindStringSubmatchIndex(text)
	if m == nil {
		return
	}
	minor, _ := strconv.Atoi(text[m[2]:m[3]])
	version := fmt.Sprintf("1.%d", minor)
	line := lineAt(text, m[0])

	explicit := ""
	explicitLine := 0
	if g := goModMLKEM.FindStringSubmatchIndex(text); g != nil {
		explicit = text[g[2]:g[3]]
		explicitLine = lineAt(text, g[0])
	}
	switch {
	case explicit == "0":
		s.emit(asset.CryptoAsset{Path: rel, Line: explicitLine, Usage: asset.UsageKeyExchange, Algorithm: asset.X25519,
			Confidence: asset.ConfidenceHigh, Product: "go " + version,
			Attributes: map[string]string{"godebug": "tlsmlkem=0", "go_version": version},
			Evidence:   asset.Evidence{Observed: fmt.Sprintf("go.mod sets godebug tlsmlkem=0, which turns off X25519MLKEM768 in crypto/tls, at %s:%d", rel, explicitLine)}})
	case explicit == "1":
		return
	case minor < goPQDefaultMinor:
		s.emit(asset.CryptoAsset{Path: rel, Line: line, Usage: asset.UsageKeyExchange, Algorithm: asset.X25519,
			Confidence: asset.ConfidenceMedium, Product: "go " + version,
			Attributes: map[string]string{"go_directive": version, "go_version": version},
			Evidence: asset.Evidence{Observed: fmt.Sprintf(
				"go.mod declares go %s; built as a main module, crypto/tls keeps X25519MLKEM768 off by default (on by default from go 1.24) at %s:%d",
				version, rel, line)}})
	}
}

func (s *scanner) notePackageJSON(rel string, data []byte) {
	var pkg struct {
		Engines map[string]string `json:"engines"`
	}
	if json.Unmarshal(data, &pkg) != nil {
		return
	}
	if v := strings.TrimSpace(pkg.Engines["node"]); v != "" {
		s.notes = append(s.notes, asset.Note{Target: rel, Probe: "repo-runtime", Detail: fmt.Sprintf(
			"engines.node is %q. Post-quantum TLS in Node.js depends on the OpenSSL it links (X25519MLKEM768 needs OpenSSL 3.5+); check with node -p process.versions.openssl", v)})
	}
}

func (s *scanner) notePythonPins(rel, text string) {
	if m := pyCryptoPin.FindStringSubmatch(text); m != nil {
		s.notes = append(s.notes, asset.Note{Target: rel, Probe: "repo-runtime", Detail: fmt.Sprintf(
			"cryptography pinned %s. Informational: check your version's ML-KEM / ML-DSA support in its changelog", strings.ReplaceAll(m[1], " ", ""))})
	} else if pyCryptoDep.MatchString(text) {
		s.notes = append(s.notes, asset.Note{Target: rel, Probe: "repo-runtime",
			Detail: "depends on cryptography (version not pinned). Informational only"})
	}
}
