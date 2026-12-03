// Package packages finds crypto libraries and toolchains in dependency
// manifests and lockfiles, and reports versions that cannot do post-quantum
// cryptography yet. It reads files only; it never runs a package manager and
// never contacts a registry.
//
// What it knows comes from libraries.yaml, an embedded table in which every
// row cites the changelog or release notes its version claim rests on.
//
// Each recognized dependency becomes one asset with Usage asset.UsageLibrary
// and one of these algorithm names:
//
//   - "classical-only-library": the version is below the first one with
//     ML-KEM, ML-DSA or default hybrid key exchange, or no release has them.
//   - "pq-capable-library": the version can do post-quantum cryptography.
//     Whether it does is a matter of configuration and of the code calling it.
//   - "BLS12-381" or "BN254": a pairing-based library.
//   - "library-pq-unknown": the version is not pinned, a floating tag, or
//     the table has no confirmed claim. Confidence is low.
//
// Source is left empty: the caller sets it (and then calls Finalize).
package packages

import (
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// Algorithm names emitted by this package.
const (
	AlgClassicalOnly = "classical-only-library"
	AlgPQCapable     = "pq-capable-library"
	AlgUnknown       = "library-pq-unknown"
	AlgBLS12381      = "BLS12-381"
	AlgBN254         = "BN254"
)

// maxManifestBytes bounds a single manifest. Lockfiles of large monorepos
// run to a few megabytes.
const maxManifestBytes = 32 << 20

var skipDirs = map[string]bool{
	"node_modules": true, "vendor": true, ".git": true, "dist": true, "build": true, ".venv": true,
}

// dep is one dependency read from a manifest.
type dep struct {
	eco  string
	name string
	// version is the resolved version (lockfiles), or the lower bound of
	// want for manifests. Empty when unknown.
	version string
	// want is the requirement as written, for manifests that give ranges.
	want *constraint
	line int
	// locked says the version comes from a lockfile or an exact pin.
	locked bool
	// image is the Dockerfile image reference the dep was read from.
	image string
	extra map[string]string
}

// Scan walks fsys (a repository tree) and returns library assets
// (Usage asset.UsageLibrary) and notes. Paths in Location are relative to
// the root of fsys. Directories named node_modules, vendor, .git, dist,
// build and .venv are skipped.
//
// Assets have no Source and no ID: the caller sets Source and calls Finalize.
func Scan(fsys fs.FS) ([]asset.CryptoAsset, []asset.Note) {
	var assets []asset.CryptoAsset
	var notes []asset.Note
	if _, err := loadTable(); err != nil {
		return nil, []asset.Note{{Target: "libraries.yaml", Probe: "packages", Detail: err.Error()}}
	}
	note := func(target, format string, args ...any) {
		notes = append(notes, asset.Note{Target: target, Probe: "packages", Detail: fmt.Sprintf(format, args...)})
	}
	manifests := 0
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			note(p, "not read: %v", err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != "." && skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		parse := parserFor(p)
		if parse == nil {
			return nil
		}
		data, err := readLimited(fsys, p)
		if err != nil {
			note(p, "not read: %v", err)
			return nil
		}
		manifests++
		deps, perr := parse(string(data))
		if perr != nil {
			note(p, "not parsed: %v", perr)
		}
		locked := lockfileBeside(fsys, p)
		seen := map[string]bool{}
		for _, dp := range deps {
			if locked && dp.eco != "runtime" {
				continue // the lockfile next to it has the resolved version
			}
			a, ok := classify(p, dp)
			if !ok {
				continue
			}
			key := a.Product + "\x00" + a.Attributes["product_version"] + "\x00" + a.Algorithm
			if seen[key] {
				continue
			}
			seen[key] = true
			assets = append(assets, a)
		}
		return nil
	})
	if err != nil {
		note(".", "walk stopped: %v", err)
	}
	sort.SliceStable(assets, func(i, j int) bool {
		if assets[i].Path != assets[j].Path {
			return assets[i].Path < assets[j].Path
		}
		return assets[i].Line < assets[j].Line
	})
	if manifests > 0 {
		note(".", "read %d dependency manifests and Dockerfiles; %d crypto libraries, toolchains and base images recognized (library table checked %s)",
			manifests, len(assets), Checked())
	}
	return assets, notes
}

func readLimited(fsys fs.FS, p string) ([]byte, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxManifestBytes {
		return nil, fmt.Errorf("larger than %d MiB", maxManifestBytes>>20)
	}
	return data, nil
}

// lockfileBeside reports whether a manifest's dependency ranges are
// redundant because a lockfile in the same directory gives resolved versions.
func lockfileBeside(fsys fs.FS, p string) bool {
	var locks []string
	switch path.Base(p) {
	case "package.json":
		locks = []string{"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"}
	case "pyproject.toml":
		locks = []string{"poetry.lock", "uv.lock"}
	}
	for _, l := range locks {
		if exists(fsys, path.Join(path.Dir(p), l)) {
			return true
		}
	}
	return false
}

func exists(fsys fs.FS, p string) bool {
	_, err := fs.Stat(fsys, p)
	return err == nil
}

// classify turns a dependency into an asset when the table knows it.
func classify(manifest string, d dep) (asset.CryptoAsset, bool) {
	lib, ok := Lookup(d.eco, d.name)
	if !ok {
		return asset.CryptoAsset{}, false
	}
	product := d.name
	attrs := map[string]string{
		"ecosystem":   lib.Ecosystem,
		"kind":        lib.Kind,
		"system_type": asset.SystemLibrary,
		"manifest":    path.Base(manifest),
		"what":        lib.Does,
	}
	for k, v := range d.extra {
		attrs[k] = v
	}
	if d.eco == "docker" {
		attrs["image"] = d.image
		if lib.Runtime == "" {
			// A distro or server image: record image and tag, claim nothing.
			product = d.image
		} else {
			rt, _ := Lookup("runtime", lib.Runtime)
			lib, product = rt, rt.Name
			attrs["ecosystem"], attrs["kind"], attrs["what"] = "docker", rt.Kind, rt.Does
		}
	}
	attrs["product"] = product
	attrs["table_source"] = lib.Source
	attrs["note"] = lib.Note
	if lib.Note == "" {
		attrs["note"] = "See the cited source."
	}
	if d.version != "" {
		attrs["product_version"] = d.version
	}
	if d.want != nil && !d.want.pinned && d.want.raw != "" {
		attrs["version_constraint"] = d.want.raw
	}
	if lib.MinPQVersion != "" {
		attrs["min_pq_version"] = lib.MinPQVersion
	}
	if lib.PQFeature != "" {
		attrs["pq_feature"] = lib.PQFeature
	}
	if lib.PairingExport != "" {
		attrs["pairing_export"] = lib.PairingExport
	}

	line := max(d.line, 1)
	a := asset.CryptoAsset{
		Location:   fmt.Sprintf("%s:%d", manifest, line),
		Usage:      asset.UsageLibrary,
		Path:       manifest,
		Line:       line,
		Product:    product,
		Attributes: attrs,
	}
	shown := product
	if d.version != "" && product != d.image {
		shown += " " + d.version
	}
	if c := attrs["version_constraint"]; c != "" {
		shown = product + " " + c
	}
	verdict, why := verdictFor(lib, d)
	a.Algorithm = verdict
	attrs["pq_support"] = map[string]string{PQSupported: "from-version", PQNone: "none", PQUnverified: "unverified"}[lib.PQStatus]
	if lib.AllVersions {
		attrs["pq_support"] = "all-versions"
	}
	switch verdict {
	case AlgBLS12381, AlgBN254:
		a.Confidence = asset.ConfidenceHigh
	case AlgUnknown:
		a.Confidence = asset.ConfidenceLow
	default:
		a.Confidence = asset.ConfidenceMedium
		if d.locked {
			a.Confidence = asset.ConfidenceHigh
		}
	}
	if verdict == AlgClassicalOnly && lib.Kind == "runtime" {
		a.AddTag(asset.TagWidelyDependedOn, "inferred: runtime or toolchain that everything in this project is built on or runs on")
	}
	a.Evidence.Observed = fmt.Sprintf("%s at %s:%d: %s (table source: %s)", shown, manifest, line, why, lib.Source)
	return a, true
}

// verdictFor picks the algorithm name for a dependency and says why.
func verdictFor(lib Library, d dep) (alg, why string) {
	switch {
	case lib.Pairing:
		return lib.PairingCurve, "pairing-based cryptography library; no release has a post-quantum replacement"
	case lib.PQStatus == PQNone:
		return AlgClassicalOnly, "no release of this library has ML-KEM, ML-DSA or hybrid post-quantum key exchange"
	case lib.PQStatus == PQUnverified:
		return AlgUnknown, "post-quantum support of this product is not confirmed in the library table"
	case lib.AllVersions:
		return AlgPQCapable, "post-quantum in every release: " + lib.PQFeature
	}
	eco := lib.Ecosystem
	if eco == "runtime" || eco == "system" {
		eco = "semver"
	}
	min, _ := parseVersion(eco, lib.MinPQVersion)
	since := fmt.Sprintf("%s from %s", lib.PQFeature, lib.MinPQVersion)

	if d.want != nil && !d.want.pinned {
		c := d.want
		if hi, ok := parseVersion(eco, c.hi); ok {
			if cmp := hi.compare(min); cmp < 0 || cmp == 0 && !c.hiIncl {
				return AlgClassicalOnly, fmt.Sprintf("the requirement %q only allows versions below %s (%s)", c.raw, lib.MinPQVersion, since)
			}
		}
		if lo, ok := parseVersion(eco, c.lo); ok && !lo.straddles(min) && lo.compare(min) >= 0 && !inClassicalRange(lib, eco, lo, true) {
			return AlgPQCapable, fmt.Sprintf("the requirement %q only allows versions with %s", c.raw, since)
		}
		return AlgUnknown, fmt.Sprintf("the requirement %q does not pin a version, so it may resolve below or above %s (%s). Read the lockfile or the installed version", c.raw, lib.MinPQVersion, since)
	}
	v, ok := parseVersion(eco, d.version)
	if !ok {
		return AlgUnknown, fmt.Sprintf("version not given or not readable; %s", since)
	}
	if v.straddles(min) {
		return AlgUnknown, fmt.Sprintf("%q is a floating version that covers releases below and above %s (%s)", d.version, lib.MinPQVersion, since)
	}
	if v.compare(min) < 0 {
		return AlgClassicalOnly, fmt.Sprintf("below %s, the first version with %s", lib.MinPQVersion, lib.PQFeature)
	}
	switch inRange, unsure := classicalRange(lib, eco, v); {
	case unsure:
		return AlgUnknown, fmt.Sprintf("%q is a floating version that covers releases with and without %s", d.version, lib.PQFeature)
	case inRange:
		return AlgClassicalOnly, fmt.Sprintf("this release line does not have %s (first in %s; see note)", lib.PQFeature, lib.MinPQVersion)
	}
	return AlgPQCapable, fmt.Sprintf("at or above %s, the first version with %s. Whether it is used depends on configuration", lib.MinPQVersion, lib.PQFeature)
}

// classicalRange reports whether v falls in one of the row's classical
// ranges, or (unsure) is a partial version that crosses a range boundary.
func classicalRange(lib Library, eco string, v version) (in, unsure bool) {
	for _, r := range lib.ClassicalRanges {
		m := rangeRe.FindStringSubmatch(r)
		lo, _ := parseVersion(eco, m[1])
		hi, _ := parseVersion(eco, m[2])
		if v.straddles(lo) || v.straddles(hi) {
			return false, true
		}
		if v.compare(lo) >= 0 && v.compare(hi) < 0 {
			return true, false
		}
	}
	return false, false
}

// inClassicalRange is classicalRange for a lower bound: with open set, any
// range at or above v counts, since the requirement can resolve into it.
func inClassicalRange(lib Library, eco string, v version, open bool) bool {
	for _, r := range lib.ClassicalRanges {
		m := rangeRe.FindStringSubmatch(r)
		hi, _ := parseVersion(eco, m[2])
		if open && v.compare(hi) < 0 {
			return true
		}
	}
	in, unsure := classicalRange(lib, eco, v)
	return in || unsure
}

func lineAt(text string, off int) int {
	if off < 0 {
		return 1
	}
	if off > len(text) {
		off = len(text)
	}
	return 1 + strings.Count(text[:off], "\n")
}

func lineOf(text, needle string) int {
	return lineAt(text, strings.Index(text, needle))
}

// Label turns the library pseudo-algorithms into words for people; any
// other algorithm name is returned unchanged.
func Label(alg string) string {
	switch alg {
	case AlgClassicalOnly:
		return "No post-quantum support"
	case AlgPQCapable:
		return "Post-quantum capable"
	case AlgUnknown:
		return "Post-quantum support unknown"
	}
	return alg
}
