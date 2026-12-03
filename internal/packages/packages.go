// Package packages finds crypto libraries and toolchains in dependency
// manifests and lockfiles, and reports versions that cannot do post-quantum
// cryptography yet. It reads files only; it never runs a package manager.
package packages

import (
	"io/fs"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// Scan walks fsys (a repository tree) and returns library assets
// (Usage asset.UsageLibrary) and notes. Paths in Location are relative to
// the root of fsys.
func Scan(fsys fs.FS) ([]asset.CryptoAsset, []asset.Note) {
	return nil, nil
}
