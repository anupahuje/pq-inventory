// Package templates holds the import templates, embedded so the dashboard
// can offer them for download from a release binary.
package templates

import "embed"

// FS holds the import templates.
//
//go:embed import-*.csv
var FS embed.FS
