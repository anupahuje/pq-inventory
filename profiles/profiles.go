// Package profiles embeds the built-in policy profiles.
package profiles

import "embed"

// FS holds the built-in profile YAML files.
//
//go:embed *.yaml
var FS embed.FS
