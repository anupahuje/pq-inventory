// Package recipes embeds the built-in fix recipes.
package recipes

import "embed"

// FS holds the recipe YAML files.
//
//go:embed *.yaml
var FS embed.FS
