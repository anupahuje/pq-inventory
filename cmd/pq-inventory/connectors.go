package main

// The connector packages register themselves with connector.Register in
// their init functions. `serve` finds them through the registry.
import (
	_ "github.com/mvdmanish4/pq-inventory/internal/collect/domains"
	_ "github.com/mvdmanish4/pq-inventory/internal/collect/gcp"
	_ "github.com/mvdmanish4/pq-inventory/internal/collect/github"
	_ "github.com/mvdmanish4/pq-inventory/internal/importer"
)
