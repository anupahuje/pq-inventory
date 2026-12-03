// Package ike probes IPsec gateways with IKEv2 IKE_SA_INIT requests, one key
// exchange group at a time, and records which groups a gateway accepts. It
// stops before authentication: no SA is ever established.
package ike

import (
	"context"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// Options configure a probe.
type Options struct{}

// Scan probes host:port (UDP, default 500) and returns one asset per
// accepted key exchange group.
func Scan(ctx context.Context, host, port string, opt Options) ([]asset.CryptoAsset, []asset.Note, error) {
	return nil, nil, nil
}
