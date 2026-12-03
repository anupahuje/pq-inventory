// Package external probes internet-facing endpoints with no credentials:
// TLS versions, cipher suites, key exchange and certificates, SSH host keys
// and KEX, OIDC JWKS and SAML metadata.
//
// Every probe is read-only: TLS handshakes (Go's, and hand-built TLS 1.2
// ClientHellos that stop after the server's first flight), an SSH key
// exchange that stops before authentication, and HTTP GETs of public
// discovery and metadata documents.
package external

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// Scanner holds probe settings.
type Scanner struct {
	Timeout     time.Duration
	Concurrency int
	SSH         bool // probe port 22 on bare hostnames
	JWKS        bool // probe OIDC discovery and JWKS on bare hostnames
	// TLS12 lists the TLS 1.2 cipher suites and curves a server accepts,
	// with hand-built ClientHellos, one handshake at a time.
	TLS12 bool
	// DHE probes TLS 1.2 finite-field Diffie-Hellman (part of TLS12).
	DHE  bool
	HTTP *http.Client
	// Dial replaces the TCP dialer for the TLS and SSH probes. Tests use it
	// to point host names at local servers.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// New returns a Scanner with safe defaults.
func New() *Scanner {
	return &Scanner{
		Timeout:     8 * time.Second,
		Concurrency: 8,
		SSH:         true,
		JWKS:        true,
		TLS12:       true,
		DHE:         true,
		HTTP: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
	}
}

// Target is one thing to probe.
type Target struct {
	Host string
	Port string // TLS port; empty means 443
	TLS  bool
	SSH  bool
	JWKS bool
}

// ParseTarget accepts "host", "host:port" (TLS on that port only) and
// "ssh://host[:port]" (SSH only).
func ParseTarget(s string, sshDefault, jwksDefault bool) (Target, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	s = strings.TrimSuffix(s, "/")
	if rest, ok := strings.CutPrefix(s, "ssh://"); ok {
		host, port, err := net.SplitHostPort(rest)
		if err != nil {
			host, port = rest, "22"
		}
		return Target{Host: host, Port: port, SSH: true}, validHost(host)
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		return Target{Host: host, Port: port, TLS: true}, validHost(host)
	}
	return Target{Host: s, Port: "443", TLS: true, SSH: sshDefault, JWKS: jwksDefault}, validHost(s)
}

func validHost(h string) error {
	if h == "" || strings.ContainsAny(h, " /\\@") {
		return fmt.Errorf("invalid host %q", h)
	}
	return nil
}

// Note is asset.Note, kept here for callers of this package.
type Note = asset.Note

// exposureOf resolves the host: public addresses are internet exposure,
// private or loopback ones internal.
func exposureOf(ctx context.Context, host string) asset.Exposure {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return asset.ExposureUnknown
	}
	for _, a := range addrs {
		if !isInternal(a) {
			return asset.ExposureInternet
		}
	}
	return asset.ExposureInternal
}

func isInternal(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.Is4In6() && isInternal(a.Unmap())
}

// Probe kinds.
const (
	ProbeTLS  = "tls"
	ProbeSSH  = "ssh"
	ProbeJWKS = "jwks"
	ProbeSAML = "saml"
)

// Probe is one probe of one endpoint, with what the caller already knows
// about it.
type Probe struct {
	Kind string // ProbeTLS, ProbeSSH, ProbeJWKS or ProbeSAML
	Host string // hostname or IP
	Port string // empty = 443 for TLS, 22 for SSH
	SNI  string // TLS server name when Host is an IP
	// URL is the metadata URL for SAML, and optionally for JWKS (an OIDC
	// discovery document or a JWKS document).
	URL      string
	Exposure asset.Exposure
	// Attributes are added to every asset the probe emits, except shared
	// CA certificates (they are not specific to this endpoint).
	Attributes map[string]string
	// Product, when set, replaces the product of those same assets.
	Product string
}

func (p Probe) name() string {
	switch p.Kind {
	case ProbeSAML:
		return p.URL
	case ProbeJWKS:
		if p.URL != "" {
			return p.URL
		}
		return p.Host
	case ProbeSSH:
		return net.JoinHostPort(p.Host, valueOr(p.Port, "22"))
	}
	return net.JoinHostPort(p.Host, valueOr(p.Port, "443"))
}

func (s *Scanner) runProbe(ctx context.Context, p Probe, emit func(asset.CryptoAsset)) error {
	switch p.Kind {
	case ProbeTLS:
		return s.scanTLSEndpoint(ctx, endpoint{Host: p.Host, Port: valueOr(p.Port, "443"), SNI: p.SNI}, p.Exposure, emit)
	case ProbeSSH:
		return s.scanSSH(ctx, p.Host, valueOr(p.Port, "22"), p.Exposure, emit)
	case ProbeJWKS:
		if p.URL != "" {
			return s.scanJWKSURL(ctx, p.URL, p.Exposure, emit)
		}
		return s.scanJWKS(ctx, p.Host, p.Exposure, emit)
	case ProbeSAML:
		return s.scanSAML(ctx, p.URL, p.Exposure, emit)
	}
	return fmt.Errorf("unknown probe kind %q", p.Kind)
}

// RunProbes runs the probes, at most Concurrency at a time, and returns
// their assets and a note for each probe that failed.
func (s *Scanner) RunProbes(ctx context.Context, probes []Probe) ([]asset.CryptoAsset, []Note) {
	var (
		mu     sync.Mutex
		assets []asset.CryptoAsset
		notes  []Note
		wg     sync.WaitGroup
	)
	sem := make(chan struct{}, max(1, s.Concurrency))
	for _, p := range probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			emit := func(a asset.CryptoAsset) {
				if !strings.HasPrefix(a.Location, "ca:") {
					for k, v := range p.Attributes {
						if a.Attributes == nil {
							a.Attributes = map[string]string{}
						}
						a.Attributes[k] = v
					}
					if p.Product != "" {
						a.Product = p.Product
					}
				}
				mu.Lock()
				assets = append(assets, a)
				mu.Unlock()
			}
			if err := s.runProbe(ctx, p, emit); err != nil {
				mu.Lock()
				notes = append(notes, Note{Target: p.name(), Probe: p.Kind, Detail: err.Error()})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.SliceStable(notes, func(i, j int) bool { return notes[i].Target < notes[j].Target })
	return assets, notes
}

// Scan probes all targets concurrently.
func (s *Scanner) Scan(ctx context.Context, targets []Target) ([]asset.CryptoAsset, []Note) {
	var probes []Probe
	for _, t := range targets {
		exp := exposureOf(ctx, t.Host)
		if t.TLS {
			probes = append(probes, Probe{Kind: ProbeTLS, Host: t.Host, Port: t.Port, Exposure: exp})
		}
		if t.SSH {
			port := "22"
			if !t.TLS && t.Port != "" {
				port = t.Port
			}
			probes = append(probes, Probe{Kind: ProbeSSH, Host: t.Host, Port: port, Exposure: exp})
		}
		if t.JWKS {
			probes = append(probes, Probe{Kind: ProbeJWKS, Host: t.Host, Exposure: exp})
		}
	}
	return s.RunProbes(ctx, probes)
}
