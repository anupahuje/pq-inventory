// Package external probes internet-facing endpoints with no credentials:
// TLS key exchange and certificates, SSH host keys and KEX, and OIDC JWKS.
//
// Every probe is read-only: single TLS handshakes, an SSH key exchange that
// stops before authentication, and HTTP GETs of public discovery documents.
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
	HTTP        *http.Client
}

// New returns a Scanner with safe defaults.
func New() *Scanner {
	return &Scanner{
		Timeout:     8 * time.Second,
		Concurrency: 8,
		SSH:         true,
		JWKS:        true,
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

// Note records a probe that did not produce assets, so the report can say
// what was tried.
type Note struct {
	Target string `json:"target"`
	Probe  string `json:"probe"`
	Detail string `json:"detail"`
}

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

// Scan probes all targets concurrently.
func (s *Scanner) Scan(ctx context.Context, targets []Target) ([]asset.CryptoAsset, []Note) {
	var (
		mu     sync.Mutex
		assets []asset.CryptoAsset
		notes  []Note
		wg     sync.WaitGroup
	)
	sem := make(chan struct{}, max(1, s.Concurrency))
	emit := func(a asset.CryptoAsset) {
		mu.Lock()
		assets = append(assets, a)
		mu.Unlock()
	}
	note := func(t, probe string, err error) {
		mu.Lock()
		notes = append(notes, Note{Target: t, Probe: probe, Detail: err.Error()})
		mu.Unlock()
	}
	run := func(name, probe string, f func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := f(); err != nil {
				note(name, probe, err)
			}
		}()
	}
	for _, t := range targets {
		exp := exposureOf(ctx, t.Host)
		if t.TLS {
			run(t.Host+":"+t.Port, "tls", func() error { return s.scanTLS(ctx, t.Host, t.Port, exp, emit) })
		}
		if t.SSH {
			port := "22"
			if !t.TLS && t.Port != "" {
				port = t.Port
			}
			run(t.Host+":"+port, "ssh", func() error { return s.scanSSH(ctx, t.Host, port, exp, emit) })
		}
		if t.JWKS {
			run(t.Host, "jwks", func() error { return s.scanJWKS(ctx, t.Host, exp, emit) })
		}
	}
	wg.Wait()
	sort.SliceStable(notes, func(i, j int) bool { return notes[i].Target < notes[j].Target })
	return assets, notes
}
