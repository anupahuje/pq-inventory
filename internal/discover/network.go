package discover

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// Defaults for CIDR expansion.
const (
	// DefaultMaxCIDRHosts is the size of a /22: the largest range expanded
	// by default.
	DefaultMaxCIDRHosts = 1024
	// DefaultHostsPerSecond is how fast expanded hosts may be probed.
	DefaultHostsPerSecond = 20
)

// ExpandCIDR lists the addresses of a prefix. It refuses prefixes with
// more than maxHosts addresses (0 = DefaultMaxCIDRHosts, a /22 for IPv4),
// so a typo cannot start a scan of a large network. For IPv4 prefixes
// shorter than /31 the network and broadcast addresses are left out
// (RFC 3021 makes /31 two usable hosts). A bare address is one host.
func ExpandCIDR(cidr string, maxHosts int) ([]netip.Addr, error) {
	if maxHosts <= 0 {
		maxHosts = DefaultMaxCIDRHosts
	}
	cidr = strings.TrimSpace(cidr)
	if a, err := netip.ParseAddr(cidr); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q", cidr)
	}
	p = p.Masked()
	hostBits := p.Addr().BitLen() - p.Bits()
	if hostBits > 30 || 1<<hostBits > maxHosts {
		return nil, fmt.Errorf("CIDR %s is too large: at most %d addresses are expanded (a /%d)",
			p, maxHosts, p.Addr().BitLen()-bitsFor(maxHosts))
	}
	n := 1 << hostBits
	out := make([]netip.Addr, 0, n)
	a := p.Addr()
	for i := 0; i < n; i++ {
		edge := i == 0 || i == n-1
		if !(a.Is4() && hostBits >= 2 && edge) {
			out = append(out, a)
		}
		a = a.Next()
	}
	return out, nil
}

func bitsFor(n int) int {
	b := 0
	for 1<<(b+1) <= n {
		b++
	}
	return b
}

// Limiter spaces out events to a fixed rate, with no burst.
type Limiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

// NewLimiter allows perSecond events per second (0 = DefaultHostsPerSecond).
func NewLimiter(perSecond int) *Limiter {
	if perSecond <= 0 {
		perSecond = DefaultHostsPerSecond
	}
	return &Limiter{interval: time.Second / time.Duration(perSecond)}
}

// Wait blocks until the next event may happen or ctx ends.
func (l *Limiter) Wait(ctx context.Context) error {
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	wait := l.next.Sub(now)
	l.next = l.next.Add(l.interval)
	l.mu.Unlock()
	if wait <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Exposure sources, recorded on assets as the attribute "exposure_source".
const (
	SourcePublicDNS = "public DNS A record"
	SourcePrivateIP = "private IP"
	SourcePublicIP  = "public IP"
)

// Resolution is what DNS says about a host.
type Resolution struct {
	Host     string
	Addrs    []netip.Addr
	Exposure asset.Exposure
	// ExposureSource explains Exposure: SourcePublicDNS, SourcePrivateIP or
	// SourcePublicIP. Empty when the host did not resolve.
	ExposureSource string
	// CNAME is the canonical name when it differs from Host.
	CNAME string
	// Vendor is set when the CNAME points at a known hosting provider: the
	// endpoint is then run by that provider, not by the user.
	Vendor string
	Err    error
}

// ThirdParty reports whether the host is served by a known provider.
func (r Resolution) ThirdParty() bool { return r.Vendor != "" }

// Resolver resolves hosts. The zero value uses the system resolver; tests
// replace the two functions.
type Resolver struct {
	LookupNetIP func(ctx context.Context, host string) ([]netip.Addr, error)
	LookupCNAME func(ctx context.Context, host string) (string, error)
}

// IsInternal reports whether an address is private, loopback, link-local
// or carrier-grade NAT space (RFC 1918, RFC 4193, RFC 3927, RFC 6598).
func IsInternal(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// Resolve looks up addresses and the CNAME of a host. An IP literal needs
// no lookup. A host with any public address is internet-exposed.
func (r *Resolver) Resolve(ctx context.Context, host string) Resolution {
	res := Resolution{Host: host, Exposure: asset.ExposureUnknown}
	if a, err := netip.ParseAddr(host); err == nil {
		res.Addrs = []netip.Addr{a.Unmap()}
		res.Exposure, res.ExposureSource = asset.ExposureInternet, SourcePublicIP
		if IsInternal(a) {
			res.Exposure, res.ExposureSource = asset.ExposureInternal, SourcePrivateIP
		}
		return res
	}
	lookupIP := r.LookupNetIP
	if lookupIP == nil {
		lookupIP = func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		}
	}
	lookupCNAME := r.LookupCNAME
	if lookupCNAME == nil {
		lookupCNAME = net.DefaultResolver.LookupCNAME
	}
	addrs, err := lookupIP(ctx, host)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = fmt.Errorf("%s has no address records", host)
		}
		res.Err = err
		return res
	}
	res.Addrs = addrs
	res.Exposure, res.ExposureSource = asset.ExposureInternal, SourcePrivateIP
	for _, a := range addrs {
		if !IsInternal(a) {
			res.Exposure, res.ExposureSource = asset.ExposureInternet, SourcePublicDNS
			break
		}
	}
	if cn, err := lookupCNAME(ctx, host); err == nil {
		if cn = CleanHost(cn); cn != "" && cn != CleanHost(host) {
			res.CNAME = cn
			res.Vendor = SaaSVendor(cn)
		}
	}
	return res
}

// saasSuffixes maps CNAME target suffixes to the provider that runs the
// endpoint. A name pointing at one of these terminates TLS at the
// provider: the user cannot change its key exchange or certificate key.
var saasSuffixes = []struct{ suffix, vendor string }{
	{"vercel.app", "Vercel"},
	{"vercel-dns.com", "Vercel"},
	{"herokudns.com", "Heroku"},
	{"herokuapp.com", "Heroku"},
	{"herokussl.com", "Heroku"},
	{"cloudfront.net", "Amazon CloudFront"},
	{"elasticbeanstalk.com", "AWS Elastic Beanstalk"},
	{"amplifyapp.com", "AWS Amplify"},
	{"azurewebsites.net", "Azure App Service"},
	{"azureedge.net", "Azure CDN"},
	{"azurefd.net", "Azure Front Door"},
	{"trafficmanager.net", "Azure Traffic Manager"},
	{"github.io", "GitHub Pages"},
	{"netlify.app", "Netlify"},
	{"netlify.com", "Netlify"},
	{"pages.dev", "Cloudflare Pages"},
	{"workers.dev", "Cloudflare Workers"},
	{"cdn.cloudflare.net", "Cloudflare"},
	{"fastly.net", "Fastly"},
	{"edgekey.net", "Akamai"},
	{"edgesuite.net", "Akamai"},
	{"akamaiedge.net", "Akamai"},
	{"ghs.googlehosted.com", "Google"},
	{"web.app", "Firebase Hosting"},
	{"firebaseapp.com", "Firebase Hosting"},
	{"run.app", "Google Cloud Run"},
	{"appspot.com", "Google App Engine"},
	{"myshopify.com", "Shopify"},
	{"zendesk.com", "Zendesk"},
	{"wpengine.com", "WP Engine"},
	{"squarespace.com", "Squarespace"},
	{"webflow.io", "Webflow"},
	{"fly.dev", "Fly.io"},
	{"onrender.com", "Render"},
}

// SaaSVendor returns the provider a CNAME target belongs to, or "".
func SaaSVendor(cname string) string {
	cname = CleanHost(cname)
	for _, s := range saasSuffixes {
		if cname == s.suffix || strings.HasSuffix(cname, "."+s.suffix) {
			return s.vendor
		}
	}
	return ""
}
