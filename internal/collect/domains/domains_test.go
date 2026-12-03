package domains

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/collect/ike"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/discover"
)

// world is a local stand-in for the internet: one TLS server that answers
// for every name, a fake resolver, and a record of what was dialled.
type world struct {
	t      *testing.T
	addr   string
	ips    map[string]string
	cnames map[string]string
	mu     sync.Mutex
	dialed map[string]int
}

func newWorld(t *testing.T, sans ...string) *world {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: sans[0]}, DNSNames: sans,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &world{t: t, addr: srv.Listener.Addr().String(), ips: map[string]string{}, cnames: map[string]string{}, dialed: map[string]int{}}
}

func (w *world) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	w.mu.Lock()
	w.dialed[addr]++
	w.mu.Unlock()
	if _, port, _ := net.SplitHostPort(addr); port != "443" && port != "8443" {
		return nil, errors.New("connection refused")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, w.addr)
}

func (w *world) wasDialed(host string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for a := range w.dialed {
		if h, _, _ := net.SplitHostPort(a); h == host {
			return true
		}
	}
	return false
}

func (w *world) connector(cfg map[string]string) *Connector {
	w.t.Helper()
	cc, err := New(connector.Connection{Kind: Kind, Config: cfg}, connector.Deps{})
	if err != nil {
		w.t.Fatal(err)
	}
	c := cc.(*Connector)
	c.scanner.Timeout = 3 * time.Second
	c.scanner.Dial = w.dial
	c.scanner.HTTP = &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		DialContext:     w.dial,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	c.resolver = &discover.Resolver{
		LookupNetIP: func(_ context.Context, h string) ([]netip.Addr, error) {
			if ip, ok := w.ips[h]; ok {
				return []netip.Addr{netip.MustParseAddr(ip)}, nil
			}
			return nil, errors.New("no such host")
		},
		LookupCNAME: func(_ context.Context, h string) (string, error) {
			if cn, ok := w.cnames[h]; ok {
				return cn, nil
			}
			return h + ".", nil
		},
	}
	c.limiter = discover.NewLimiter(1000)
	c.portOpen = func(context.Context, string) bool { return false }
	c.ikeScan = func(context.Context, string, string, ike.Options) ([]asset.CryptoAsset, []asset.Note, error) {
		w.t.Error("IKE probe ran without probe_ike")
		return nil, nil, nil
	}
	// A CT client that fails the test if it is used without opt-in.
	c.ct = &discover.CT{BaseURL: "http://127.0.0.1:1/"}
	return c
}

func at(assets []asset.CryptoAsset, loc, role string) *asset.CryptoAsset {
	for i := range assets {
		if assets[i].Location == loc && assets[i].Attributes["role"] == role {
			return &assets[i]
		}
	}
	return nil
}

func notesText(ns []asset.Note) string {
	var b strings.Builder
	for _, n := range ns {
		fmt.Fprintf(&b, "[%s %s] %s\n", n.Probe, n.Target, n.Detail)
	}
	return b.String()
}

func TestRegistered(t *testing.T) {
	k, ok := connector.Lookup(Kind)
	if !ok {
		t.Fatal("kind not registered")
	}
	g := k.Guide()
	fields := map[string]connector.Field{}
	for _, f := range g.Fields {
		fields[f.Name] = f
	}
	for _, name := range []string{KeyApexes, KeyHosts, KeyCIDRs, KeyCTLookup, KeyProbeIKE, KeySAMLURLs} {
		if _, ok := fields[name]; !ok {
			t.Errorf("guide lacks field %q", name)
		}
	}
	if ct := fields[KeyCTLookup]; !strings.Contains(ct.Label+ct.Help, "crt.sh") || !strings.Contains(ct.Help, "Off by default") {
		t.Errorf("the CT field must say it sends apex names to crt.sh and is off by default: %+v", ct)
	}
	c, err := k.New(connector.Connection{Config: map[string]string{KeyApexes: "example.test"}}, connector.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.(connector.TargetConsumer); !ok || c.Kind() != Kind {
		t.Fatal("the connector must consume targets")
	}
}

func TestNewValidatesConfig(t *testing.T) {
	bad := []map[string]string{
		{KeyApexes: "com"},
		{KeyApexes: "192.0.2.1"},
		{KeyApexes: "exa mple..test"},
		{KeyHosts: "user@example.test"},
		{KeyCIDRs: "10.0.0.0/8"},
		{KeySAMLURLs: "idp.example.test/metadata"},
	}
	for _, cfg := range bad {
		if _, err := New(connector.Connection{Config: cfg}, connector.Deps{}); err == nil {
			t.Errorf("%v should be rejected", cfg)
		}
	}
	c, err := New(connector.Connection{Config: map[string]string{KeyApexes: "https://Example.TEST/, example.org\nexample.test"}}, connector.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	dc := c.(*Connector)
	if strings.Join(dc.apexes, ",") != "example.test,example.org" || dc.ctLookup || dc.ikeOn {
		t.Fatalf("apexes %v ct %v ike %v", dc.apexes, dc.ctLookup, dc.ikeOn)
	}
}

func TestCollectOwnershipAndSANExpansion(t *testing.T) {
	w := newWorld(t, "example.test", "api.example.test", "*.example.test", "other.example.org", "gone.example.test")
	w.ips["example.test"] = "203.0.113.1"
	w.ips["api.example.test"] = "10.0.0.7"
	w.ips["other.example.org"] = "203.0.113.9"
	c := w.connector(map[string]string{KeyApexes: "example.test"})
	res, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	notes := notesText(res.Notes)

	apex := at(res.Assets, "example.test:443", "endpoint-summary")
	if apex == nil || apex.Exposure != asset.ExposureInternet || apex.Attributes["exposure_source"] != "public DNS A record" ||
		apex.Attributes["discovered_via"] != "apex domain" {
		t.Fatalf("apex summary: %+v\n%s", apex, notes)
	}
	// A SAN under the apex is probed, and its private address shows.
	api := at(res.Assets, "api.example.test:443", "endpoint-summary")
	if api == nil || api.Exposure != asset.ExposureInternal || api.Attributes["exposure_source"] != "private IP" ||
		api.Attributes["discovered_via"] != "certificate SAN" {
		t.Fatalf("SAN under the apex should be probed: %+v\n%s", api, notes)
	}
	// A SAN outside every apex is reported and never contacted.
	if w.wasDialed("other.example.org") {
		t.Fatal("a name outside the apex was probed")
	}
	if !strings.Contains(notes, "other.example.org") || !strings.Contains(notes, "not under an apex") {
		t.Fatalf("want a not-owned note:\n%s", notes)
	}
	// A SAN under the apex that does not resolve is noted, not probed.
	if w.wasDialed("gone.example.test") || !strings.Contains(notes, "[dns gone.example.test] does not resolve") {
		t.Fatalf("unresolved name:\n%s", notes)
	}
	var found []string
	for _, tg := range res.Targets {
		found = append(found, tg.Host+"|"+tg.Source+"|"+string(tg.Exposure))
	}
	if got := strings.Join(found, " "); got != "api.example.test|certificate SAN|internal gone.example.test|certificate SAN|unknown" {
		t.Fatalf("discovered targets: %q", got)
	}
	// SSH on the apex was tried (refused here) and noted; no IKE, no CT.
	if !strings.Contains(notes, "[ssh example.test:22]") {
		t.Fatalf("want an SSH note:\n%s", notes)
	}
	ids := map[string]bool{}
	for _, a := range res.Assets {
		if ids[a.ID] {
			t.Fatalf("duplicate asset %s %s", a.Location, a.Algorithm)
		}
		ids[a.ID] = true
	}
}

func TestConnectorTargetsAreOwned(t *testing.T) {
	w := newWorld(t, "lb.example.org")
	w.ips["shop.example.org"] = "203.0.113.20"
	w.cnames["shop.example.org"] = "d1234.cloudfront.net."
	c := w.connector(nil)
	var ikeCalls []string
	c.ikeScan = func(_ context.Context, host, port string, _ ike.Options) ([]asset.CryptoAsset, []asset.Note, error) {
		ikeCalls = append(ikeCalls, host+":"+port)
		a := asset.CryptoAsset{Source: asset.SourceExternal, Location: "ike://" + host + ":" + port, Usage: asset.UsageKeyExchange, Algorithm: "DH-2048"}
		a.Finalize()
		return []asset.CryptoAsset{a}, nil, nil
	}
	c.SetTargets([]connector.Target{
		{Host: "198.51.100.7", SNI: "lb.example.org", Probe: "tls", Exposure: asset.ExposureInternet, Source: "load balancer EXTERNAL"},
		{Host: "shop.example.org", Probe: "tls", Source: "cloud dns zone example.org"},
		{Host: "198.51.100.9", Probe: "ike", Exposure: asset.ExposureInternet, Source: "vpn gateway gw-1"},
		{Host: "x.example.org", Probe: "telnet", Source: "test"},
	})
	res, _ := c.Collect(context.Background())
	notes := notesText(res.Notes)

	lb := at(res.Assets, "198.51.100.7:443", "endpoint-summary")
	if lb == nil || lb.Attributes["sni"] != "lb.example.org" || lb.Attributes["exposure_source"] != "load balancer EXTERNAL" || lb.Exposure != asset.ExposureInternet {
		t.Fatalf("load balancer target: %+v\n%s", lb, notes)
	}
	shop := at(res.Assets, "shop.example.org:443", "endpoint-summary")
	if shop == nil || shop.Product != "Amazon CloudFront" || shop.Attributes["third_party_hosted"] != "true" ||
		shop.Attributes["cname"] != "d1234.cloudfront.net" || !strings.Contains(shop.Attributes["upgrade_blocked"], "Amazon CloudFront") ||
		shop.Attributes["exposure_source"] != "public DNS A record" {
		t.Fatalf("third-party hosted target: %+v\n%s", shop, notes)
	}
	if w.wasDialed("d1234.cloudfront.net") {
		t.Fatal("the CNAME target itself must not be probed")
	}
	// IKE is off by default: noted, not probed.
	if len(ikeCalls) != 0 || !strings.Contains(notes, "IKE probing is off") || !strings.Contains(notes, "198.51.100.9") {
		t.Fatalf("ike calls %v\n%s", ikeCalls, notes)
	}
	if !strings.Contains(notes, `unknown probe "telnet"`) {
		t.Fatalf("unknown probe should be noted:\n%s", notes)
	}

	// With probe_ike on, the same target is probed and annotated.
	c2 := w.connector(map[string]string{KeyProbeIKE: "true", KeyHosts: "ike://203.0.113.50:4500"})
	c2.ikeScan = c.ikeScan
	ikeCalls = nil
	c2.SetTargets([]connector.Target{{Host: "198.51.100.9", Probe: "ike", Exposure: asset.ExposureInternet, Source: "vpn gateway gw-1"}})
	res, _ = c2.Collect(context.Background())
	if strings.Join(ikeCalls, " ") != "203.0.113.50:4500 198.51.100.9:500" {
		t.Fatalf("ike calls: %v", ikeCalls)
	}
	gw := at(res.Assets, "ike://198.51.100.9:500", "")
	if gw == nil || gw.Exposure != asset.ExposureInternet || gw.Attributes["exposure_source"] != "vpn gateway gw-1" {
		t.Fatalf("ike asset: %+v", gw)
	}
	if listed := at(res.Assets, "ike://203.0.113.50:4500", ""); listed == nil || listed.Attributes["exposure_source"] != "public IP" {
		t.Fatalf("listed ike host: %+v", listed)
	}
}

func TestCTIsOptIn(t *testing.T) {
	var hits atomic.Int32
	ct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `[{"common_name":"old.example.test","name_value":"old.example.test\n*.example.test\nevil.example.org"}]`)
	}))
	defer ct.Close()
	w := newWorld(t, "example.test")
	w.ips["example.test"] = "203.0.113.1"
	w.ips["old.example.test"] = "203.0.113.2"

	off := w.connector(map[string]string{KeyApexes: "example.test"})
	off.ct = &discover.CT{BaseURL: ct.URL}
	res, _ := off.Collect(context.Background())
	if hits.Load() != 0 || at(res.Assets, "old.example.test:443", "endpoint-summary") != nil {
		t.Fatal("Certificate Transparency must not be queried unless ct_lookup is on")
	}
	if probs := off.Check(context.Background()); len(probs) != 0 {
		t.Fatalf("a resolving apex with CT off is ready: %+v", probs)
	}

	on := w.connector(map[string]string{KeyApexes: "example.test", KeyCTLookup: "true"})
	on.ct = &discover.CT{BaseURL: ct.URL}
	res, _ = on.Collect(context.Background())
	if hits.Load() != 1 {
		t.Fatalf("want one crt.sh request, got %d", hits.Load())
	}
	old := at(res.Assets, "old.example.test:443", "endpoint-summary")
	if old == nil || old.Attributes["discovered_via"] != "crt.sh" {
		t.Fatalf("CT name should be probed: %+v\n%s", old, notesText(res.Notes))
	}
	if w.wasDialed("evil.example.org") {
		t.Fatal("a CT name outside the apex was probed")
	}
	if !strings.Contains(notesText(res.Notes), "crt.sh, a third party") {
		t.Fatalf("the scan notes should say crt.sh was asked:\n%s", notesText(res.Notes))
	}
	probs := on.Check(context.Background())
	if len(probs) != 1 || !strings.Contains(probs[0].Detail, "crt.sh") || !strings.HasPrefix(probs[0].Detail, "Warning") {
		t.Fatalf("Check should warn about CT: %+v", probs)
	}
}

func TestCIDRExpansionProbesOnlyOpenHosts(t *testing.T) {
	w := newWorld(t, "example.test")
	c := w.connector(map[string]string{KeyCIDRs: "192.0.2.0/29"})
	var checked atomic.Int32
	c.portOpen = func(_ context.Context, addr string) bool {
		checked.Add(1)
		return addr == "192.0.2.3:443"
	}
	res, _ := c.Collect(context.Background())
	if checked.Load() != 12 { // 6 usable addresses, ports 443 and 22
		t.Fatalf("port checks: %d", checked.Load())
	}
	s := at(res.Assets, "192.0.2.3:443", "endpoint-summary")
	if s == nil || s.Attributes["discovered_via"] != "CIDR 192.0.2.0/29" || s.Attributes["exposure_source"] != "public IP" {
		t.Fatalf("CIDR host: %+v\n%s", s, notesText(res.Notes))
	}
	if w.wasDialed("192.0.2.4") {
		t.Fatal("a silent address was probed")
	}
	if !strings.Contains(notesText(res.Notes), "1 of 6 addresses") || len(res.Targets) != 1 {
		t.Fatalf("notes/targets: %s %+v", notesText(res.Notes), res.Targets)
	}
}

func TestCheckReportsUnresolvableApex(t *testing.T) {
	w := newWorld(t, "example.test")
	w.ips["www.example.org"] = "203.0.113.3"
	c := w.connector(map[string]string{KeyApexes: "example.test, example.org"})
	probs := c.Check(context.Background())
	if len(probs) != 1 || !strings.Contains(probs[0].Detail, "example.test does not resolve") || probs[0].Fix == "" {
		t.Fatalf("problems: %+v", probs)
	}
	empty := w.connector(nil)
	if probs := empty.Check(context.Background()); len(probs) != 1 || !strings.Contains(probs[0].Detail, "No apex domain") {
		t.Fatalf("empty config: %+v", probs)
	}
	if len(w.dialed) != 0 {
		t.Fatal("Check must not probe")
	}
}
