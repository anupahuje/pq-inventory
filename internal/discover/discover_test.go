package discover

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

func TestOwned(t *testing.T) {
	apexes := []string{"example.com", " Example.TEST. "}
	yes := []string{"example.com", "www.example.com", "a.b.example.com", "API.Example.Com.", "*.example.com", "x.example.test"}
	no := []string{"notexample.com", "example.com.evil.test", "example.org", "", "com", "192.0.2.1", "exa mple.com", "example.com/path", "evil.test#.example.com"}
	for _, h := range yes {
		if !Owned(h, apexes) {
			t.Errorf("%q should be owned", h)
		}
	}
	for _, h := range no {
		if Owned(h, apexes) {
			t.Errorf("%q should not be owned", h)
		}
	}
	if Owned("www.example.com", []string{"com"}) || Owned("www.example.com", nil) {
		t.Error("a public suffix or no apex owns nothing")
	}
}

func TestSANs(t *testing.T) {
	assets := []asset.CryptoAsset{
		{Usage: asset.UsageCertificate, Attributes: map[string]string{"chain_position": "leaf", "sans": "www.example.com,*.api.example.com,WWW.example.com,other.example.org"}},
		{Usage: asset.UsageCertificate, Attributes: map[string]string{"chain_position": "intermediate", "sans": "ca.example.net"}},
		{Usage: asset.UsageKeyExchange, Attributes: map[string]string{"sans": "kx.example.net"}},
	}
	got := strings.Join(SANs(assets), " ")
	if got != "api.example.com other.example.org www.example.com" {
		t.Fatalf("got %q", got)
	}
}

func TestCTLookup(t *testing.T) {
	var hits atomic.Int32
	var gotQuery, gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotQuery, gotUA = r.URL.RawQuery, r.Header.Get("User-Agent")
		fmt.Fprint(w, `[
		 {"issuer_ca_id":1,"common_name":"example.com","name_value":"example.com\n*.example.com\nwww.example.com"},
		 {"common_name":"WWW.example.com","name_value":"www.example.com\napi.example.com"},
		 {"common_name":"other.example.org","name_value":"other.example.org\nnotexample.com\nuser@example.com"},
		 {"common_name":"deep.a.example.com","name_value":"deep.a.example.com"}]`)
	}))
	defer srv.Close()
	now := time.Unix(1_800_000_000, 0)
	c := &CT{BaseURL: srv.URL, Now: func() time.Time { return now }}
	names, truncated, err := c.Lookup(context.Background(), "Example.com")
	if err != nil || truncated {
		t.Fatal(err, truncated)
	}
	if got := strings.Join(names, " "); got != "example.com api.example.com www.example.com deep.a.example.com" {
		t.Fatalf("names: %q", got)
	}
	if gotQuery != "output=json&q=%25.example.com" || gotUA != "pq-inventory" {
		t.Fatalf("query %q user-agent %q", gotQuery, gotUA)
	}
	// Cached for 24 hours, then fetched again.
	c.Lookup(context.Background(), "example.com")
	now = now.Add(23 * time.Hour)
	c.Lookup(context.Background(), "example.com")
	if hits.Load() != 1 {
		t.Fatalf("want 1 request within the cache window, got %d", hits.Load())
	}
	now = now.Add(2 * time.Hour)
	c.Lookup(context.Background(), "example.com")
	if hits.Load() != 2 {
		t.Fatalf("want a refetch after 24h, got %d requests", hits.Load())
	}
	// The cap keeps the names nearest the apex.
	c2 := &CT{BaseURL: srv.URL, MaxNames: 2}
	names, truncated, _ = c2.Lookup(context.Background(), "example.com")
	if !truncated || strings.Join(names, " ") != "example.com api.example.com" {
		t.Fatalf("cap: %v %v", names, truncated)
	}
	if _, _, err := c.Lookup(context.Background(), "com"); err == nil {
		t.Fatal("a bare TLD is not an apex")
	}
}

func TestCTErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "html") {
			fmt.Fprint(w, "<html>busy</html>")
			return
		}
		http.Error(w, "busy", http.StatusBadGateway)
	}))
	defer srv.Close()
	c := &CT{BaseURL: srv.URL}
	if _, _, err := c.Lookup(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("want HTTP 502 error, got %v", err)
	}
	if _, _, err := c.Lookup(context.Background(), "html.example.com"); err == nil {
		t.Fatal("non-JSON should be an error")
	}
}

func TestExpandCIDR(t *testing.T) {
	cases := []struct {
		in    string
		n     int
		first string
		last  string
	}{
		{"192.0.2.0/30", 2, "192.0.2.1", "192.0.2.2"},
		{"192.0.2.7/31", 2, "192.0.2.6", "192.0.2.7"},
		{"192.0.2.9/32", 1, "192.0.2.9", "192.0.2.9"},
		{"192.0.2.9", 1, "192.0.2.9", "192.0.2.9"},
		{"198.51.100.0/24", 254, "198.51.100.1", "198.51.100.254"},
		{"10.0.0.0/22", 1022, "10.0.0.1", "10.0.3.254"},
		{"2001:db8::/126", 4, "2001:db8::", "2001:db8::3"},
	}
	for _, c := range cases {
		got, err := ExpandCIDR(c.in, 0)
		if err != nil || len(got) != c.n || got[0].String() != c.first || got[len(got)-1].String() != c.last {
			t.Errorf("%s: %d hosts %v..%v err %v", c.in, len(got), got[:1], got[max(0, len(got)-1):], err)
		}
	}
	for _, bad := range []string{"10.0.0.0/21", "10.0.0.0/8", "0.0.0.0/0", "2001:db8::/64", "::/0", "nonsense", "10.0.0.0/33"} {
		if _, err := ExpandCIDR(bad, 0); err == nil {
			t.Errorf("%s should be refused", bad)
		}
	}
	if _, err := ExpandCIDR("10.0.0.0/22", 256); err == nil || !strings.Contains(err.Error(), "/24") {
		t.Errorf("a custom cap applies and names the largest prefix: %v", err)
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(100) // 10ms apart
	start := time.Now()
	for i := 0; i < 6; i++ {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 45*time.Millisecond {
		t.Fatalf("6 events at 100/s should take about 50ms, took %v", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	slow := NewLimiter(1)
	_ = slow.Wait(context.Background())
	if err := slow.Wait(ctx); err == nil {
		t.Fatal("a cancelled context should stop the wait")
	}
}

func TestResolve(t *testing.T) {
	ips := map[string][]string{
		"www.example.com":   {"203.0.113.10"},
		"int.example.com":   {"10.1.2.3", "fd00::1"},
		"mixed.example.com": {"10.1.2.3", "203.0.113.11"},
		"shop.example.com":  {"203.0.113.12"},
		"cgnat.example.com": {"100.64.1.1"},
	}
	cnames := map[string]string{
		"www.example.com":  "www.example.com.",
		"shop.example.com": "d111111abcdef8.cloudfront.net.",
		"int.example.com":  "lb.internal.example.com.",
	}
	r := &Resolver{
		LookupNetIP: func(_ context.Context, h string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, s := range ips[h] {
				out = append(out, netip.MustParseAddr(s))
			}
			if out == nil {
				return nil, errors.New("no such host")
			}
			return out, nil
		},
		LookupCNAME: func(_ context.Context, h string) (string, error) {
			if c, ok := cnames[h]; ok {
				return c, nil
			}
			return h + ".", nil
		},
	}
	ctx := context.Background()
	if x := r.Resolve(ctx, "www.example.com"); x.Exposure != asset.ExposureInternet || x.ExposureSource != SourcePublicDNS || x.CNAME != "" || x.ThirdParty() {
		t.Errorf("www: %+v", x)
	}
	if x := r.Resolve(ctx, "int.example.com"); x.Exposure != asset.ExposureInternal || x.ExposureSource != SourcePrivateIP || x.CNAME != "lb.internal.example.com" || x.ThirdParty() {
		t.Errorf("int: %+v", x)
	}
	if x := r.Resolve(ctx, "mixed.example.com"); x.Exposure != asset.ExposureInternet {
		t.Errorf("mixed: %+v", x)
	}
	if x := r.Resolve(ctx, "cgnat.example.com"); x.Exposure != asset.ExposureInternal {
		t.Errorf("cgnat: %+v", x)
	}
	if x := r.Resolve(ctx, "shop.example.com"); x.Vendor != "Amazon CloudFront" || !x.ThirdParty() || x.CNAME != "d111111abcdef8.cloudfront.net" {
		t.Errorf("shop: %+v", x)
	}
	if x := r.Resolve(ctx, "gone.example.com"); x.Err == nil || x.Exposure != asset.ExposureUnknown {
		t.Errorf("gone: %+v", x)
	}
	if x := r.Resolve(ctx, "10.0.0.5"); x.Exposure != asset.ExposureInternal || x.ExposureSource != SourcePrivateIP {
		t.Errorf("private literal: %+v", x)
	}
	if x := r.Resolve(ctx, "203.0.113.5"); x.Exposure != asset.ExposureInternet || x.ExposureSource != SourcePublicIP {
		t.Errorf("public literal: %+v", x)
	}
}

func TestSaaSVendor(t *testing.T) {
	for cname, want := range map[string]string{
		"cname.vercel-dns.com.":              "Vercel",
		"my-app.vercel.app":                  "Vercel",
		"sushi-1234.herokudns.com":           "Heroku",
		"myapp.azurewebsites.net":            "Azure App Service",
		"org.github.io":                      "GitHub Pages",
		"notgithub.io":                       "",
		"github.io.example.com":              "",
		"lb.example.com":                     "",
		"www.example.com.cdn.cloudflare.net": "Cloudflare",
	} {
		if got := SaaSVendor(cname); got != want {
			t.Errorf("%s: got %q want %q", cname, got, want)
		}
	}
}
