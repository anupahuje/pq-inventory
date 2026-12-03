package external

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

func samlMetadata(t *testing.T) string {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signing := base64.StdEncoding.EncodeToString(selfSigned(t, rk, &rk.PublicKey, "idp.example.test"))
	// Metadata often wraps the base64 across lines.
	signing = signing[:64] + "\n          " + signing[64:]
	enc := base64.StdEncoding.EncodeToString(selfSigned(t, ek, &ek.PublicKey, "idp.example.test"))
	return fmt.Sprintf(`<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
    xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" entityID="https://idp.example.test/saml">
  <ds:Signature><ds:SignedInfo>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
  </ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>
  <md:Extensions>
    <alg:SigningMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"/>
    <alg:SigningMethod Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1"/>
  </md:Extensions>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
          %s
    </ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`, signing, enc)
}

func TestSAMLMetadataProbe(t *testing.T) {
	md := samlMetadata(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("probe must only GET, got %s", r.Method)
		}
		if r.URL.Path != "/saml/metadata" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, md)
	}))
	defer srv.Close()
	s := New()
	u := srv.URL + "/saml/metadata"
	got, notes := s.RunProbes(context.Background(), []Probe{
		{Kind: ProbeSAML, URL: u, Exposure: asset.ExposureInternet, Attributes: map[string]string{"exposure_source": "test"}},
		{Kind: ProbeSAML, URL: srv.URL + "/missing"},
	})
	if len(notes) != 1 || notes[0].Probe != ProbeSAML || !strings.Contains(notes[0].Detail, "404") {
		t.Fatalf("want one note for the missing URL, got %+v", notes)
	}
	byUse := map[string]asset.CryptoAsset{}
	var sigs []asset.CryptoAsset
	for _, a := range got {
		if asset.SystemType(a) != asset.SystemIdentity || a.Attributes["saml_entity_id"] != "https://idp.example.test/saml" {
			t.Fatalf("every SAML asset is identity with the entity id: %+v", a)
		}
		if a.Attributes["exposure_source"] != "test" || a.Exposure != asset.ExposureInternet {
			t.Fatalf("probe attributes and exposure should be applied: %+v", a)
		}
		if a.Usage == asset.UsageCertificate {
			byUse[a.Attributes["use"]] = a
		} else {
			sigs = append(sigs, a)
		}
	}
	if c := byUse["signing"]; c.Algorithm != "RSA-2048" || c.Fingerprint == "" || c.Attributes["saml_role"] != "idp" || c.Attributes["not_after"] == "" {
		t.Fatalf("signing certificate: %+v", c)
	}
	if c := byUse["encryption"]; c.Algorithm != asset.ECDSAP256 {
		t.Fatalf("encryption certificate: %+v", c)
	}
	if len(sigs) != 2 {
		t.Fatalf("want 2 signature methods (HMAC is not public-key), got %+v", sigs)
	}
	algs := map[string]string{}
	for _, a := range sigs {
		algs[a.Algorithm] = a.Attributes["declared_in"]
	}
	// rsa-sha256 takes its size from the RSA signing certificate; there is
	// no ECDSA signing certificate to give ecdsa-sha384 a curve.
	if algs["RSA-2048"] != "metadata signature" || algs["ECDSA-unknown-curve"] != "SigningMethod extension" {
		t.Fatalf("signature methods: %v", algs)
	}
}

func TestSAMLRejectsOtherDocuments(t *testing.T) {
	for _, doc := range []string{"<html><body>login</body></html>", "not xml", ""} {
		if _, err := SAMLAssets("https://example.test/m", []byte(doc), asset.ExposureUnknown); err == nil {
			t.Fatalf("%q should not parse as SAML metadata", doc)
		}
	}
	got, err := SAMLAssets("https://example.test/m", []byte(`<EntitiesDescriptor><EntityDescriptor entityID="a"><SPSSODescriptor><KeyDescriptor><KeyInfo><X509Data><X509Certificate>!!notbase64</X509Certificate></X509Data></KeyInfo></KeyDescriptor></SPSSODescriptor></EntityDescriptor></EntitiesDescriptor>`), asset.ExposureUnknown)
	if err != nil || len(got) != 0 {
		t.Fatalf("a bad certificate is skipped, not fatal: %v %v", got, err)
	}
}

func TestOIDCIDTokenAlgsBecomeAssets(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	n := base64.RawURLEncoding.EncodeToString(rk.N.Bytes())
	var base string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q,"id_token_signing_alg_values_supported":["RS256","ES256","HS256","none","RS256"]}`, base, base+"/keys")
		case "/keys":
			fmt.Fprintf(w, `{"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":%q,"e":"AQAB"}]}`, n)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	base = srv.URL
	s := New()
	s.HTTP = srv.Client()
	got, notes := s.RunProbes(context.Background(), []Probe{{Kind: ProbeJWKS, URL: base + "/.well-known/openid-configuration"}})
	if len(notes) != 0 {
		t.Fatalf("notes: %+v", notes)
	}
	algs := map[string]asset.CryptoAsset{}
	keys := 0
	for _, a := range got {
		if a.Attributes["role"] == "id-token-signing-alg" {
			algs[a.Attributes["jwt_alg"]] = a
		} else {
			keys++
		}
		if a.Product != "Token issuer "+base {
			t.Fatalf("product: %q", a.Product)
		}
	}
	if keys != 1 || len(algs) != 2 {
		t.Fatalf("want 1 key and 2 algorithm assets (no HS256, no none, no duplicate), got %d and %v", keys, algs)
	}
	rs := algs["RS256"]
	if rs.Algorithm != "RSA-2048" || rs.Usage != asset.UsageTokenSigning || asset.SystemType(rs) != asset.SystemIdentity ||
		rs.Attributes["key_published"] != "true" {
		t.Fatalf("RS256: %+v", rs)
	}
	es := algs["ES256"]
	if es.Algorithm != asset.ECDSAP256 || es.Attributes["key_published"] != "false" || es.Confidence != asset.ConfidenceLow {
		t.Fatalf("ES256: %+v", es)
	}
	// An explicit JWKS URL works without discovery.
	got, notes = s.RunProbes(context.Background(), []Probe{{Kind: ProbeJWKS, URL: base + "/keys"}})
	if len(got) != 1 || len(notes) != 0 || got[0].Algorithm != "RSA-2048" {
		t.Fatalf("explicit JWKS: %+v %+v", got, notes)
	}
}

func TestProbeWithSNIAndDialHook(t *testing.T) {
	h, p := tlsServer(t, nil, 0)
	s := New()
	s.Timeout = 3 * time.Second
	s.HTTP = nil
	var mu sync.Mutex
	var dialed []string
	s.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, network, net.JoinHostPort(h, p))
	}
	got, notes := s.RunProbes(context.Background(), []Probe{
		{Kind: ProbeTLS, Host: "192.0.2.10", SNI: "www.example.test", Exposure: asset.ExposureInternet,
			Attributes: map[string]string{"exposure_source": "load balancer EXTERNAL"}, Product: "Example CDN"},
	})
	if len(notes) != 0 {
		t.Fatalf("notes: %+v", notes)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(dialed) == 0 || dialed[0] != "192.0.2.10:443" {
		t.Fatalf("dialed %v", dialed)
	}
	sum := find(got, asset.UsageProtocol, "endpoint-summary")
	if sum == nil || sum.Location != "192.0.2.10:443" || sum.Attributes["sni"] != "www.example.test" ||
		sum.Attributes["exposure_source"] != "load balancer EXTERNAL" || sum.Product != "Example CDN" || sum.Exposure != asset.ExposureInternet {
		t.Fatalf("summary: %+v", sum)
	}
}

func TestManagedTLS(t *testing.T) {
	cases := map[[2]string]string{
		{"svc-abc123-ue.a.run.app", "Google Frontend"}: "Google Cloud Run",
		{"example.test", "Vercel"}:                     "Vercel",
		{"site.netlify.app", ""}:                       "Netlify",
		{"example.test", "nginx/1.27.0"}:               "",
		{"run.app.example.test", "Google Frontend"}:    "",
	}
	for in, want := range cases {
		if got := ManagedTLS(in[0], in[1]); got != want {
			t.Errorf("ManagedTLS(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}
