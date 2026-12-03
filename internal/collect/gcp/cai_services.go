package gcp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
)

var (
	rsaBitsRe = regexp.MustCompile(`(1024|2048|3072|4096|8192)`)
	mlDSARe   = regexp.MustCompile(`ML_?DSA_?(44|65|87)`)
)

// signAlgorithm names a Google signature algorithm enum by its parts. It
// covers CA Service SignHashAlgorithm (RSA_PSS_2048_SHA256, EC_P384_SHA384),
// Binary Authorization SignatureAlgorithm (RSA_SIGN_PKCS1_4096_SHA512,
// ECDSA_P256_SHA256, EC_SIGN_P521_SHA512) and Cloud KMS names.
func signAlgorithm(raw string) (string, int) {
	if n, bits, skip, known := MapKMSAlgorithm(raw); known && !skip {
		return n, bits
	}
	u := strings.ToUpper(raw)
	if m := mlDSARe.FindStringSubmatch(u); m != nil {
		return "ML-DSA-" + m[1], 0
	}
	switch {
	case strings.Contains(u, "SLH_DSA"):
		return "SLH-DSA", 0
	case strings.Contains(u, "RSA"):
		if m := rsaBitsRe.FindString(u); m != "" {
			var bits int
			fmt.Sscan(m, &bits)
			return asset.RSA(bits), bits
		}
		return "RSA", 0
	case strings.Contains(u, "P256"):
		return asset.ECDSAP256, 256
	case strings.Contains(u, "P384"):
		return asset.ECDSAP384, 384
	case strings.Contains(u, "P521"):
		return asset.ECDSAP521, 521
	case strings.Contains(u, "ED25519"):
		return asset.Ed25519, 256
	}
	return "unknown", 0
}

func (s *caiScan) caiPrivateCA() {
	// KMS key version algorithms, for CAs whose key is a customer KMS key.
	kmsAlg := map[string]string{}
	for _, a := range s.byType[typeKMSVersion] {
		var v kmsVersion
		if a.decode(&v) {
			kmsAlg[a.rel()] = v.Algorithm
		}
	}
	for _, a := range s.byType[typeCA] {
		var ca struct {
			Type    string `json:"type"`
			Tier    string `json:"tier"`
			State   string `json:"state"`
			KeySpec struct {
				CloudKMSKeyVersion string `json:"cloudKmsKeyVersion"`
				Algorithm          string `json:"algorithm"`
			} `json:"keySpec"`
			PEMCACertificates []string          `json:"pemCaCertificates"`
			Lifetime          string            `json:"lifetime"`
			Labels            map[string]string `json:"labels"`
		}
		if !a.decode(&ca) {
			continue
		}
		attrs := map[string]string{"system_type": asset.SystemPKI, "ca_type": ca.Type, "tier": ca.Tier, "state": ca.State, "chain_position": "ca"}
		raw := ca.KeySpec.Algorithm
		if raw == "" && ca.KeySpec.CloudKMSKeyVersion != "" {
			attrs["kms_key_version"] = ca.KeySpec.CloudKMSKeyVersion
			raw = kmsAlg[linkKey(ca.KeySpec.CloudKMSKeyVersion)]
		}
		alg, bits, conf := "unknown", 0, asset.ConfidenceMedium
		observed := "CA Service certificate authority; key algorithm not in the inventory"
		if raw != "" {
			alg, bits = signAlgorithm(raw)
			conf = asset.ConfidenceHigh
			attrs["key_spec"] = raw
			observed = fmt.Sprintf("CA Service %s certificate authority (%s) signs with %s", strings.ToLower(ca.Type), ca.State, raw)
		}
		out := asset.CryptoAsset{Usage: asset.UsageCertificate, Algorithm: alg, KeyBits: bits, Exposure: asset.ExposureInternal,
			Confidence: conf, Product: "Google Cloud Certificate Authority Service", Evidence: asset.Evidence{Observed: observed}, Attributes: attrs}
		if len(ca.PEMCACertificates) > 0 {
			if leaf, _, err := leafCertificate(ca.PEMCACertificates[0]); err == nil {
				out.Fingerprint = asset.Fingerprint(leaf.RawSubjectPublicKeyInfo)
				attrs["subject"] = leaf.Subject.String()
				attrs["not_after"] = leaf.NotAfter.UTC().Format("2006-01-02")
				attrs["signature_algorithm"] = leaf.SignatureAlgorithm.String()
				if alg == "unknown" {
					out.Algorithm, out.KeyBits = asset.FromPublicKey(leaf.PublicKey)
					out.Confidence = asset.ConfidenceHigh
					out.Evidence.Observed = "CA Service certificate authority certificate " + attrs["subject"]
				}
			}
		}
		for k, v := range attrs {
			if v == "" {
				delete(attrs, k)
			}
		}
		out.AddTag(asset.TagWidelyDependedOn, "inferred: private CA you run")
		s.add(a, out, ca.Labels, "CA Service signs through the IAM-protected Google API; the CA key is not on a network endpoint")
	}
}

func (s *caiScan) caiAttestors() {
	for _, a := range s.byType[typeAttestor] {
		var at struct {
			Name string `json:"name"`
			Note struct {
				NoteReference string `json:"noteReference"`
				PublicKeys    []struct {
					ID   string `json:"id"`
					PKIX *struct {
						PublicKeyPEM       string `json:"publicKeyPem"`
						SignatureAlgorithm string `json:"signatureAlgorithm"`
					} `json:"pkixPublicKey"`
					PGP string `json:"asciiArmoredPgpPublicKey"`
				} `json:"publicKeys"`
			} `json:"userOwnedGrafeasNote"`
		}
		if !a.decode(&at) {
			continue
		}
		for i, k := range at.Note.PublicKeys {
			attrs := map[string]string{"system_type": asset.SystemCodeSigning, "attestor": path.Base(a.rel()), "key_id": k.ID, "purpose": "container-image-attestation"}
			alg, bits, conf := "unknown", 0, asset.ConfidenceLow
			observed := "Binary Authorization attestor OpenPGP key; algorithm not parsed"
			if k.PKIX != nil {
				attrs["signature_algorithm"] = k.PKIX.SignatureAlgorithm
				attrs["key_format"] = "pkix"
				alg, bits = signAlgorithm(k.PKIX.SignatureAlgorithm)
				conf = asset.ConfidenceHigh
				observed = "Binary Authorization attestor verifies image attestations with " + k.PKIX.SignatureAlgorithm
			} else {
				attrs["key_format"] = "openpgp"
				attrs["algorithm_note"] = "OpenPGP attestor key: Cloud Asset Inventory gives the armored public key, which pq-inventory does not parse here"
			}
			s.add(a, asset.CryptoAsset{
				Location: fmt.Sprintf("%s#key-%d", a.rel(), i+1),
				Usage:    asset.UsageCodeSigning, Algorithm: alg, KeyBits: bits, Exposure: asset.ExposureInternal, Confidence: conf,
				Product: "Google Cloud Binary Authorization", Evidence: asset.Evidence{Observed: observed}, Attributes: attrs,
			}, nil, "attestor keys verify signatures inside the deploy pipeline; nothing is served on a network endpoint")
		}
	}
}

// jwksAlgorithm names the first key of an uploaded JWKS (public keys only).
func jwksAlgorithm(doc string) (string, int) {
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Alg string `json:"alg"`
			N   string `json:"n"`
		} `json:"keys"`
	}
	if json.Unmarshal([]byte(doc), &set) != nil || len(set.Keys) == 0 {
		return "", 0
	}
	k := set.Keys[0]
	bits := 0
	if n, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.N, "=")); err == nil && len(n) > 0 {
		bits = new(big.Int).SetBytes(n).BitLen()
	}
	return asset.FromJWK(k.Kty, k.Crv, k.Alg, bits), bits
}

func (s *caiScan) caiWorkloadIdentity() {
	for _, a := range s.byType[typeWIFProvider] {
		var p struct {
			State    string `json:"state"`
			Disabled bool   `json:"disabled"`
			OIDC     *struct {
				IssuerURI string `json:"issuerUri"`
				JWKSJSON  string `json:"jwksJson"`
			} `json:"oidc"`
			AWS *struct {
				AccountID string `json:"accountId"`
			} `json:"aws"`
			SAML *struct{} `json:"saml"`
			X509 *struct{} `json:"x509"`
		}
		if !a.decode(&p) {
			continue
		}
		attrs := map[string]string{"system_type": asset.SystemIdentity, "state": p.State}
		if p.Disabled {
			attrs["disabled"] = "true"
		}
		alg, bits, conf := "unknown", 0, asset.ConfidenceLow
		observed := ""
		switch {
		case p.OIDC != nil:
			attrs["provider_type"], attrs["issuer"] = "oidc", p.OIDC.IssuerURI
			observed = "workload identity federation trusts OIDC tokens from " + p.OIDC.IssuerURI
			if n, b := jwksAlgorithm(p.OIDC.JWKSJSON); n != "" {
				alg, bits, conf = n, b, asset.ConfidenceHigh
				attrs["jwks"] = "uploaded to the provider"
			} else {
				attrs["algorithm_note"] = "the issuer's signing keys are not in the provider configuration; they are published at the issuer's JWKS URL (" +
					strings.TrimSuffix(p.OIDC.IssuerURI, "/") + "/.well-known/openid-configuration)"
			}
		case p.AWS != nil:
			attrs["provider_type"], attrs["aws_account"] = "aws", p.AWS.AccountID
			observed = "workload identity federation trusts AWS account " + p.AWS.AccountID
			attrs["algorithm_note"] = "AWS providers verify an AWS SigV4-signed GetCallerIdentity request (HMAC), exchanged over TLS to sts.amazonaws.com; no public key is configured"
		case p.SAML != nil:
			attrs["provider_type"] = "saml"
			observed = "workload identity federation trusts a SAML identity provider"
			attrs["algorithm_note"] = "the SAML signing certificate is inside the IdP metadata, which pq-inventory does not read from Cloud Asset Inventory"
		case p.X509 != nil:
			attrs["provider_type"] = "x509"
			observed = "workload identity federation trusts X.509 client certificates"
			attrs["algorithm_note"] = "trust anchors are in the provider's trust store, not read here"
		default:
			attrs["provider_type"] = "unknown"
			observed = "workload identity federation provider"
		}
		s.add(a, asset.CryptoAsset{
			Usage: asset.UsageTokenSigning, Algorithm: alg, KeyBits: bits, Exposure: asset.ExposureInternet, Confidence: conf,
			Product: "Google Cloud Workload Identity Federation", Evidence: asset.Evidence{Observed: observed}, Attributes: attrs,
		}, nil, "federation accepts tokens issued outside Google Cloud at the public sts.googleapis.com endpoint")
	}
}

func (s *caiScan) caiSQL() {
	for _, a := range s.byType[typeSQL] {
		var in struct {
			Name            string `json:"name"`
			DatabaseVersion string `json:"databaseVersion"`
			ServerCACert    struct {
				Cert string `json:"cert"`
			} `json:"serverCaCert"`
			IPAddresses []struct {
				Type      string `json:"type"`
				IPAddress string `json:"ipAddress"`
			} `json:"ipAddresses"`
			Settings struct {
				IPConfiguration struct {
					IPv4Enabled        bool   `json:"ipv4Enabled"`
					RequireSSL         bool   `json:"requireSsl"`
					SSLMode            string `json:"sslMode"`
					ServerCAMode       string `json:"serverCaMode"`
					AuthorizedNetworks []struct {
						Value string `json:"value"`
					} `json:"authorizedNetworks"`
				} `json:"ipConfiguration"`
				UserLabels map[string]string `json:"userLabels"`
			} `json:"settings"`
			// rootPassword and other credentials on the resource have no
			// field here and are dropped on decode.
		}
		if !a.decode(&in) {
			continue
		}
		ipc := in.Settings.IPConfiguration
		public := ""
		for _, ip := range in.IPAddresses {
			if ip.Type == "PRIMARY" {
				public = ip.IPAddress
			}
		}
		exp, why := asset.ExposureInternal, "private IP only"
		if ipc.IPv4Enabled || public != "" {
			open := false
			for _, n := range ipc.AuthorizedNetworks {
				if n.Value == "0.0.0.0/0" {
					open = true
				}
			}
			switch {
			case open:
				exp, why = asset.ExposureInternet, "public IP "+public+" with authorized network 0.0.0.0/0"
			case len(ipc.AuthorizedNetworks) > 0:
				exp, why = asset.ExposureInternet, fmt.Sprintf("public IP %s, reachable from %d authorized networks", public, len(ipc.AuthorizedNetworks))
			default:
				why = "public IP " + public + " but no authorized networks: reachable only through the Cloud SQL Auth Proxy or connectors"
			}
		}
		mode := ipc.SSLMode
		if mode == "" {
			mode = map[bool]string{true: "requireSsl", false: "not set (unencrypted connections allowed)"}[ipc.RequireSSL]
		}
		engine, _, _ := strings.Cut(in.DatabaseVersion, "_")
		names := map[string]string{"POSTGRES": "PostgreSQL", "MYSQL": "MySQL", "SQLSERVER": "SQL Server"}
		product := "Google Cloud SQL"
		if n := names[engine]; n != "" {
			product += " for " + n
		}
		attrs := map[string]string{"system_type": asset.SystemTLS, "product_version": in.DatabaseVersion, "ssl_mode": mode,
			"server_ca_mode": ipc.ServerCAMode, "purpose": "database-server-ca"}
		if attrs["server_ca_mode"] == "" {
			delete(attrs, "server_ca_mode")
		}
		ca, err := certAsset(a.rel(), in.ServerCACert.Cert, exp, attrs)
		if err != nil {
			ca = asset.CryptoAsset{Usage: asset.UsageCertificate, Algorithm: "unknown", Exposure: exp, Confidence: asset.ConfidenceLow, Attributes: attrs,
				Evidence: asset.Evidence{Observed: "Cloud SQL instance " + in.Name + " (" + in.DatabaseVersion + "); server CA certificate not in the inventory"}}
		} else {
			attrs["chain_position"] = "ca"
			ca.Evidence.Observed = "Cloud SQL instance " + in.Name + " (" + in.DatabaseVersion + ") server CA " + ca.Evidence.Observed
		}
		ca.Product = product
		s.add(a, ca, in.Settings.UserLabels, why)
	}
}

func (s *caiScan) caiGKE() {
	for _, a := range s.byType[typeGKE] {
		var c struct {
			Name                 string `json:"name"`
			CurrentMasterVersion string `json:"currentMasterVersion"`
			Endpoint             string `json:"endpoint"`
			PrivateClusterConfig struct {
				EnablePrivateEndpoint bool   `json:"enablePrivateEndpoint"`
				PublicEndpoint        string `json:"publicEndpoint"`
			} `json:"privateClusterConfig"`
			ControlPlaneEndpointsConfig struct {
				IPEndpointsConfig *struct {
					EnablePublicEndpoint *bool `json:"enablePublicEndpoint"`
				} `json:"ipEndpointsConfig"`
			} `json:"controlPlaneEndpointsConfig"`
			MasterAuthorizedNetworksConfig struct {
				Enabled bool `json:"enabled"`
			} `json:"masterAuthorizedNetworksConfig"`
			// Only the public cluster CA certificate is decoded. masterAuth
			// clientKey, clientCertificate and password have no field here.
			MasterAuth struct {
				ClusterCACertificate string `json:"clusterCaCertificate"`
			} `json:"masterAuth"`
			ResourceLabels map[string]string `json:"resourceLabels"`
		}
		if !a.decode(&c) {
			continue
		}
		private := c.PrivateClusterConfig.EnablePrivateEndpoint || privateIP(c.Endpoint)
		if ip := c.ControlPlaneEndpointsConfig.IPEndpointsConfig; ip != nil && ip.EnablePublicEndpoint != nil {
			private = !*ip.EnablePublicEndpoint
		}
		exp, why := asset.ExposureInternet, "control plane has public endpoint "+c.Endpoint
		switch {
		case private:
			exp, why = asset.ExposureInternal, "control plane public endpoint is disabled"
		case c.MasterAuthorizedNetworksConfig.Enabled:
			why += ", limited to authorized networks"
		default:
			why += ", open to any address"
		}
		attrs := map[string]string{"system_type": asset.SystemTLS, "product_version": c.CurrentMasterVersion, "purpose": "kubernetes-cluster-ca", "endpoint_ip": c.Endpoint}
		pemText := ""
		if b, err := base64.StdEncoding.DecodeString(c.MasterAuth.ClusterCACertificate); err == nil {
			pemText = string(b)
		}
		ca, err := certAsset(a.rel(), pemText, exp, attrs)
		if err != nil {
			ca = asset.CryptoAsset{Usage: asset.UsageCertificate, Algorithm: "unknown", Exposure: exp, Confidence: asset.ConfidenceLow, Attributes: attrs,
				Evidence: asset.Evidence{Observed: "GKE cluster " + c.Name + " control plane; cluster CA certificate not in the inventory"}}
		} else {
			attrs["chain_position"] = "ca"
			ca.Evidence.Observed = "GKE cluster " + c.Name + " (" + c.CurrentMasterVersion + ") cluster CA " + ca.Evidence.Observed
		}
		ca.Product = "Google Kubernetes Engine"
		s.add(a, ca, c.ResourceLabels, why)
		if exp == asset.ExposureInternet && net.ParseIP(c.Endpoint) != nil {
			s.target(connector.Target{Host: c.Endpoint, Port: "443", Probe: "tls", Exposure: exp, Source: "gke cluster " + c.Name})
		}
	}
}

func (s *caiScan) caiRun() {
	services, mappings := 0, 0
	for _, a := range s.byType[typeRunService] {
		// Cloud Asset Inventory may carry the v1 (Knative) or v2 shape.
		var svc struct {
			Metadata struct {
				Name        string            `json:"name"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Status struct {
				URL string `json:"url"`
			} `json:"status"`
			URI     string `json:"uri"`
			Ingress string `json:"ingress"`
		}
		if !a.decode(&svc) {
			continue
		}
		raw := svc.Status.URL
		if raw == "" {
			raw = svc.URI
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		ingress := svc.Metadata.Annotations["run.googleapis.com/ingress"]
		if ingress == "" {
			ingress = svc.Ingress
		}
		exp := asset.ExposureInternet
		if strings.Contains(strings.ToLower(ingress), "internal") {
			exp = asset.ExposureInternal
		}
		services++
		s.target(connector.Target{Host: u.Hostname(), Port: "443", Probe: "tls", Exposure: exp, Source: "cloud run service " + path.Base(a.rel())})
	}
	for _, a := range s.byType[typeRunDomainMap] {
		var dm struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		}
		host := path.Base(a.rel())
		if a.decode(&dm) && dm.Metadata.Name != "" {
			host = dm.Metadata.Name
		}
		mappings++
		s.target(connector.Target{Host: host, Port: "443", Probe: "tls", Exposure: asset.ExposureInternet, Source: "cloud run domain mapping " + host})
	}
	if services+mappings > 0 {
		s.note("cloud-run", fmt.Sprintf("%d Cloud Run services and %d custom domain mappings handed to the TLS probe. Google terminates TLS for Cloud Run and chooses the key exchange and certificate; "+
			"there is no per-service TLS setting to inventory.", services, mappings))
	}
}

// dnssecAlgorithm maps Cloud DNS DnsKeySpec algorithm values.
func dnssecAlgorithm(alg string, keyLength int) (string, int) {
	switch strings.ToLower(alg) {
	case "rsasha1", "rsasha256", "rsasha512":
		if keyLength > 0 {
			return asset.RSA(keyLength), keyLength
		}
		return "RSA", 0
	case "ecdsap256sha256":
		return asset.ECDSAP256, 256
	case "ecdsap384sha384":
		return asset.ECDSAP384, 384
	}
	return "unknown", 0
}

func (s *caiScan) caiDNS() {
	type zoneInfo struct {
		name string
		exp  asset.Exposure
	}
	zones := map[string]zoneInfo{} // by "projects/P/managedZones/NAME" and .../ID
	for _, a := range s.byType[typeDNSZone] {
		var z struct {
			Name         string      `json:"name"`
			ID           json.Number `json:"id"`
			DNSName      string      `json:"dnsName"`
			Visibility   string      `json:"visibility"`
			DNSSECConfig struct {
				State           string `json:"state"`
				DefaultKeySpecs []struct {
					KeyType   string `json:"keyType"`
					Algorithm string `json:"algorithm"`
					KeyLength int    `json:"keyLength"`
				} `json:"defaultKeySpecs"`
			} `json:"dnssecConfig"`
			Labels map[string]string `json:"labels"`
		}
		if !a.decode(&z) {
			continue
		}
		info := zoneInfo{name: z.Name, exp: asset.ExposureInternet}
		why := "public Cloud DNS zone " + strings.TrimSuffix(z.DNSName, ".")
		if strings.EqualFold(z.Visibility, "private") {
			info.exp, why = asset.ExposureInternal, "private Cloud DNS zone, visible only to its VPC networks"
		}
		if info.name == "" {
			info.name = path.Base(a.rel())
		}
		parent := path.Dir(a.rel())
		zones[a.rel()] = info
		zones[parent+"/"+z.Name] = info
		if id := z.ID.String(); id != "" {
			zones[parent+"/"+id] = info
		}
		if strings.EqualFold(z.DNSSECConfig.State, "on") || strings.EqualFold(z.DNSSECConfig.State, "transfer") {
			for _, k := range z.DNSSECConfig.DefaultKeySpecs {
				alg, bits := dnssecAlgorithm(k.Algorithm, k.KeyLength)
				s.add(a, asset.CryptoAsset{
					Location: a.rel() + "#dnssec-" + strings.ToLower(k.KeyType),
					Usage:    asset.UsageSignature, Algorithm: alg, KeyBits: bits, Exposure: info.exp, Confidence: asset.ConfidenceHigh,
					Product:  "Google Cloud DNS (DNSSEC)",
					Evidence: asset.Evidence{Observed: fmt.Sprintf("DNSSEC %s for zone %s uses %s", k.KeyType, strings.TrimSuffix(z.DNSName, "."), k.Algorithm)},
					Attributes: map[string]string{"system_type": asset.SystemOther, "purpose": "dnssec", "dnssec_key_type": k.KeyType,
						"dnssec_algorithm": k.Algorithm, "zone": info.name, "dns_name": strings.TrimSuffix(z.DNSName, ".")},
				}, z.Labels, why)
			}
		}
	}
	type rec struct {
		host string
		zone zoneInfo
	}
	var recs []rec
	for _, a := range s.byType[typeDNSRecord] {
		var r struct {
			Name string `json:"name"`
			Type string `json:"type"`
		}
		if !a.decode(&r) {
			continue
		}
		switch strings.ToUpper(r.Type) {
		case "A", "AAAA", "CNAME":
		default:
			continue
		}
		zoneKey, _, _ := strings.Cut(a.rel(), "/rrsets/")
		z, ok := zones[zoneKey]
		if !ok {
			z = zoneInfo{name: path.Base(zoneKey), exp: asset.ExposureUnknown}
		}
		recs = append(recs, rec{strings.TrimSuffix(r.Name, "."), z})
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].host < recs[j].host })
	for _, r := range recs {
		s.target(connector.Target{Host: r.host, Probe: "tls", Exposure: r.zone.exp, Source: "cloud dns zone " + r.zone.name})
	}
}
