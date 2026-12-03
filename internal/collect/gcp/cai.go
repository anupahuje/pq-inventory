package gcp

// Cloud Asset Inventory path (v0.2). One read-only identity lists resource
// metadata for a whole project, folder or organization with assets.list
// (contentType RESOURCE), so a single grant of roles/cloudasset.viewer covers
// every project under the scope.
//
// Source: Cloud Asset Inventory REST reference, v1 assets.list
// (GET /v1/{parent=*/*}/assets; assetTypes[], contentType, pageSize up to
// 1000, pageToken; needs cloudasset.assets.listResource on the parent) and
// the supported asset types page, both checked 2026-12. assets.list is used
// rather than searchAllResources because compute GlobalForwardingRule is
// "not available in the analysis and search APIs" and because list returns
// the full resource representation.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
)

// Asset types read from Cloud Asset Inventory.
const (
	typeProject      = "cloudresourcemanager.googleapis.com/Project"
	typeKMSKey       = "cloudkms.googleapis.com/CryptoKey"
	typeKMSVersion   = "cloudkms.googleapis.com/CryptoKeyVersion"
	typeSAKey        = "iam.googleapis.com/ServiceAccountKey"
	typeWIFProvider  = "iam.googleapis.com/WorkloadIdentityPoolProvider"
	typeSSLPolicy    = "compute.googleapis.com/SslPolicy"
	typeSSLCert      = "compute.googleapis.com/SslCertificate"
	typeHTTPSProxy   = "compute.googleapis.com/TargetHttpsProxy"
	typeSSLProxy     = "compute.googleapis.com/TargetSslProxy"
	typeGlobalFwd    = "compute.googleapis.com/GlobalForwardingRule"
	typeFwd          = "compute.googleapis.com/ForwardingRule"
	typeVPNTunnel    = "compute.googleapis.com/VpnTunnel"
	typeVPNGateway   = "compute.googleapis.com/VpnGateway"
	typeExtVPN       = "compute.googleapis.com/ExternalVpnGateway"
	typeCMCert       = "certificatemanager.googleapis.com/Certificate"
	typeCMMapEntry   = "certificatemanager.googleapis.com/CertificateMapEntry"
	typeCA           = "privateca.googleapis.com/CertificateAuthority"
	typeAttestor     = "binaryauthorization.googleapis.com/Attestor"
	typeSQL          = "sqladmin.googleapis.com/Instance"
	typeGKE          = "container.googleapis.com/Cluster"
	typeRunService   = "run.googleapis.com/Service"
	typeRunDomainMap = "run.googleapis.com/DomainMapping"
	typeDNSZone      = "dns.googleapis.com/ManagedZone"
	typeDNSRecord    = "dns.googleapis.com/ResourceRecordSet"
)

// AssetTypes is every asset type the scan lists.
var AssetTypes = []string{
	typeProject, typeKMSKey, typeKMSVersion, typeSAKey, typeWIFProvider,
	typeSSLPolicy, typeSSLCert, typeHTTPSProxy, typeSSLProxy, typeGlobalFwd, typeFwd,
	typeVPNTunnel, typeVPNGateway, typeExtVPN, typeCMCert, typeCMMapEntry,
	typeCA, typeAttestor, typeSQL, typeGKE, typeRunService, typeRunDomainMap,
	typeDNSZone, typeDNSRecord,
}

// ScopeOptions configure ScanScope and CheckScope.
type ScopeOptions struct {
	// Scope is projects/ID, folders/NUMBER, organizations/NUMBER, or a bare
	// project ID.
	Scope string
	// Reader is the read-only service account. Empty means
	// pq-inventory-reader@PROJECT.iam.gserviceaccount.com when Scope is a
	// project, or the attached service account.
	Reader string
	// QuotaProject, when set, is sent as x-goog-user-project. Empty means
	// Google bills quota to the reader's own project.
	QuotaProject string
	// HTTP, when set, is used as an already authorized client (tests).
	HTTP *http.Client
	// Plain is the client whose transport carries outbound calls; nil means
	// the default transport.
	Plain *http.Client
	// base overrides credential discovery (tests).
	base           *base
	Endpoints      Endpoints
	RequestTimeout time.Duration
}

var (
	projectIDRe = regexp.MustCompile(`^[a-z][a-z0-9.:-]{4,61}[a-z0-9]$`)
	numberRe    = regexp.MustCompile(`^[0-9]{1,20}$`)
)

// ParseScope normalizes a scope. project is the project ID when the scope is
// a project named by ID.
func ParseScope(s string) (scope, project string, err error) {
	s = strings.Trim(strings.TrimSpace(s), "/")
	kind, id, ok := strings.Cut(s, "/")
	if !ok {
		kind, id = "projects", s
	}
	switch kind {
	case "projects":
		if numberRe.MatchString(id) {
			return "projects/" + id, "", nil
		}
		if projectIDRe.MatchString(id) {
			return "projects/" + id, id, nil
		}
	case "folders", "organizations":
		if numberRe.MatchString(id) {
			return kind + "/" + id, "", nil
		}
	}
	return "", "", fmt.Errorf("gcp: invalid scope %q; use projects/PROJECT_ID, folders/NUMBER or organizations/NUMBER", s)
}

// caiAsset is one asset from assets.list. Data stays raw until a typed
// struct decodes the fields the collector reads; nothing else is kept.
type caiAsset struct {
	Name      string   `json:"name"`
	AssetType string   `json:"assetType"`
	Ancestors []string `json:"ancestors"`
	Resource  struct {
		Data     json.RawMessage `json:"data"`
		Location string          `json:"location"`
	} `json:"resource"`
}

// rel is the resource name without the //service.googleapis.com/ prefix.
func (a caiAsset) rel() string {
	n := strings.TrimPrefix(a.Name, "//")
	if i := strings.Index(n, "/"); i >= 0 {
		return n[i+1:]
	}
	return n
}

func (a caiAsset) decode(v any) bool {
	return len(a.Resource.Data) > 0 && json.Unmarshal(a.Resource.Data, v) == nil
}

type projectInfo struct {
	ID     string
	Labels map[string]string
}

// caiScan is one Cloud Asset Inventory scan.
type caiScan struct {
	*collector
	scope   string
	sess    *session
	byType  map[string][]caiAsset
	project map[string]projectInfo // by "projects/NUMBER" and "projects/ID"
	targets []connector.Target
	seenT   map[string]bool
	// down records detail APIs that answered "not enabled" or "denied", so
	// the note is written once and the API is not asked again.
	down map[string]bool
}

func (s *caiScan) projectOf(a caiAsset) projectInfo {
	for _, anc := range a.Ancestors {
		if p, ok := s.project[anc]; ok {
			return p
		}
	}
	if m := regexp.MustCompile(`projects/([^/]+)`).FindStringSubmatch(a.Name); m != nil {
		if p, ok := s.project["projects/"+m[1]]; ok {
			return p
		}
		if !numberRe.MatchString(m[1]) {
			return projectInfo{ID: m[1]}
		}
	}
	return projectInfo{}
}

// add emits one asset found through Cloud Asset Inventory. exposureSource
// says why the exposure is what it is; labels are the resource's own labels
// and win over project labels.
func (s *caiScan) add(src caiAsset, a asset.CryptoAsset, labels map[string]string, exposureSource string) {
	if a.Attributes == nil {
		a.Attributes = map[string]string{}
	}
	if a.Location == "" {
		a.Location = src.rel()
	}
	if exposureSource != "" {
		a.Attributes["exposure_source"] = exposureSource
	}
	p := s.projectOf(src)
	if p.ID != "" {
		a.Attributes["project"] = p.ID
	}
	if src.Resource.Location != "" && a.Attributes["region"] == "" {
		a.Attributes["region"] = src.Resource.Location
	}
	a.Source = asset.SourceGCP
	ApplyLabels(&a, labels)
	ApplyLabels(&a, p.Labels)
	if a.Evidence.ObservedAt.IsZero() {
		a.Evidence.ObservedAt = s.now
	}
	a.Finalize()
	s.assets = append(s.assets, a)
}

// target records a host for the domains connector to probe.
func (s *caiScan) target(t connector.Target) {
	t.Host = strings.TrimSuffix(strings.TrimSpace(t.Host), ".")
	if t.Host == "" || strings.Contains(t.Host, "*") || strings.ContainsAny(t.Host, " /") {
		return
	}
	k := strings.Join([]string{t.Host, t.Port, t.Probe, t.SNI}, "|")
	if s.seenT[k] {
		return
	}
	s.seenT[k] = true
	s.targets = append(s.targets, t)
}

func scopeInsufficient(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.HTTPStatus == http.StatusForbidden &&
		(ae.Reason == "ACCESS_TOKEN_SCOPE_INSUFFICIENT" || strings.Contains(strings.ToLower(ae.Message), "insufficient authentication scopes"))
}

// listPage fetches one page of assets.list. Cloud Asset Inventory documents
// only the cloud-platform OAuth scope; the reader token starts read-only and
// is widened once if the API rejects it. The reader's IAM roles stay
// read-only either way.
func (s *caiScan) listPage(ctx context.Context, types []string, pageSize int, contentType, tok string, out any) error {
	q := url.Values{"pageSize": {fmt.Sprint(pageSize)}}
	if contentType != "" {
		q.Set("contentType", contentType)
	}
	for _, t := range types {
		q.Add("assetTypes", t)
	}
	if tok != "" {
		q.Set("pageToken", tok)
	}
	u := s.ep.CloudAsset + "/v1/" + s.scope + "/assets"
	err := s.get(ctx, u, q, out)
	if scopeInsufficient(err) && s.sess != nil && s.sess.imp != nil && s.sess.imp.widen() {
		s.note("credentials", "Cloud Asset Inventory rejected the cloud-platform.read-only OAuth scope; the reader token now uses cloud-platform. The reader's IAM roles are still read-only.")
		err = s.get(ctx, u, q, out)
	}
	return err
}

// list reads every asset of the given types.
func (s *caiScan) list(ctx context.Context, types []string) error {
	return pages(ctx, func(tok string) (string, error) {
		var r struct {
			Assets        []caiAsset `json:"assets"`
			NextPageToken string     `json:"nextPageToken"`
		}
		if err := s.listPage(ctx, types, 1000, "RESOURCE", tok, &r); err != nil {
			return "", err
		}
		for _, a := range r.Assets {
			s.byType[a.AssetType] = append(s.byType[a.AssetType], a)
		}
		return r.NextPageToken, nil
	})
}

// describeCAI turns an assets.list error into a note or problem.
func describeCAI(err error, scope, quota string) (detail, fix string) {
	var ae *apiError
	if !errors.As(err, &ae) {
		return redact(err.Error()), ""
	}
	where := "the reader's project"
	flag := "READER_PROJECT"
	if quota != "" {
		where, flag = "quota project "+quota, quota
	}
	switch {
	case ae.Reason == "SERVICE_DISABLED" || ae.Reason == "accessNotConfigured":
		return "the Cloud Asset API (cloudasset.googleapis.com) is not enabled on " + where,
			"gcloud services enable cloudasset.googleapis.com --project " + flag
	case ae.Reason == "USER_PROJECT_DENIED":
		return "the reader may not use " + where + " for quota (needs serviceusage.services.use)",
			"grant roles/serviceusage.serviceUsageConsumer on " + flag + " to the reader"
	case ae.HTTPStatus == http.StatusUnauthorized:
		return "credentials rejected (HTTP 401)", ADCFix
	case ae.HTTPStatus == http.StatusForbidden:
		return "the reader lacks cloudasset.assets.listResource on " + scope,
			"grant roles/cloudasset.viewer on " + scope + " to the reader (scripts/gcp-setup.sh does this)"
	case ae.HTTPStatus == http.StatusNotFound:
		return scope + " not found: check the scope", ""
	}
	return "Cloud Asset Inventory: " + ae.Error(), ""
}

func (o ScopeOptions) prepare(ctx context.Context) (*caiScan, error) {
	scope, project, err := ParseScope(o.Scope)
	if err != nil {
		return nil, err
	}
	reader := strings.TrimSpace(o.Reader)
	if reader == "" && project != "" {
		reader = DefaultReader(project)
	}
	c := &collector{project: scope, ep: o.Endpoints.withDefaults(), timeout: o.RequestTimeout, now: time.Now().UTC()}
	if c.timeout <= 0 {
		c.timeout = 30 * time.Second
	}
	s := &caiScan{collector: c, scope: scope, byType: map[string][]caiAsset{}, project: map[string]projectInfo{},
		seenT: map[string]bool{}, down: map[string]bool{}}
	if o.HTTP != nil {
		c.hc = o.HTTP
		s.sess = &session{hc: o.HTTP, identity: Identity{Reader: reader, Mode: "direct", Base: "injected client"}}
		return s, nil
	}
	b := o.base
	if b == nil {
		if b, err = findBase(ctx); err != nil {
			return s, err
		}
	}
	sess, err := newSession(ctx, b, reader, strings.TrimSpace(o.QuotaProject), c.ep.IAMCredentials, o.Plain)
	if err != nil {
		return s, err
	}
	s.sess, c.hc = sess, sess.hc
	return s, nil
}

// ScanScope inventories everything under a project, folder or organization
// through Cloud Asset Inventory. Missing access becomes notes; the error
// return is for an unusable scope only.
func ScanScope(ctx context.Context, o ScopeOptions) (connector.Result, error) {
	s, err := o.prepare(ctx)
	if s == nil {
		return connector.Result{}, err
	}
	if err != nil {
		s.note("credentials", err.Error())
		return connector.Result{Notes: s.notes}, nil
	}
	return s.run(ctx, o.QuotaProject), nil
}

func (s *caiScan) run(ctx context.Context, quota string) connector.Result {
	id := s.sess.identity
	s.note("credentials", "reading "+s.scope+" as "+id.String())
	if id.KeyFile {
		s.note("credentials", KeyFileNote)
	}
	if s.sess.imp != nil {
		if _, err := s.sess.imp.Token(); err != nil {
			d, fix := impersonationFix(err, id.Reader)
			if fix != "" {
				d += "; fix: " + fix
			}
			s.note("credentials", d)
			return connector.Result{Notes: s.notes}
		}
	}

	err := s.list(ctx, AssetTypes)
	var ae *apiError
	if errors.As(err, &ae) && ae.HTTPStatus == http.StatusBadRequest {
		// One asset type the API no longer knows fails the whole request:
		// ask type by type and say which one failed.
		s.byType = map[string][]caiAsset{}
		err = nil
		for _, t := range AssetTypes {
			if e := s.list(ctx, []string{t}); e != nil {
				if errors.As(e, &ae) && ae.HTTPStatus == http.StatusBadRequest {
					s.note("cloud-asset-inventory", "asset type "+t+" is not supported by assets.list here, skipped")
					continue
				}
				err = e
				break
			}
		}
	}
	if err != nil {
		d, fix := describeCAI(err, s.scope, quota)
		if fix != "" {
			d += "; fix: " + fix
		}
		s.note("cloud-asset-inventory", d)
		if len(s.byType) == 0 {
			return connector.Result{Notes: s.notes}
		}
	}

	s.readProjects()
	s.caiKMS()
	s.caiServiceAccountKeys()
	s.caiLoadBalancers(ctx)
	s.caiVPN()
	s.caiPrivateCA()
	s.caiAttestors()
	s.caiWorkloadIdentity()
	s.caiSQL()
	s.caiGKE()
	s.caiRun()
	s.caiDNS()

	sort.SliceStable(s.assets, func(i, j int) bool {
		if s.assets[i].Location != s.assets[j].Location {
			return s.assets[i].Location < s.assets[j].Location
		}
		return s.assets[i].Algorithm < s.assets[j].Algorithm
	})
	sort.SliceStable(s.targets, func(i, j int) bool {
		a, b := s.targets[i], s.targets[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.Probe+a.SNI < b.Probe+b.SNI
	})
	n := 0
	for _, as := range s.byType {
		n += len(as)
	}
	s.note("cloud-asset-inventory", fmt.Sprintf("read %d resources of %d asset types under %s (%d projects)", n, len(AssetTypes), s.scope, len(s.byType[typeProject])))
	return connector.Result{Assets: s.assets, Notes: s.notes, Targets: s.targets}
}

// readProjects indexes project labels by project number and ID.
func (s *caiScan) readProjects() {
	for _, a := range s.byType[typeProject] {
		var p struct {
			ProjectID     string            `json:"projectId"`
			ProjectNumber json.Number       `json:"projectNumber"`
			Labels        map[string]string `json:"labels"`
		}
		if !a.decode(&p) {
			continue
		}
		info := projectInfo{ID: p.ProjectID, Labels: p.Labels}
		s.project[a.rel()] = info
		if p.ProjectID != "" {
			s.project["projects/"+p.ProjectID] = info
		}
		if n := p.ProjectNumber.String(); n != "" {
			s.project["projects/"+n] = info
		}
	}
}

const kmsExposure = "Cloud KMS keys are used only through the IAM-protected Cloud KMS API"

func (s *caiScan) caiKMS() {
	versions := map[string][]kmsVersion{}
	for _, a := range s.byType[typeKMSVersion] {
		var v kmsVersion
		if !a.decode(&v) {
			continue
		}
		if v.Name == "" {
			v.Name = a.rel()
		}
		key, _, _ := strings.Cut(v.Name, "/cryptoKeyVersions/")
		versions[key] = append(versions[key], v)
	}
	unknown := map[string]bool{}
	for _, a := range s.byType[typeKMSKey] {
		var k kmsKey
		if !a.decode(&k) {
			continue
		}
		if k.Name == "" {
			k.Name = a.rel()
		}
		for _, ca := range kmsKeyAssets(k, versions[k.Name], false, unknown) {
			ca.Product = "Google Cloud KMS"
			if ca.Attributes["protection_level"] == "EXTERNAL" || ca.Attributes["protection_level"] == "EXTERNAL_VPC" {
				ca.Product = "Google Cloud KMS (external key manager)"
			}
			s.add(a, ca, nil, kmsExposure) // kmsKeyAssets applied the key's labels
		}
	}
	if len(unknown) > 0 {
		var names []string
		for n := range unknown {
			names = append(names, n)
		}
		sort.Strings(names)
		s.note("kms", "Cloud KMS algorithms not in pq-inventory's table, reported as algorithm unknown: "+strings.Join(names, ", "))
	}
}

func (s *caiScan) caiServiceAccountKeys() {
	systemManaged := 0
	for _, a := range s.byType[typeSAKey] {
		var k saKey
		if !a.decode(&k) {
			continue
		}
		if k.Name == "" {
			k.Name = a.rel()
		}
		if k.KeyType != "" && k.KeyType != "USER_MANAGED" {
			systemManaged++
			continue
		}
		email := ""
		if m := regexp.MustCompile(`serviceAccounts/([^/]+)/keys/([^/]+)`).FindStringSubmatch(k.Name); m != nil {
			email = m[1]
		}
		id := k.Name[strings.LastIndex(k.Name, "/")+1:]
		alg, bits := saAlgorithm(k.KeyAlgorithm)
		attrs := map[string]string{"service_account": email, "key_id": id, "key_algorithm": k.KeyAlgorithm,
			"key_type": "USER_MANAGED", "system_type": asset.SystemIdentity}
		for key, v := range map[string]string{"valid_after": k.ValidAfterTime, "valid_before": k.ValidBeforeTime, "key_origin": k.KeyOrigin} {
			if v != "" {
				attrs[key] = v
			}
		}
		if k.Disabled {
			attrs["disabled"] = "true"
		}
		ca := asset.CryptoAsset{
			Location: k.Name, Usage: asset.UsageSignature, Algorithm: alg, KeyBits: bits,
			Exposure: asset.ExposureUnknown, Confidence: asset.ConfidenceHigh,
			Product:    "Google Cloud IAM (service account key)",
			Evidence:   asset.Evidence{Observed: fmt.Sprintf("user-managed key %s for %s (%s)", id, email, k.KeyAlgorithm)},
			Attributes: attrs,
		}
		if fp, pubAlg, pubBits := publicKeyInfo(k.PublicKeyData); fp != "" {
			ca.Fingerprint = fp
			if alg == "unknown" {
				ca.Algorithm, ca.KeyBits = pubAlg, pubBits
			}
		}
		s.add(a, ca, nil, "a downloaded key works from anywhere its holder is; Google Cloud does not record where it is stored")
	}
	if systemManaged > 0 {
		s.note("iam-service-account-keys", fmt.Sprintf("%d Google-managed (SYSTEM_MANAGED) service account keys not listed as findings; Google rotates them", systemManaged))
	}
}
