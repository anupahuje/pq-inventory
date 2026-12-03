// Package gcp inventories public-key cryptography in Google Cloud.
//
// Two paths share the parsing code:
//
//   - ScanScope (v0.2, the "gcp" connector): one read-only service account,
//     pq-inventory-reader, lists resource metadata for a project, folder or
//     organization through Cloud Asset Inventory. See cai.go, auth.go and
//     docs/GCP.md.
//   - Scan (v0.1, the CLI's --gcp flag): one project, read with the caller's
//     Application Default Credentials or gcloud login through each product's
//     own REST API.
//
// Every request is a GET, except two POSTs that change nothing in the
// scanned systems: testIamPermissions (reads the caller's own permissions)
// and IAM Credentials generateAccessToken (mints the reader's short-lived
// token). The collector never requests private key material: it calls no
// endpoint that returns a service account private key, parses only
// CERTIFICATE PEM blocks, and decodes resources into structs that have no
// field for keys, passwords or shared secrets.
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"sort"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// OAuth scopes. The collector asks for read-only first.
const (
	ScopeReadOnly = "https://www.googleapis.com/auth/cloud-platform.read-only"
	ScopeFull     = "https://www.googleapis.com/auth/cloud-platform"
)

// ADCFix is the command that creates Application Default Credentials.
const ADCFix = "gcloud auth application-default login (or gcloud auth login)"

// Endpoints are the API base URLs (scheme and host, no trailing slash).
// Tests point them at fake servers.
type Endpoints struct {
	KMS                string
	Compute            string
	IAM                string
	CertificateManager string
	ResourceManager    string
	CloudAsset         string
	IAMCredentials     string
}

// DefaultEndpoints are the public Google Cloud API hosts.
var DefaultEndpoints = Endpoints{
	KMS:                "https://cloudkms.googleapis.com",
	Compute:            "https://compute.googleapis.com",
	IAM:                "https://iam.googleapis.com",
	CertificateManager: "https://certificatemanager.googleapis.com",
	ResourceManager:    "https://cloudresourcemanager.googleapis.com",
	CloudAsset:         "https://cloudasset.googleapis.com",
	IAMCredentials:     "https://iamcredentials.googleapis.com",
}

func (e Endpoints) withDefaults() Endpoints {
	pick := func(v, d string) string {
		if v == "" {
			return d
		}
		return strings.TrimSuffix(v, "/")
	}
	return Endpoints{
		KMS:                pick(e.KMS, DefaultEndpoints.KMS),
		Compute:            pick(e.Compute, DefaultEndpoints.Compute),
		IAM:                pick(e.IAM, DefaultEndpoints.IAM),
		CertificateManager: pick(e.CertificateManager, DefaultEndpoints.CertificateManager),
		ResourceManager:    pick(e.ResourceManager, DefaultEndpoints.ResourceManager),
		CloudAsset:         pick(e.CloudAsset, DefaultEndpoints.CloudAsset),
		IAMCredentials:     pick(e.IAMCredentials, DefaultEndpoints.IAMCredentials),
	}
}

// Options configure Scan and Check.
type Options struct {
	// Project is the project ID to scan.
	Project string
	// HTTP is an authorized client (from NewClient). Tests inject a plain one.
	// When nil, Scan and Check call NewClient.
	HTTP *http.Client
	// Endpoints overrides API base URLs; empty fields use DefaultEndpoints.
	Endpoints Endpoints
	// RequestTimeout bounds each API call; zero means 30 seconds.
	RequestTimeout time.Duration
}

// NewClient returns an HTTP client authorized with Application Default
// Credentials and the read-only cloud-platform scope. If the credentials
// reject that scope, it falls back to the cloud-platform scope; the collector
// still only reads. ctx is used for token refreshes and must outlive the
// client.
//
// When there are no Application Default Credentials but the gcloud CLI is
// signed in, it uses the CLI's access token (gcloud auth print-access-token)
// instead, so an existing gcloud login is enough.
func NewClient(ctx context.Context) (*http.Client, error) {
	c, err := newClient(ctx, ScopeReadOnly)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "scope") {
		c, err = newClient(ctx, ScopeFull)
	}
	if err != nil {
		if gc, gerr := gcloudClient(ctx); gerr == nil {
			return gc, nil
		}
	}
	return c, err
}

// gcloudTokenSource asks the gcloud CLI for an access token. Tokens last
// about an hour; oauth2.ReuseTokenSource asks again when one expires.
type gcloudTokenSource struct{ ctx context.Context }

func (g gcloudTokenSource) Token() (*oauth2.Token, error) {
	ctx, cancel := context.WithTimeout(g.ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "gcloud", "auth", "print-access-token", "--quiet").Output()
	if err != nil {
		return nil, errors.New("gcloud auth print-access-token failed")
	}
	tok := strings.TrimSpace(string(out))
	if tok == "" || strings.ContainsAny(tok, " \n") {
		return nil, errors.New("gcloud returned no access token")
	}
	return &oauth2.Token{AccessToken: tok, TokenType: "Bearer", Expiry: time.Now().Add(45 * time.Minute)}, nil
}

func gcloudClient(ctx context.Context) (*http.Client, error) {
	if _, err := exec.LookPath("gcloud"); err != nil {
		return nil, err
	}
	ts := oauth2.ReuseTokenSource(nil, gcloudTokenSource{ctx})
	if _, err := ts.Token(); err != nil {
		return nil, err
	}
	hc := oauth2.NewClient(ctx, ts)
	hc.Timeout = 60 * time.Second
	return hc, nil
}

func newClient(ctx context.Context, scope string) (*http.Client, error) {
	creds, err := google.FindDefaultCredentials(ctx, scope)
	if err != nil {
		return nil, fmt.Errorf("no Google Application Default Credentials found; run: %s", ADCFix)
	}
	// Fetch a token now so a rejected scope or expired login shows up here,
	// not as an error on every API call. The token itself is never logged.
	if _, err := creds.TokenSource.Token(); err != nil {
		return nil, fmt.Errorf("Application Default Credentials cannot get a token (%s); run: %s", redact(err.Error()), ADCFix)
	}
	hc := oauth2.NewClient(ctx, creds.TokenSource)
	hc.Timeout = 60 * time.Second
	return hc, nil
}

// redact drops anything that looks like a bearer or OAuth token from an
// error string, as a guard: the oauth2 library does not normally put tokens
// in errors.
func redact(s string) string {
	var out []string
	for _, f := range strings.Fields(s) {
		if strings.HasPrefix(f, "ya29.") || strings.HasPrefix(f, "1//") || len(f) > 80 {
			f = "[redacted]"
		}
		out = append(out, f)
	}
	return strings.Join(out, " ")
}

// apiError is a Google API error response.
type apiError struct {
	HTTPStatus int
	Status     string // e.g. PERMISSION_DENIED
	Reason     string // e.g. SERVICE_DISABLED, IAM_PERMISSION_DENIED
	Service    string // e.g. cloudkms.googleapis.com
	Permission string
	Message    string
}

func (e *apiError) Error() string {
	msg := e.Message
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	return fmt.Sprintf("HTTP %d %s %s: %s", e.HTTPStatus, e.Status, e.Reason, msg)
}

func parseAPIError(code int, body []byte) *apiError {
	e := &apiError{HTTPStatus: code}
	var doc struct {
		Error struct {
			Message string `json:"message"`
			Status  string `json:"status"`
			Details []struct {
				Type     string            `json:"@type"`
				Reason   string            `json:"reason"`
				Metadata map[string]string `json:"metadata"`
			} `json:"details"`
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &doc) == nil {
		e.Message = doc.Error.Message
		e.Status = doc.Error.Status
		for _, d := range doc.Error.Details {
			if d.Reason != "" && e.Reason == "" {
				e.Reason = d.Reason
			}
			if s := d.Metadata["service"]; s != "" && e.Service == "" {
				e.Service = s
			}
			if p := d.Metadata["permission"]; p != "" && e.Permission == "" {
				e.Permission = p
			}
		}
		if e.Reason == "" {
			for _, x := range doc.Error.Errors {
				if x.Reason != "" {
					e.Reason = x.Reason
					break
				}
			}
		}
	}
	if e.Message == "" {
		e.Message = http.StatusText(code)
	}
	if e.Reason == "" && strings.Contains(e.Message, "has not been used in project") {
		e.Reason = "SERVICE_DISABLED"
	}
	return e
}

// describe turns an API error into a note detail that names the API to
// enable or the permission that is missing.
func describe(err error, api, permission string) string {
	var ae *apiError
	if !errors.As(err, &ae) {
		return redact(err.Error())
	}
	switch {
	case ae.Reason == "SERVICE_DISABLED" || ae.Reason == "accessNotConfigured":
		svc := ae.Service
		if svc == "" {
			svc = api
		}
		return fmt.Sprintf("API %s is not enabled in this project, skipped (enable it with: gcloud services enable %s)", svc, svc)
	case ae.HTTPStatus == http.StatusUnauthorized:
		return fmt.Sprintf("credentials rejected (HTTP 401); run: %s", ADCFix)
	case ae.HTTPStatus == http.StatusForbidden:
		p := ae.Permission
		if p == "" {
			p = permission
		}
		return fmt.Sprintf("permission denied: needs %s (role %s), skipped", p, roleFor(p))
	case ae.HTTPStatus == http.StatusNotFound:
		return fmt.Sprintf("not found (HTTP 404) calling %s: check the project ID", api)
	}
	return fmt.Sprintf("%s: %s", api, ae.Error())
}

// collector holds one scan's state.
type collector struct {
	project string
	hc      *http.Client
	ep      Endpoints
	timeout time.Duration
	now     time.Time
	assets  []asset.CryptoAsset
	notes   []asset.Note
	// labels are the project's labels; they give every asset a default
	// owner and criticality tags.
	labels map[string]string
}

func (c *collector) note(probe, detail string) {
	c.notes = append(c.notes, asset.Note{Target: "gcp:" + c.project, Probe: probe, Detail: detail})
}

func (c *collector) emit(a asset.CryptoAsset) {
	a.Source = asset.SourceGCP
	if a.Product == "" {
		a.Product = productOf(a.Location)
	}
	ApplyLabels(&a, c.labels)
	if a.Evidence.ObservedAt.IsZero() {
		a.Evidence.ObservedAt = c.now
	}
	a.Finalize()
	c.assets = append(c.assets, a)
}

// maxBody caps one API response.
const maxBody = 32 << 20

// do sends one request and decodes a JSON response into out.
func (c *collector) do(ctx context.Context, method, rawURL string, body any, out any) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// url.Error includes the URL, which holds no credentials.
		return fmt.Errorf("request failed: %s", redact(err.Error()))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return parseAPIError(resp.StatusCode, data)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// get performs a GET with query parameters.
func (c *collector) get(ctx context.Context, base string, q url.Values, out any) error {
	u := base
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return c.do(ctx, http.MethodGet, u, nil, out)
}

// maxPages guards against a server that never stops paginating.
const maxPages = 1000

// pages calls fetch with each page token until the returned token is empty.
func pages(ctx context.Context, fetch func(token string) (next string, err error)) error {
	token := ""
	for i := 0; i < maxPages; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		next, err := fetch(token)
		if err != nil {
			return err
		}
		if next == "" || next == token {
			return nil
		}
		token = next
	}
	return fmt.Errorf("stopped after %d pages", maxPages)
}

// resourcePath escapes each segment of a resource name returned by the API,
// so that a name can never change the request path or query.
func resourcePath(name string) string {
	segs := strings.Split(strings.Trim(name, "/"), "/")
	for i, s := range segs {
		if s == "." || s == ".." {
			s = "_"
		}
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// Scan inventories the project. API errors (API not enabled, missing
// permission) become notes; the error return is for unusable options only.
func Scan(ctx context.Context, opt Options) ([]asset.CryptoAsset, []asset.Note, error) {
	if strings.TrimSpace(opt.Project) == "" {
		return nil, nil, errors.New("gcp: no project given")
	}
	if strings.ContainsAny(opt.Project, "/?#% ") {
		return nil, nil, fmt.Errorf("gcp: invalid project ID %q", opt.Project)
	}
	hc := opt.HTTP
	if hc == nil {
		var err error
		hc, err = NewClient(ctx)
		if err != nil {
			return nil, []asset.Note{{Target: "gcp:" + opt.Project, Probe: "credentials", Detail: err.Error()}}, nil
		}
	}
	c := &collector{
		project: opt.Project,
		hc:      hc,
		ep:      opt.Endpoints.withDefaults(),
		timeout: opt.RequestTimeout,
		now:     time.Now().UTC(),
	}
	if c.timeout <= 0 {
		c.timeout = 30 * time.Second
	}

	c.projectLabels(ctx)
	c.scanKMS(ctx)
	px := c.scanProxies(ctx)
	c.scanSSLPolicies(ctx, px)
	c.scanSSLCertificates(ctx, px)
	c.scanCertificateManager(ctx)
	c.scanServiceAccountKeys(ctx)

	sort.SliceStable(c.assets, func(i, j int) bool {
		if c.assets[i].Location != c.assets[j].Location {
			return c.assets[i].Location < c.assets[j].Location
		}
		return c.assets[i].Algorithm < c.assets[j].Algorithm
	})
	return c.assets, c.notes, ctx.Err()
}

// productOf names the Google Cloud product behind a resource name.
func productOf(loc string) string {
	switch {
	case strings.Contains(loc, "/cryptoKeys/"):
		return "Google Cloud KMS"
	case strings.Contains(loc, "/serviceAccounts/"):
		return "Google Cloud IAM (service account key)"
	case strings.Contains(loc, "/sslPolicies/"), strings.Contains(loc, "TargetHttpsProxies"), strings.Contains(loc, "targetHttpsProxies"), strings.Contains(loc, "targetSslProxies"):
		return "Google Cloud Load Balancing"
	case strings.Contains(loc, "/sslCertificates/"):
		return "Google Cloud Load Balancing (SSL certificate)"
	case strings.Contains(loc, "certificatemanager"), strings.Contains(loc, "/certificates/"):
		return "Google Cloud Certificate Manager"
	}
	return "Google Cloud"
}

// projectLabels reads the project's labels. Failure is not worth a note:
// labels only add owners and tags.
func (c *collector) projectLabels(ctx context.Context) {
	var p struct {
		Labels map[string]string `json:"labels"`
	}
	if err := c.get(ctx, c.ep.ResourceManager+"/v1/projects/"+url.PathEscape(c.project), nil, &p); err == nil {
		c.labels = p.Labels
	}
}

// Label keys and values that map to owners and tags. Google Cloud labels are
// lowercase letters, digits, - and _.
var (
	ownerLabels     = []string{"owner", "team", "contact"}
	criticalLabels  = map[string]bool{"criticality": true, "tier": true, "critical": true}
	criticalValues  = map[string]bool{"critical": true, "high": true, "true": true, "tier0": true, "tier-0": true, "tier1": true, "tier-1": true, "mission-critical": true}
	retentionLabels = []string{"data-retention", "data_retention", "retention"}
)

// ApplyLabels sets the owner (if unset) and tags from resource labels:
// owner/team/contact give the owner; criticality=critical|high (or tier0/1)
// tags critical; data-retention of a year or more, or long-lived-data=true,
// tags long-lived-data.
func ApplyLabels(a *asset.CryptoAsset, labels map[string]string) {
	if len(labels) == 0 {
		return
	}
	if a.Owner == "" {
		for _, k := range ownerLabels {
			if v := labels[k]; v != "" {
				a.Owner = v
				break
			}
		}
	}
	for k, v := range labels {
		if criticalLabels[k] && criticalValues[strings.ToLower(v)] {
			a.AddTag(asset.TagCritical, "label "+k+"="+v)
		}
	}
	if v := labels["long-lived-data"]; v == "true" {
		a.AddTag(asset.TagLongLivedData, "label long-lived-data=true")
	}
	for _, k := range retentionLabels {
		if v := strings.ToLower(labels[k]); v != "" && longRetention(v) {
			a.AddTag(asset.TagLongLivedData, "label "+k+"="+v)
		}
	}
}

// longRetention reads values like 7y, 10-years, permanent, indefinite.
func longRetention(v string) bool {
	if v == "permanent" || v == "indefinite" || v == "forever" {
		return true
	}
	n := 0
	i := 0
	for ; i < len(v) && v[i] >= '0' && v[i] <= '9'; i++ {
		n = n*10 + int(v[i]-'0')
	}
	unit := strings.TrimLeft(v[i:], "-_")
	switch {
	case strings.HasPrefix(unit, "y"):
		return n >= 1
	case strings.HasPrefix(unit, "m"):
		return n >= 12
	case strings.HasPrefix(unit, "d"):
		return n >= 365
	}
	return false
}
