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
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// ReaderName is the account ID of the dedicated read-only service account
// that scripts/gcp-setup.sh creates.
const ReaderName = "pq-inventory-reader"

// DefaultReader returns the reader's email in a project.
func DefaultReader(project string) string {
	return ReaderName + "@" + project + ".iam.gserviceaccount.com"
}

// Identity says which Google identity a scan reads with and how the token is
// obtained. It never holds a token or key.
type Identity struct {
	// Reader is the service account whose permissions the scan uses.
	Reader string
	// Mode is "attached" (the runtime's own service account is the reader),
	// "impersonated" (a base credential mints a short-lived token for the
	// reader) or "direct" (the base credential is used as it is; CLI path).
	Mode string
	// Base describes the base credential: "attached service account",
	// "user credentials (gcloud ADC)", "service account key file", "gcloud CLI".
	Base string
	// BaseEmail is the base credential's email when known.
	BaseEmail string
	// KeyFile is true when GOOGLE_APPLICATION_CREDENTIALS points at a service
	// account key file. The scan still works, with a note.
	KeyFile bool
}

func (id Identity) String() string {
	switch id.Mode {
	case "attached":
		return fmt.Sprintf("%s (the service account attached to this machine)", id.Reader)
	case "impersonated":
		s := fmt.Sprintf("%s, by short-lived token minted with %s", id.Reader, id.Base)
		if id.BaseEmail != "" {
			s += " " + id.BaseEmail
		}
		return s
	}
	return id.Base
}

// KeyFileNote is added to a scan that runs from a service account key file.
const KeyFileNote = "GOOGLE_APPLICATION_CREDENTIALS points at a service account key file. That file is itself a long-lived RSA-2048 private key, " +
	"which this inventory would flag. pq-inventory does not need it: attach the reader service account to the machine, or sign in with " +
	"gcloud auth application-default login and let pq-inventory impersonate the reader; then delete the key " +
	"(gcloud iam service-accounts keys delete KEY_ID --iam-account SA_EMAIL)."

// base is a base credential: a token source plus what is known about it.
type base struct {
	src       oauth2.TokenSource
	kind      string // "metadata", "authorized_user", "service_account", "gcloud", other ADC type
	email     string
	quotaProj string // quota_project_id of user ADC, if any
}

// metadataHost is the GCE metadata server; GCE_METADATA_HOST overrides it,
// as in Google's libraries.
func metadataHost() string {
	if h := os.Getenv("GCE_METADATA_HOST"); h != "" {
		return h
	}
	return "metadata.google.internal"
}

// metadataEmail asks the metadata server which service account is attached.
func metadataEmail(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+metadataHost()+"/computeMetadata/v1/instance/service-accounts/default/email", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode != 200 {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// findBase finds the base credential: Application Default Credentials, else
// the gcloud CLI's own login (the v0.1 fallback). It asks for the
// cloud-platform scope because IAM Credentials generateAccessToken accepts
// only cloud-platform or iam; the reader token it mints is read-only.
func findBase(ctx context.Context) (*base, error) {
	creds, err := google.FindDefaultCredentials(ctx, ScopeFull)
	if err == nil {
		if _, terr := creds.TokenSource.Token(); terr != nil {
			err = fmt.Errorf("Application Default Credentials cannot get a token (%s)", redact(terr.Error()))
		}
	}
	if err != nil {
		if _, lerr := lookGcloud(); lerr == nil {
			ts := oauth2.ReuseTokenSource(nil, gcloudTokenSource{ctx})
			if _, terr := ts.Token(); terr == nil {
				return &base{src: ts, kind: "gcloud"}, nil
			}
		}
		return nil, fmt.Errorf("no usable Google credentials (%s); run: %s", redact(err.Error()), ADCFix)
	}
	b := &base{src: creds.TokenSource, kind: "metadata"}
	if len(creds.JSON) > 0 {
		// Only these three public fields are decoded; a key file's
		// private_key is never read into a variable here.
		var meta struct {
			Type           string `json:"type"`
			ClientEmail    string `json:"client_email"`
			QuotaProjectID string `json:"quota_project_id"`
		}
		_ = json.Unmarshal(creds.JSON, &meta)
		b.kind, b.email, b.quotaProj = meta.Type, meta.ClientEmail, meta.QuotaProjectID
		if b.kind == "" {
			b.kind = "adc"
		}
	} else {
		b.email = metadataEmail(ctx)
	}
	return b, nil
}

func (b *base) describe() string {
	switch b.kind {
	case "metadata":
		return "attached service account"
	case "authorized_user":
		return "user credentials (gcloud ADC)"
	case "service_account":
		return "service account key file"
	case "gcloud":
		return "gcloud CLI login"
	}
	return "Application Default Credentials (" + b.kind + ")"
}

// isReader reports whether the base credential already is the reader.
func (b *base) isReader(reader string) bool {
	if b.email == "" {
		return false
	}
	if reader != "" {
		return strings.EqualFold(b.email, reader)
	}
	return strings.HasPrefix(b.email, ReaderName+"@")
}

// impersonated mints short-lived access tokens for the reader with IAM
// Credentials generateAccessToken and caches each until shortly before it
// expires. Source: IAM Service Account Credentials REST reference,
// projects.serviceAccounts.generateAccessToken (POST, name
// projects/-/serviceAccounts/EMAIL, body scope[] and lifetime; needs
// iam.serviceAccounts.getAccessToken on the reader), checked 2026-12.
type impersonated struct {
	hc       *http.Client // authorized with the base credential
	endpoint string
	reader   string

	mu    sync.Mutex
	scope string
	tok   *oauth2.Token
	mints int // for tests
}

func (s *impersonated) Token() (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tok != nil && time.Until(s.tok.Expiry) > time.Minute {
		return s.tok, nil
	}
	body, _ := json.Marshal(map[string]any{"scope": []string{s.scope}, "lifetime": "3600s"})
	u := s.endpoint + "/v1/projects/-/serviceAccounts/" + url.PathEscape(s.reader) + ":generateAccessToken"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("generateAccessToken request failed: %s", redact(err.Error()))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, parseAPIError(resp.StatusCode, data)
	}
	var out struct {
		AccessToken string    `json:"accessToken"`
		ExpireTime  time.Time `json:"expireTime"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.AccessToken == "" {
		return nil, errors.New("generateAccessToken returned no token")
	}
	if out.ExpireTime.IsZero() {
		out.ExpireTime = time.Now().Add(55 * time.Minute)
	}
	s.mints++
	s.tok = &oauth2.Token{AccessToken: out.AccessToken, TokenType: "Bearer", Expiry: out.ExpireTime}
	return s.tok, nil
}

// widen switches to the cloud-platform scope and drops the cached token. It
// reports false if the scope was already cloud-platform.
func (s *impersonated) widen() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.scope == ScopeFull {
		return false
	}
	s.scope, s.tok = ScopeFull, nil
	return true
}

// authTransport adds the bearer token and, when set, the quota project
// header (x-goog-user-project) to each request.
type authTransport struct {
	src   oauth2.TokenSource
	quota string
	next  http.RoundTripper
}

func (t *authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tok, err := t.src.Token()
	if err != nil {
		return nil, err
	}
	r2 := r.Clone(r.Context())
	r2.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	if t.quota != "" {
		r2.Header.Set("X-Goog-User-Project", t.quota)
	}
	return t.next.RoundTrip(r2)
}

func authorized(src oauth2.TokenSource, quota string, plain *http.Client) *http.Client {
	next := http.DefaultTransport
	if plain != nil && plain.Transport != nil {
		next = plain.Transport
	}
	return &http.Client{Transport: &authTransport{src: src, quota: quota, next: next}, Timeout: 60 * time.Second}
}

// session is an authorized client for one scope plus how it was obtained.
type session struct {
	hc       *http.Client
	identity Identity
	imp      *impersonated // nil unless impersonating
}

// newSession decides which identity reads. If the base credential is the
// reader (a VM or Cloud Run service with the reader attached), it is used as
// it is. Otherwise the base credential mints a read-only token for the
// reader. No key file is created or needed.
func newSession(ctx context.Context, b *base, reader, quota, iamCredentials string, plain *http.Client) (*session, error) {
	id := Identity{Reader: reader, Base: b.describe(), BaseEmail: b.email, KeyFile: b.kind == "service_account"}
	if b.isReader(reader) {
		id.Reader, id.Mode = b.email, "attached"
		if b.kind != "metadata" {
			id.Mode = "direct"
			id.Base = b.describe() + " " + b.email
		}
		return &session{hc: authorized(b.src, quota, plain), identity: id}, nil
	}
	if reader == "" {
		return nil, errors.New("no reader service account configured: set it, or give the scope as a project so the default " + ReaderName + "@PROJECT.iam.gserviceaccount.com applies")
	}
	imp := &impersonated{hc: authorized(b.src, b.quotaProj, plain), endpoint: iamCredentials, reader: reader, scope: ScopeReadOnly}
	id.Mode = "impersonated"
	return &session{hc: authorized(imp, quota, plain), identity: id, imp: imp}, nil
}

// impersonationFix explains a generateAccessToken failure.
func impersonationFix(err error, reader string) (detail, fix string) {
	var ae *apiError
	if errors.As(err, &ae) {
		switch {
		case ae.Reason == "SERVICE_DISABLED" || ae.Reason == "accessNotConfigured":
			return "the IAM Service Account Credentials API is not enabled, so no token can be minted for " + reader,
				"gcloud services enable iamcredentials.googleapis.com --project READER_PROJECT"
		case ae.HTTPStatus == http.StatusForbidden:
			return "your credentials may not mint tokens for " + reader + " (needs iam.serviceAccounts.getAccessToken)",
				"gcloud iam service-accounts add-iam-policy-binding " + reader + " --member user:YOU@example.com --role roles/iam.serviceAccountTokenCreator"
		case ae.HTTPStatus == http.StatusNotFound:
			return "reader service account " + reader + " does not exist", "run scripts/gcp-setup.sh, or correct the reader email"
		case ae.HTTPStatus == http.StatusUnauthorized:
			return "base credentials rejected (HTTP 401)", ADCFix
		}
	}
	return "cannot mint a token for " + reader + ": " + redact(err.Error()), ""
}

func lookGcloud() (string, error) { return exec.LookPath("gcloud") }
