// Package github inventories public-key cryptography in a GitHub
// organization through the REST API: repository deploy keys, members' public
// SSH and GPG keys, signing steps in workflow files, signature files on
// releases, and (in the connector) the code and dependency manifests of each
// repository's default branch, read from its archive in memory.
//
// There are two ways in. Scan and Check take a token (the CLI's
// `scan --github`). The connector kind "github" (connector.go) authenticates
// as the user's own private GitHub App, created through the manifest flow
// (manifest.go), and falls back to a fine-grained token.
//
// The collector is read-only. It sends only GET requests, apart from the two
// token exchanges GitHub requires of an App (manifest conversion and
// installation access tokens). It never logs or emits a token, private key
// or secret, and stops (with a note) when the rate limit runs out.
package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// DefaultBaseURL is the public GitHub REST API.
const DefaultBaseURL = "https://api.github.com"

const (
	defaultMaxRepos = 200
	maxMembers      = 1000
	maxBody         = 8 << 20
	perPage         = 100
	lowRateLimit    = 500
)

// Options configures a scan.
type Options struct {
	Org      string
	Token    string
	BaseURL  string // default https://api.github.com; overridable for tests or GitHub Enterprise Server
	MaxRepos int    // default 200
	HTTP     *http.Client
	// Deep also reads each repository's releases (signature files), its
	// default-branch archive (code and dependency manifests, scanned in
	// memory) and members' SSH authentication keys. The connector sets it;
	// the v0.1 CLI path leaves it off.
	Deep bool
	// Exclude holds glob patterns for the code scan (see repo.Options).
	// Empty means repo.DefaultExcludes.
	Exclude []string
}

// TokenFromEnv finds a token without printing it: GITHUB_TOKEN, then
// GH_TOKEN, then `gh auth token`. source names where it came from.
func TokenFromEnv(ctx context.Context) (token, source string) {
	for _, k := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v, k
		}
	}
	if _, err := exec.LookPath("gh"); err != nil {
		return "", ""
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gh", "auth", "token")
	cmd.Stderr = io.Discard
	out, err := cmd.Output()
	if err != nil {
		return "", ""
	}
	if v := strings.TrimSpace(string(out)); v != "" {
		return v, "gh auth token"
	}
	return "", ""
}

// apiError is a non-2xx response. It never contains the token.
type apiError struct {
	Method      string // empty means GET
	Status      int
	Path        string
	RateLimited bool
	Reset       time.Time
}

func (e *apiError) Error() string {
	if e.Method != "" && e.Method != http.MethodGet {
		return fmt.Sprintf("%s %s: HTTP %d", e.Method, e.Path, e.Status)
	}
	if e.RateLimited {
		if !e.Reset.IsZero() {
			return fmt.Sprintf("GitHub API rate limit reached (GET %s); resets at %s", e.Path, e.Reset.UTC().Format(time.RFC3339))
		}
		return fmt.Sprintf("GitHub API rate limit reached (GET %s)", e.Path)
	}
	return fmt.Sprintf("GET %s: HTTP %d", e.Path, e.Status)
}

func statusOf(err error) int {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

func isRateLimited(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.RateLimited
}

type client struct {
	base  *url.URL
	token string
	http  *http.Client
	// auth, when set, supplies the bearer value for each request instead of
	// token (a GitHub App: an installation token that is renewed, or the App
	// JWT). known lists every value auth has handed out, for redaction.
	auth  func(ctx context.Context) (string, error)
	known func() []string
}

func newClient(opt Options) (*client, error) {
	raw := opt.BaseURL
	if raw == "" {
		raw = DefaultBaseURL
	}
	u, err := url.Parse(strings.TrimSuffix(raw, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("invalid GitHub API base URL %q", raw)
	}
	hc := opt.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &client{base: u, token: opt.Token, http: hc}, nil
}

// redact removes the token from a string, in case any library error ever
// echoes it.
func (c *client) redact(s string) string {
	if c.token != "" {
		s = strings.ReplaceAll(s, c.token, "[redacted]")
	}
	if c.known != nil {
		for _, v := range c.known() {
			if v != "" {
				s = strings.ReplaceAll(s, v, "[redacted]")
			}
		}
	}
	return s
}

func (c *client) cleanErr(err error) error {
	if err == nil {
		return nil
	}
	var ae *apiError
	if errors.As(err, &ae) {
		return err
	}
	return errors.New(c.redact(err.Error()))
}

// sameOrigin reports whether u is under the API base, so the token is never
// sent to another host (e.g. through a crafted pagination link).
func (c *client) sameOrigin(u *url.URL) bool {
	return u.Scheme == c.base.Scheme && u.Host == c.base.Host && strings.HasPrefix(u.Path, c.base.Path)
}

// do performs one GET. full must be under the API base.
func (c *client) do(ctx context.Context, full *url.URL, v any) (http.Header, error) {
	return c.send(ctx, http.MethodGet, full, v)
}

// bearer returns the credential for one request.
func (c *client) bearer(ctx context.Context) (string, error) {
	if c.auth != nil {
		return c.auth(ctx)
	}
	return c.token, nil
}

// newRequest builds an authenticated request to the API. It refuses any URL
// outside the API base, so a credential never goes to another host.
func (c *client) newRequest(ctx context.Context, method string, full *url.URL) (*http.Request, error) {
	if !c.sameOrigin(full) {
		return nil, fmt.Errorf("refusing to request %s://%s: not the configured GitHub API", full.Scheme, full.Host)
	}
	tok, err := c.bearer(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, full.String(), nil)
	if err != nil {
		return nil, c.cleanErr(err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "pq-inventory")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return req, nil
}

// errorFor turns a non-2xx response into an apiError. The body is never
// read into it.
func (c *client) errorFor(resp *http.Response, full *url.URL) *apiError {
	ae := &apiError{Status: resp.StatusCode, Path: strings.TrimPrefix(full.Path, c.base.Path)}
	if resp.StatusCode == http.StatusTooManyRequests ||
		(resp.StatusCode == http.StatusForbidden && (resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "")) {
		ae.RateLimited = true
		if n, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil && n > 0 {
			ae.Reset = time.Unix(n, 0)
		}
	}
	return ae
}

// send performs one request. The only method other than GET that callers
// use is the POST that exchanges the App JWT for an installation token.
func (c *client) send(ctx context.Context, method string, full *url.URL, v any) (http.Header, error) {
	if method != http.MethodGet && !(method == http.MethodPost && strings.HasSuffix(full.Path, "/access_tokens")) {
		return nil, fmt.Errorf("refusing %s %s: the collector is read-only", method, full.Path)
	}
	req, err := c.newRequest(ctx, method, full)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, c.cleanErr(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return resp.Header, c.cleanErr(err)
	}
	relPath := strings.TrimPrefix(full.Path, c.base.Path)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		ae := c.errorFor(resp, full)
		ae.Method = method
		return resp.Header, ae
	}
	if v != nil {
		if err := json.Unmarshal(body, v); err != nil {
			// The decode error is not wrapped: it can quote response bytes.
			return resp.Header, fmt.Errorf("%s %s: response is not the expected JSON", method, relPath)
		}
	}
	return resp.Header, nil
}

// url joins an already-escaped path to the base URL.
func (c *client) url(path string, q url.Values) *url.URL {
	u, err := url.Parse(c.base.Scheme + "://" + c.base.Host + c.base.EscapedPath() + path)
	if err != nil {
		u = &url.URL{Scheme: c.base.Scheme, Host: c.base.Host, Path: c.base.Path + "/invalid"}
	}
	if q != nil {
		u.RawQuery = q.Encode()
	}
	return u
}

func (c *client) get(ctx context.Context, path string, v any) (http.Header, error) {
	return c.do(ctx, c.url(path, nil), v)
}

// paginate GETs path with per_page=100 and follows rel="next" links. each
// receives one page; returning false stops.
func paginate[T any](ctx context.Context, c *client, path string, each func([]T) bool) error {
	return paginateAs(ctx, c, path, func(page *[]T) bool { return each(*page) })
}

// paginateAs is paginate for endpoints whose page is an object wrapping the
// list ({"total_count": 1, "repositories": [...]}).
func paginateAs[P any](ctx context.Context, c *client, path string, each func(*P) bool) error {
	next := c.url(path, url.Values{"per_page": {strconv.Itoa(perPage)}})
	for next != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		page := new(P)
		h, err := c.do(ctx, next, page)
		if err != nil {
			return err
		}
		if !each(page) {
			return nil
		}
		next = nil
		if link := nextLink(h.Get("Link")); link != "" {
			u, err := url.Parse(link)
			if err != nil {
				return fmt.Errorf("GET %s: bad pagination link", path)
			}
			if !c.sameOrigin(u) {
				return fmt.Errorf("GET %s: pagination link points outside the GitHub API, not followed", path)
			}
			next = u
		}
	}
	return nil
}

// nextLink extracts the rel="next" URL from an RFC 8288 Link header.
func nextLink(h string) string {
	for _, part := range strings.Split(h, ",") {
		segs := strings.Split(part, ";")
		if len(segs) < 2 {
			continue
		}
		target := strings.TrimSpace(segs[0])
		if !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") {
			continue
		}
		for _, p := range segs[1:] {
			p = strings.TrimSpace(p)
			if p == `rel="next"` || p == "rel=next" {
				return target[1 : len(target)-1]
			}
		}
	}
	return ""
}

func esc(s string) string { return url.PathEscape(s) }

// escPath escapes each segment of a slash-separated path.
func escPath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

type repo struct {
	Name          string   `json:"name"`
	FullName      string   `json:"full_name"`
	Archived      bool     `json:"archived"`
	Disabled      bool     `json:"disabled"`
	Fork          bool     `json:"fork"`
	Private       bool     `json:"private"`
	Visibility    string   `json:"visibility"`
	DefaultBranch string   `json:"default_branch"`
	Size          *int64   `json:"size"` // kilobytes; 0 means an empty repository
	Topics        []string `json:"topics"`
	Owner         struct {
		Login string `json:"login"`
	} `json:"owner"`
}

func (r repo) owner() string {
	if r.Owner.Login != "" {
		return r.Owner.Login
	}
	if o, _, ok := strings.Cut(r.FullName, "/"); ok {
		return o
	}
	return ""
}

func (r repo) full() string {
	if r.FullName != "" {
		return r.FullName
	}
	return r.owner() + "/" + r.Name
}

// scanner carries state for one Scan.
type scanner struct {
	c       *client
	org     string
	deep    bool
	exclude []string

	assets []asset.CryptoAsset
	notes  []asset.Note
	seen   map[string]bool
	now    time.Time
	topics map[string][]string // repo full name -> topics
}

func (s *scanner) emit(a asset.CryptoAsset) {
	a.Source = asset.SourceGitHub
	if a.Exposure == "" {
		a.Exposure = asset.ExposureInternet
	}
	if a.Product == "" {
		a.Product = productOf(a)
	}
	if login, ok := strings.CutPrefix(a.Location, "github:user/"); ok && a.Owner == "" {
		a.Owner = "@" + strings.SplitN(login, "/", 2)[0]
	}
	a.Evidence.ObservedAt = s.now
	s.add(a)
}

// add tags an asset from its repository's topics, fills its ID and records
// it once. Assets from the code and package scanners come here directly, so
// they keep their own Source.
func (s *scanner) add(a asset.CryptoAsset) {
	for _, t := range TopicTags(s.topics[a.Attributes["repo"]]) {
		a.AddTag(t, "repository topic")
	}
	a.Finalize()
	if s.seen[a.ID] {
		return
	}
	s.seen[a.ID] = true
	s.assets = append(s.assets, a)
}

func (s *scanner) note(target, probe, detail string) {
	s.notes = append(s.notes, asset.Note{Target: target, Probe: probe, Detail: s.c.redact(detail)})
}

func (s *scanner) target() string { return "github:" + s.org }

// Scan inventories the organization. Missing access produces notes, not
// errors; an error means the organization itself could not be listed.
func Scan(ctx context.Context, opt Options) ([]asset.CryptoAsset, []asset.Note, error) {
	org := strings.TrimSpace(opt.Org)
	if org == "" {
		return nil, nil, errors.New("github: no organization given")
	}
	if opt.Token == "" {
		return nil, []asset.Note{{Target: "github:" + org, Probe: "token",
			Detail: "skipped: no GitHub token (set GITHUB_TOKEN or GH_TOKEN, or run gh auth login)"}}, nil
	}
	c, err := newClient(opt)
	if err != nil {
		return nil, nil, err
	}
	return scanWith(ctx, c, org, opt, func(ctx context.Context, max int) ([]repo, bool, error) {
		return listRepos(ctx, c, org, max)
	})
}

// scanWith runs a scan with a ready client. list returns the repositories
// in scope: the organization's (token) or the installation's (GitHub App).
func scanWith(ctx context.Context, c *client, org string, opt Options,
	list func(ctx context.Context, max int) ([]repo, bool, error)) ([]asset.CryptoAsset, []asset.Note, error) {
	maxRepos := opt.MaxRepos
	if maxRepos <= 0 {
		maxRepos = defaultMaxRepos
	}
	s := &scanner{c: c, org: org, deep: opt.Deep, exclude: opt.Exclude,
		seen: map[string]bool{}, now: time.Now().UTC(), topics: map[string][]string{}}

	repos, truncated, err := list(ctx, maxRepos)
	if err != nil {
		if isRateLimited(err) {
			s.note(s.target(), "rate-limit", err.Error()+"; nothing scanned")
			return nil, s.notes, nil
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, s.notes, err
		}
		switch statusOf(err) {
		case http.StatusNotFound:
			return nil, s.notes, fmt.Errorf("github: organization %q not found or not visible to this token", org)
		case http.StatusUnauthorized:
			return nil, s.notes, errors.New("github: token rejected (HTTP 401)")
		}
		return nil, s.notes, fmt.Errorf("github: list repositories: %s", c.redact(err.Error()))
	}
	for _, r := range repos {
		s.topics[r.full()] = r.Topics
	}
	if truncated {
		s.note(s.target(), "repos", fmt.Sprintf("stopped after %d repositories (MaxRepos); raise the limit to scan the rest", maxRepos))
	}

	if err := s.scanRepos(ctx, repos); err != nil {
		return s.assets, s.finish(err), nil
	}
	if err := s.scanMembers(ctx); err != nil {
		return s.assets, s.finish(err), nil
	}
	if len(s.assets) == 0 {
		what := "no deploy keys, member signing keys or workflow signing steps found"
		if s.deep {
			what = "no deploy keys, member keys, signing steps, release signatures or cryptography in code found"
		}
		s.note(s.target(), "summary", fmt.Sprintf("scanned %d repositories and the organization's members: %s", len(repos), what))
	}
	return s.assets, s.notes, nil
}

// finish turns a stopping error (rate limit, cancellation) into a note.
func (s *scanner) finish(err error) []asset.Note {
	switch {
	case isRateLimited(err):
		s.note(s.target(), "rate-limit", err.Error()+"; results are partial")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		s.note(s.target(), "scan", "stopped: "+err.Error()+"; results are partial")
	default:
		s.note(s.target(), "scan", "stopped: "+err.Error())
	}
	return s.notes
}

// stopping reports errors that must end the whole scan.
func stopping(err error) bool {
	return isRateLimited(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func listRepos(ctx context.Context, c *client, org string, maxRepos int) ([]repo, bool, error) {
	var out []repo
	truncated := false
	err := paginate(ctx, c, "/orgs/"+esc(org)+"/repos", func(page []repo) bool {
		for _, r := range page {
			if len(out) >= maxRepos {
				truncated = true
				return false
			}
			out = append(out, r)
		}
		return true
	})
	return out, truncated, err
}

func (s *scanner) scanRepos(ctx context.Context, repos []repo) error {
	var unreadable []string
	for _, r := range repos {
		if err := ctx.Err(); err != nil {
			return err
		}
		denied, err := s.deployKeys(ctx, r)
		if err != nil {
			if stopping(err) {
				return err
			}
			s.note("github:"+r.full(), "deploy-keys", err.Error())
		}
		if denied {
			unreadable = append(unreadable, r.full())
		}
		// With the archive in memory, workflow files are read from it and
		// the contents API is not called.
		fromTree := false
		if s.deep {
			if err := s.releases(ctx, r); err != nil {
				if stopping(err) {
					return err
				}
				s.note("github:"+r.full(), "releases", err.Error())
			}
			var err error
			if fromTree, err = s.code(ctx, r); err != nil {
				if stopping(err) {
					return err
				}
				s.note("github:"+r.full(), "code", err.Error())
			}
		}
		if fromTree {
			continue
		}
		if err := s.workflows(ctx, r); err != nil {
			if stopping(err) {
				return err
			}
			s.note("github:"+r.full(), "workflows", err.Error())
		}
	}
	const perRepoNotes = 5
	switch {
	case len(unreadable) == 0:
	case len(unreadable) <= perRepoNotes:
		for _, r := range unreadable {
			s.note("github:"+r, "deploy-keys", "deploy keys not readable: token needs admin on the repository (classic: repo scope; fine-grained token or GitHub App: Administration read)")
		}
	default:
		s.note(s.target(), "deploy-keys", fmt.Sprintf("deploy keys not readable for %d repos: token needs admin on the repo (classic: repo scope; fine-grained: Administration read). First: %s",
			len(unreadable), strings.Join(unreadable[:perRepoNotes], ", ")))
	}
	return nil
}

// Check reports what would stop or limit a scan, using read-only calls. It
// returns human-readable problems; an empty slice means ready.
func Check(ctx context.Context, opt Options) []string {
	org := strings.TrimSpace(opt.Org)
	if opt.Token == "" {
		return []string{"no GitHub token: set GITHUB_TOKEN or GH_TOKEN, or log in with `gh auth login`"}
	}
	if org == "" {
		return []string{"no GitHub organization given"}
	}
	c, err := newClient(opt)
	if err != nil {
		return []string{err.Error()}
	}
	var problems []string
	h, err := c.get(ctx, "/orgs/"+esc(org), nil)
	if err != nil {
		switch {
		case isRateLimited(err):
			return []string{err.Error()}
		case statusOf(err) == http.StatusNotFound:
			return []string{fmt.Sprintf("organization %q not found or not visible to this token", org)}
		case statusOf(err) == http.StatusUnauthorized:
			return []string{"GitHub token rejected (HTTP 401): it may be expired or revoked"}
		}
		return []string{"cannot read organization: " + c.redact(err.Error())}
	}
	if rem, err := strconv.Atoi(h.Get("X-RateLimit-Remaining")); err == nil && rem < lowRateLimit {
		msg := fmt.Sprintf("rate limit low: %d requests left", rem)
		if n, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil && n > 0 {
			msg += ", resets at " + time.Unix(n, 0).UTC().Format(time.RFC3339)
		}
		problems = append(problems, msg+" (a scan needs roughly 2 + 3 per repository + 2 per member)")
	}
	// Classic tokens list their scopes; fine-grained tokens do not.
	if scopesHdr, ok := h[http.CanonicalHeaderKey("X-OAuth-Scopes")]; ok {
		scopes := map[string]bool{}
		for _, sc := range strings.Split(strings.Join(scopesHdr, ","), ",") {
			scopes[strings.TrimSpace(sc)] = true
		}
		if !scopes["repo"] {
			problems = append(problems, "classic token lacks the repo scope: deploy keys and private repositories cannot be read")
		}
		if !scopes["read:org"] && !scopes["admin:org"] && !scopes["write:org"] {
			problems = append(problems, "classic token lacks read:org: only public organization members are listed")
		}
	}
	var first []repo
	h2 := c.url("/orgs/"+esc(org)+"/repos", url.Values{"per_page": {"1"}})
	if _, err := c.do(ctx, h2, &first); err != nil {
		return append(problems, "cannot list repositories: "+c.redact(err.Error()))
	}
	if len(first) == 0 {
		return append(problems, "no repositories visible in the organization")
	}
	r := first[0]
	if _, err := c.do(ctx, c.url("/repos/"+esc(r.owner())+"/"+esc(r.Name)+"/keys", url.Values{"per_page": {"1"}}), nil); err != nil {
		switch st := statusOf(err); {
		case isRateLimited(err):
			problems = append(problems, err.Error())
		case st == http.StatusForbidden || st == http.StatusNotFound:
			problems = append(problems, fmt.Sprintf("token cannot list deploy keys (tried %s): needs admin on each repository (classic: repo scope; fine-grained: Administration read)", r.full()))
		default:
			problems = append(problems, "deploy key check failed: "+c.redact(err.Error()))
		}
	}
	return problems
}

// productOf names what a GitHub asset is.
func productOf(a asset.CryptoAsset) string {
	switch {
	case a.Attributes["purpose"] == "deploy-key":
		return "GitHub deploy key"
	case a.Attributes["purpose"] == "user-ssh-key":
		return "GitHub SSH authentication key"
	case a.Attributes["purpose"] == "release-signing":
		return a.Attributes["tool"] + " (GitHub release)"
	case a.Attributes["tool"] != "":
		return a.Attributes["tool"] + " (GitHub Actions)"
	case strings.Contains(a.Location, "/gpg/"), strings.Contains(a.Location, "/gpg-"):
		return "GitHub GPG signing key"
	case strings.HasPrefix(a.Location, "github:user/"):
		return "GitHub signing key"
	}
	return "GitHub"
}

// TopicTags maps repository topics to priority tags. GitHub topics are
// lowercase with hyphens.
func TopicTags(topics []string) []string {
	var out []string
	for _, t := range topics {
		switch t {
		case "critical", "mission-critical", "tier-0", "tier-1", "tier0", "tier1":
			out = append(out, asset.TagCritical)
		case "long-lived-data", "data-retention", "regulated-data":
			out = append(out, asset.TagLongLivedData)
		case "widely-depended-on", "shared-library", "platform", "sdk":
			out = append(out, asset.TagWidelyDependedOn)
		}
	}
	return out
}
