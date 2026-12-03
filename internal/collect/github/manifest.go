package github

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/connector"
)

// The GitHub App manifest flow
// (docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest):
//
//  1. /connect/github/start renders a form that POSTs the manifest to
//     github.com/organizations/{org}/settings/apps/new?state=...
//  2. GitHub creates the App and redirects to /connect/github/callback with
//     a one-hour code, which is exchanged once at
//     POST /app-manifests/{code}/conversions for the App's id, slug, private
//     key, webhook secret and client secret.
//  3. The user installs the App; GitHub redirects to
//     /connect/github/installed with the installation id.
//
// The private key and both secrets go to connector.Secrets and nowhere else.

const (
	stateTTL          = 10 * time.Minute
	maxPendingStates  = 64
	homepageURL       = "https://github.com/mvdmanish4/pq-inventory"
	conversionMaxBody = 1 << 20
	// placeholderHookURL fills the manifest's required webhook URL when the
	// dashboard is not served on a public HTTPS address. The hook is created
	// inactive, so nothing is ever sent to it.
	placeholderHookURL = "https://example.com/pq-inventory-webhook-not-configured"
)

var (
	// GitHub logins: letters, digits and single hyphens, up to 39 characters.
	orgName  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)
	codeForm = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)
)

// pending is one flow in progress, keyed by its state value.
type pending struct {
	org     string
	conn    connector.Connection // set once the App exists (install step)
	expires time.Time
}

// flow serves the setup routes.
type flow struct {
	d      connector.Deps
	save   func(connector.Connection) (connector.Connection, error)
	rescan func(connID string)
	api    string // API base, e.g. https://api.github.com
	web    string // web base, e.g. https://github.com
	now    func() time.Time

	mu     sync.Mutex
	states map[string]pending
}

// Routes adds the manifest-flow handlers and the optional webhook receiver.
func Routes(mux *http.ServeMux, d connector.Deps, save func(connector.Connection) (connector.Connection, error), rescan func(connID string)) {
	newFlow(d, save, rescan, DefaultBaseURL, DefaultWebURL).register(mux)
}

func newFlow(d connector.Deps, save func(connector.Connection) (connector.Connection, error), rescan func(string), api, web string) *flow {
	if rescan == nil {
		rescan = func(string) {}
	}
	return &flow{d: d, save: save, rescan: rescan, api: strings.TrimSuffix(api, "/"), web: strings.TrimSuffix(web, "/"),
		now: time.Now, states: map[string]pending{}}
}

func (f *flow) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /connect/github/start", f.start)
	mux.HandleFunc("GET /connect/github/callback", f.callback)
	mux.HandleFunc("GET /connect/github/installed", f.installed)
	mux.HandleFunc("POST /webhooks/github", f.webhook)
}

func (f *flow) httpClient() *http.Client {
	if f.d.HTTP != nil {
		return f.d.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// newState stores p under a fresh unguessable value for ten minutes.
func (f *flow) newState(p pending) (string, error) {
	st, err := randomHex(24)
	if err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	for k, v := range f.states {
		if now.After(v.expires) {
			delete(f.states, k)
		}
	}
	if len(f.states) >= maxPendingStates {
		return "", errors.New("too many GitHub connections in progress; wait ten minutes")
	}
	p.expires = now.Add(stateTTL)
	f.states[st] = p
	return st, nil
}

// takeState returns and removes a state: each value works once.
func (f *flow) takeState(st string) (pending, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.states[st]
	if !ok {
		return pending{}, false
	}
	delete(f.states, st)
	if f.now().After(p.expires) {
		return pending{}, false
	}
	return p, true
}

// manifest is the GitHub App manifest. The App is private, read-only,
// subscribes to no events and has its webhook turned off.
type manifest struct {
	Name               string            `json:"name"`
	URL                string            `json:"url"`
	Description        string            `json:"description"`
	HookAttributes     hookAttributes    `json:"hook_attributes"`
	RedirectURL        string            `json:"redirect_url"`
	SetupURL           string            `json:"setup_url"`
	Public             bool              `json:"public"`
	DefaultPermissions map[string]string `json:"default_permissions"`
	DefaultEvents      []string          `json:"default_events"`
}

type hookAttributes struct {
	URL    string `json:"url"`
	Active bool   `json:"active"`
}

// publicHTTPS reports whether base is an https URL on a host GitHub could
// reach (not loopback, not a bare name).
func publicHTTPS(base string) bool {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" {
		return false
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast()
	}
	return strings.Contains(host, ".") && host != "localhost" && !strings.HasSuffix(host, ".localhost")
}

func (f *flow) base() string { return strings.TrimSuffix(f.d.BaseURL, "/") }

func (f *flow) manifest(suffix string, deployKeys bool) manifest {
	hook := placeholderHookURL
	if publicHTTPS(f.base()) {
		hook = f.base() + "/webhooks/github"
	}
	perms := map[string]string{}
	for _, p := range appPermissions {
		if p.name == "administration" && !deployKeys {
			continue
		}
		perms[p.name] = "read"
	}
	return manifest{
		Name:               "pq-inventory-" + suffix,
		URL:                homepageURL,
		Description:        "Read-only inventory of public-key cryptography for pq-inventory, running on your own machine.",
		HookAttributes:     hookAttributes{URL: hook, Active: false},
		RedirectURL:        f.base() + "/connect/github/callback",
		SetupURL:           f.base() + "/connect/github/installed",
		Public:             false,
		DefaultPermissions: perms,
		DefaultEvents:      []string{},
	}
}

var startPage = template.Must(template.New("start").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Create the pq-inventory GitHub App</title>
<meta name="referrer" content="no-referrer"></head>
<body style="font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem">
<h1>Create the read-only GitHub App</h1>
<p>Sending you to GitHub to create a private GitHub App in <strong>{{.Org}}</strong>. GitHub shows the permissions before anything is created.</p>
<form id="f" method="post" action="{{.Action}}">
<input type="hidden" name="manifest" value="{{.Manifest}}">
<button type="submit">Continue to GitHub</button>
</form>
<script nonce="{{.Nonce}}">document.getElementById("f").submit();</script>
</body></html>
`))

var messagePage = template.Must(template.New("msg").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{{.Title}}</title></head>
<body style="font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem">
<h1>{{.Title}}</h1><p>{{.Body}}</p><p><a href="/">Back to pq-inventory</a></p>
</body></html>
`))

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
}

func (f *flow) message(w http.ResponseWriter, status int, title, body string) {
	noStore(w)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = messagePage.Execute(w, map[string]string{"Title": title, "Body": body})
}

// start renders the form that posts the manifest to GitHub.
func (f *flow) start(w http.ResponseWriter, r *http.Request) {
	org := strings.TrimSpace(r.URL.Query().Get("org"))
	if !orgName.MatchString(org) || strings.Contains(org, "--") {
		f.message(w, http.StatusBadRequest, "Organization name needed",
			"Open /connect/github/start?org=<your organization's login>. A login has letters, digits and hyphens only.")
		return
	}
	if f.base() == "" {
		f.message(w, http.StatusInternalServerError, "Cannot start", "pq-inventory does not know its own address, so GitHub could not send you back.")
		return
	}
	state, err := f.newState(pending{org: org})
	if err != nil {
		f.message(w, http.StatusTooManyRequests, "Cannot start", err.Error())
		return
	}
	suffix, err1 := randomHex(3)
	nonce, err2 := randomHex(16)
	if err1 != nil || err2 != nil {
		f.message(w, http.StatusInternalServerError, "Cannot start", "no random numbers available")
		return
	}
	m, _ := json.Marshal(f.manifest(suffix, r.URL.Query().Get("deploy_keys") != "0"))
	action := f.web + "/organizations/" + url.PathEscape(org) + "/settings/apps/new?state=" + url.QueryEscape(state)
	noStore(w)
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; form-action "+f.web)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = startPage.Execute(w, map[string]any{"Org": org, "Action": action, "Manifest": string(m), "Nonce": nonce})
}

// conversion is the response of POST /app-manifests/{code}/conversions.
type conversion struct {
	ID            int64  `json:"id"`
	Slug          string `json:"slug"`
	PEM           string `json:"pem"`
	WebhookSecret string `json:"webhook_secret"`
	ClientSecret  string `json:"client_secret"`
	Owner         struct {
		Login string `json:"login"`
	} `json:"owner"`
}

// convert exchanges the one-time code. It sends no credential, and no part
// of the response body is ever put in an error.
func (f *flow) convert(ctx context.Context, code string) (*conversion, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.api+"/app-manifests/"+url.PathEscape(code)+"/conversions", nil)
	if err != nil {
		return nil, errors.New("could not build the request to GitHub")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "pq-inventory")
	resp, err := f.httpClient().Do(req)
	if err != nil {
		return nil, errors.New("could not reach GitHub to finish creating the App")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, conversionMaxBody))
	if err != nil {
		return nil, errors.New("could not read GitHub's answer")
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub did not accept the code (HTTP %d): it works once and for one hour", resp.StatusCode)
	}
	var c conversion
	if json.Unmarshal(body, &c) != nil || c.ID <= 0 || c.Slug == "" || !strings.Contains(c.PEM, "PRIVATE KEY") {
		return nil, errors.New("GitHub's answer did not contain an App id, slug and private key")
	}
	return &c, nil
}

// callback finishes App creation: state check, code exchange, store the
// secrets, save the connection, send the user to install the App.
func (f *flow) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, ok := f.takeState(q.Get("state"))
	if !ok {
		f.message(w, http.StatusBadRequest, "This link is not valid any more",
			"The request did not start from this pq-inventory, or it is older than ten minutes. Start again from the Connections page. If GitHub already created an App, delete it in the organization's settings first.")
		return
	}
	code := q.Get("code")
	if !codeForm.MatchString(code) {
		f.message(w, http.StatusBadRequest, "No code from GitHub", "GitHub did not send the code that completes App creation. Start again from the Connections page.")
		return
	}
	conv, err := f.convert(r.Context(), code)
	if err != nil {
		f.message(w, http.StatusBadGateway, "The App could not be completed", err.Error())
		return
	}
	if f.d.Secrets == nil || f.save == nil {
		f.message(w, http.StatusInternalServerError, "The App could not be stored", "pq-inventory has no secret store configured. Delete the new App in the organization's settings.")
		return
	}
	c, err := f.save(connector.Connection{Kind: "github", Name: p.org, Config: map[string]string{
		cfgOrg: p.org, cfgAppID: fmt.Sprint(conv.ID), cfgAppSlug: conv.Slug,
	}})
	if err != nil || c.ID == "" {
		f.message(w, http.StatusInternalServerError, "The connection could not be saved",
			"The App was created on GitHub but pq-inventory could not save the connection. Delete the App in the organization's settings and start again.")
		return
	}
	for _, s := range []struct{ name, value string }{
		{secretPrivateKey, conv.PEM}, {secretWebhookSecret, conv.WebhookSecret}, {secretClientSecret, conv.ClientSecret},
	} {
		if s.value == "" {
			continue
		}
		if err := f.d.Secrets.Set(c.ID, s.name, s.value); err != nil {
			f.message(w, http.StatusInternalServerError, "The App's key could not be stored",
				"pq-inventory could not write to the secret store (OS keychain or secrets file). Disconnect the organization, delete the App in the organization's settings, and start again.")
			return
		}
	}
	registry.add(c.ID, c.Config[cfgAppID])
	state, err := f.newState(pending{org: p.org, conn: c})
	install := f.web + "/apps/" + url.PathEscape(conv.Slug) + "/installations/new"
	if err == nil {
		install += "?state=" + url.QueryEscape(state)
	}
	noStore(w)
	http.Redirect(w, r, install, http.StatusFound)
}

// pendingInstall finds the connection an installation belongs to: by state
// when GitHub passed it back, else the only App created here that is still
// waiting for its installation.
func (f *flow) pendingInstall(state string) (connector.Connection, bool) {
	if state != "" {
		if p, ok := f.takeState(state); ok && p.conn.ID != "" {
			return p.conn, true
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var found []string
	for k, p := range f.states {
		if p.conn.ID != "" && !f.now().After(p.expires) {
			found = append(found, k)
		}
	}
	if len(found) != 1 {
		return connector.Connection{}, false
	}
	p := f.states[found[0]]
	delete(f.states, found[0])
	return p.conn, true
}

// installed records the installation id after GitHub confirms, as the App,
// that the installation is on the connection's organization. The id in the
// query string alone is not trusted.
func (f *flow) installed(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id := q.Get("installation_id")
	if q.Get("setup_action") == "request" || id == "" {
		f.message(w, http.StatusOK, "Waiting for an organization owner",
			"The installation was requested and an organization owner has to approve it. pq-inventory finds the installation by itself at the next scan after that.")
		return
	}
	if !digits.MatchString(id) {
		f.message(w, http.StatusBadRequest, "Not a valid installation", "The installation id is not a number.")
		return
	}
	c, ok := f.pendingInstall(q.Get("state"))
	if !ok {
		f.message(w, http.StatusOK, "Installation noted",
			"pq-inventory could not match this page to a connection it is setting up (the setup is older than ten minutes, or was restarted). Nothing is lost: it looks up the installation by itself at the next scan.")
		return
	}
	pemText, err := f.d.Secrets.Get(c.ID, secretPrivateKey)
	if err != nil || pemText == "" {
		f.message(w, http.StatusInternalServerError, "The App's key is missing", "The App's private key is not in the secret store. Disconnect the organization and connect it again.")
		return
	}
	key, err := parseAppKey(pemText)
	if err != nil {
		f.message(w, http.StatusInternalServerError, "The App's key is not usable", err.Error())
		return
	}
	auth, err := newAppAuth(Options{Org: c.Config[cfgOrg], BaseURL: f.api, HTTP: f.d.HTTP}, c.Config[cfgAppID], id, key)
	if err != nil {
		f.message(w, http.StatusInternalServerError, "The installation could not be checked", err.Error())
		return
	}
	inst, err := auth.installationInfo(r.Context())
	if err != nil {
		f.message(w, http.StatusBadGateway, "The installation could not be checked",
			"GitHub did not confirm installation "+id+" for this App. pq-inventory looks for the installation again at the next scan.")
		return
	}
	if !strings.EqualFold(inst.Account.Login, c.Config[cfgOrg]) {
		f.message(w, http.StatusBadRequest, "Installed on a different account",
			"The App was installed on "+inst.Account.Login+", not on "+c.Config[cfgOrg]+". Install it on "+c.Config[cfgOrg]+", or connect the other account separately.")
		return
	}
	cfg := map[string]string{}
	for k, v := range c.Config {
		cfg[k] = v
	}
	cfg[cfgInstallationID] = id
	c.Config = cfg
	if saved, err := f.save(c); err != nil {
		f.message(w, http.StatusInternalServerError, "The installation could not be saved", "pq-inventory could not save the connection. It looks up the installation by itself at the next scan.")
		return
	} else if saved.ID != "" {
		c = saved
	}
	f.rescan(c.ID)
	noStore(w)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
