package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// GitHub App authentication. The App's private key signs a short-lived JWT
// (RS256); the JWT is exchanged for an installation access token, which is
// what every read uses. Neither is ever written to an asset, note, error or
// log.

const (
	jwtBackdate   = 60 * time.Second // iat is set in the past to allow for clock drift
	jwtLifetime   = 9 * time.Minute  // GitHub's maximum is 10 minutes
	tokenRenewGap = 5 * time.Minute  // installation tokens are renewed this long before they expire
)

var digits = regexp.MustCompile(`^[0-9]{1,20}$`)

// parseAppKey reads the PEM private key GitHub generates for an App (PKCS#1;
// PKCS#8 is accepted too). Errors never quote the input.
func parseAppKey(pemText string) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode([]byte(strings.TrimSpace(pemText)))
	if blk == nil {
		return nil, errors.New("the stored GitHub App private key is not PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	k8, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("the stored GitHub App private key could not be parsed")
	}
	k, ok := k8.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("the stored GitHub App private key is not an RSA key")
	}
	return k, nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// appJWT signs the JWT that authenticates as the App itself.
func appJWT(key *rsa.PrivateKey, appID string, now time.Time) (string, error) {
	header := b64url([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{
		"iat": now.Add(-jwtBackdate).Unix(),
		"exp": now.Add(jwtLifetime).Unix(),
		"iss": appID,
	})
	if err != nil {
		return "", err
	}
	signing := header + "." + b64url(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", errors.New("could not sign the GitHub App JWT")
	}
	return signing + "." + b64url(sig), nil
}

// installation is what GitHub returns for an App installation.
type installation struct {
	ID      int64 `json:"id"`
	Account struct {
		Login string `json:"login"`
	} `json:"account"`
	Permissions         map[string]string `json:"permissions"`
	RepositorySelection string            `json:"repository_selection"`
	SuspendedAt         *string           `json:"suspended_at"`
}

type cachedToken struct {
	token   string
	expires time.Time
}

// tokenCache holds installation tokens across connector instances, so a new
// Connector for the same installation does not mint a new token.
var tokenCache = struct {
	sync.Mutex
	m map[string]cachedToken
}{m: map[string]cachedToken{}}

// appAuth authenticates as one installation of a GitHub App.
type appAuth struct {
	appID string
	key   *rsa.PrivateKey
	org   string
	jwtc  *client // sends the App JWT; used for /app/... only
	now   func() time.Time

	mu             sync.Mutex
	installationID string
	inst           *installation
	issued         []string // every JWT and token handed out, for redaction
}

// newAppAuth builds the authenticator. base and hc are the API base URL and
// HTTP client.
func newAppAuth(opt Options, appID, installationID string, key *rsa.PrivateKey) (*appAuth, error) {
	if !digits.MatchString(appID) {
		return nil, errors.New("github: the stored App id is not a number")
	}
	if installationID != "" && !digits.MatchString(installationID) {
		return nil, errors.New("github: the stored installation id is not a number")
	}
	a := &appAuth{appID: appID, key: key, org: strings.TrimSpace(opt.Org), installationID: installationID, now: time.Now}
	jc, err := newClient(Options{BaseURL: opt.BaseURL, HTTP: opt.HTTP})
	if err != nil {
		return nil, err
	}
	jc.auth = func(context.Context) (string, error) {
		j, err := appJWT(a.key, a.appID, a.now())
		if err != nil {
			return "", err
		}
		a.remember(j)
		return j, nil
	}
	jc.known = a.known
	a.jwtc = jc
	return a, nil
}

func (a *appAuth) remember(v string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.issued) > 64 {
		a.issued = a.issued[len(a.issued)-32:]
	}
	a.issued = append(a.issued, v)
}

func (a *appAuth) known() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.issued...)
}

// errNotInstalled means the App exists but is not installed on the org.
var errNotInstalled = errors.New("the GitHub App is not installed on the organization yet")

// installationInfo returns the installation, looking it up by organization
// (GET /app/installations) when no installation id is stored.
func (a *appAuth) installationInfo(ctx context.Context) (*installation, error) {
	a.mu.Lock()
	id, inst := a.installationID, a.inst
	a.mu.Unlock()
	if inst != nil {
		return inst, nil
	}
	if id != "" {
		var got installation
		if _, err := a.jwtc.get(ctx, "/app/installations/"+id, &got); err != nil {
			if statusOf(err) == http.StatusNotFound {
				return nil, errNotInstalled
			}
			return nil, err
		}
		inst = &got
	} else {
		err := paginate(ctx, a.jwtc, "/app/installations", func(page []installation) bool {
			for i := range page {
				if strings.EqualFold(page[i].Account.Login, a.org) {
					inst = &page[i]
					return false
				}
			}
			return true
		})
		if err != nil {
			return nil, err
		}
		if inst == nil {
			return nil, errNotInstalled
		}
	}
	a.mu.Lock()
	a.inst = inst
	a.installationID = fmt.Sprint(inst.ID)
	a.mu.Unlock()
	return inst, nil
}

func (a *appAuth) cacheKey(id string) string {
	return a.jwtc.base.String() + "|" + a.appID + "|" + id
}

// token returns an installation access token, minting one (POST
// /app/installations/{id}/access_tokens) only when none is cached or the
// cached one expires within five minutes.
func (a *appAuth) token(ctx context.Context) (string, error) {
	inst, err := a.installationInfo(ctx)
	if err != nil {
		return "", err
	}
	id := fmt.Sprint(inst.ID)
	key := a.cacheKey(id)
	tokenCache.Lock()
	defer tokenCache.Unlock()
	if c, ok := tokenCache.m[key]; ok && a.now().Before(c.expires.Add(-tokenRenewGap)) {
		a.remember(c.token)
		return c.token, nil
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if _, err := a.jwtc.send(ctx, http.MethodPost, a.jwtc.url("/app/installations/"+id+"/access_tokens", nil), &out); err != nil {
		return "", err
	}
	if out.Token == "" {
		return "", errors.New("GitHub returned no installation token")
	}
	if out.ExpiresAt.IsZero() {
		out.ExpiresAt = a.now().Add(time.Hour)
	}
	a.remember(out.Token)
	tokenCache.m[key] = cachedToken{token: out.Token, expires: out.ExpiresAt}
	return out.Token, nil
}

// forget drops the cached token, e.g. after GitHub rejects it.
func (a *appAuth) forget() {
	a.mu.Lock()
	id := a.installationID
	a.mu.Unlock()
	tokenCache.Lock()
	delete(tokenCache.m, a.cacheKey(id))
	tokenCache.Unlock()
}

// client returns an API client that authenticates as the installation.
func (a *appAuth) client(opt Options) (*client, error) {
	c, err := newClient(Options{BaseURL: opt.BaseURL, HTTP: opt.HTTP})
	if err != nil {
		return nil, err
	}
	c.auth = a.token
	c.known = a.known
	return c, nil
}

// installationRepos lists the repositories the installation can read (GET
// /installation/repositories).
func installationRepos(ctx context.Context, c *client, maxRepos int) ([]repo, bool, error) {
	type page struct {
		TotalCount   int    `json:"total_count"`
		Repositories []repo `json:"repositories"`
	}
	var out []repo
	truncated := false
	err := paginateAs(ctx, c, "/installation/repositories", func(p *page) bool {
		for _, r := range p.Repositories {
			if len(out) >= maxRepos {
				truncated = true
				return false
			}
			out = append(out, r)
		}
		return len(p.Repositories) > 0
	})
	return out, truncated, err
}
