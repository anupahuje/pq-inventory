package github

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"sync"
)

// Optional webhook receiver. It is off unless the user turns the App's
// webhook on (the manifest creates it inactive). A delivery is accepted only
// when its X-Hub-Signature-256 matches the body under the webhook secret of
// a known connection; then the connection is rescanned. The payload is not
// parsed or stored.

const maxWebhookBody = 25 << 20 // GitHub caps payloads at 25 MB

// rescanEvents are the deliveries that change what an inventory would find.
var rescanEvents = map[string]bool{
	"push": true, "repository": true, "installation_repositories": true,
}

// registry maps connections to App ids, so a delivery (which names the App
// in X-GitHub-Hook-Installation-Target-ID) can be matched to a connection.
// It is filled when a connection is created by the manifest flow and each
// time the server builds a connector.
var registry = &connRegistry{apps: map[string]string{}}

type connRegistry struct {
	mu   sync.Mutex
	apps map[string]string // connection id -> app id
}

func (r *connRegistry) add(connID, appID string) {
	if connID == "" || appID == "" {
		return
	}
	r.mu.Lock()
	r.apps[connID] = appID
	r.mu.Unlock()
}

// candidates returns the connections of appID, or every App connection when
// the delivery does not name its App.
func (r *connRegistry) candidates(appID string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for id, app := range r.apps {
		if appID == "" || app == appID {
			out = append(out, id)
		}
	}
	return out
}

// verifySignature checks an X-Hub-Signature-256 header ("sha256=<hex>")
// against HMAC-SHA256(secret, body) in constant time. An empty secret or
// header never verifies.
func verifySignature(secret string, body []byte, header string) bool {
	if secret == "" {
		return false
	}
	hexSig, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return false
	}
	got, err := hex.DecodeString(hexSig)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

func (f *flow) webhook(w http.ResponseWriter, r *http.Request) {
	sig := r.Header.Get("X-Hub-Signature-256")
	if sig == "" || f.d.Secrets == nil {
		http.Error(w, "signature required", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBody))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	appID := ""
	if r.Header.Get("X-GitHub-Hook-Installation-Target-Type") == "integration" {
		appID = r.Header.Get("X-GitHub-Hook-Installation-Target-ID")
	}
	connID := ""
	for _, id := range registry.candidates(appID) {
		secret, err := f.d.Secrets.Get(id, secretWebhookSecret)
		if err == nil && verifySignature(secret, body, sig) {
			connID = id
			break
		}
	}
	if connID == "" {
		http.Error(w, "signature does not match", http.StatusUnauthorized)
		return
	}
	if rescanEvents[r.Header.Get("X-GitHub-Event")] {
		f.rescan(connID)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.WriteHeader(http.StatusNoContent) // ping and anything else: verified, ignored
}
