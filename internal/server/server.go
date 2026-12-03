// Package server is `pq-inventory serve`: one local process that schedules
// the connectors, stores what they find in SQLite, keeps a history of
// snapshots and serves the dashboard on localhost.
//
// Polling is the truth: every connection is re-read on its interval, and
// the times of past runs live in the database, so a restart resumes the
// schedule. Webhooks that a connector mounts are only hints to run sooner.
//
// The server is read-only against every connected system, makes no
// outbound calls of its own (only the connectors do, to the systems the
// user connected), and removes secrets from results before they are
// written anywhere.
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/dashboard"
	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/mcpserver"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
	"github.com/mvdmanish4/pq-inventory/internal/secrets"
	"github.com/mvdmanish4/pq-inventory/internal/store"
)

// Defaults.
const (
	DefaultAddr    = "127.0.0.1:8765"
	DefaultProfile = "interim-2026-12"
	// MaxConcurrentRuns is how many connections are read at once.
	MaxConcurrentRuns = 3
	// OwnersFile, when present in the data directory, supplies the owners
	// rules (owner and tags by location) applied to every snapshot.
	OwnersFile = "pq-inventory.yaml"
	// MCPPath serves the read-only MCP server (streamable HTTP) for
	// coding agents, on the same localhost-only listener as the dashboard.
	MCPPath = "/mcp"
)

// Server is the local pq-inventory server. Set the exported fields, then
// call Run. It implements dashboard.Backend.
type Server struct {
	DataDir string // created with mode 0700 when missing
	Addr    string // default 127.0.0.1:8765
	Profile string // policy profile name or YAML path
	Version string

	// AllowRemote permits a non-loopback Addr. The dashboard has no
	// sign-in, so this exposes it to everyone who can reach the address.
	AllowRemote bool

	// Dashboard builds the handler mounted at "/". The command sets it to
	// dashboard.Handler; nil serves a one-line placeholder page.
	Dashboard func(dashboard.Backend, dashboard.Options) http.Handler

	// Log receives one line per event. Nil means os.Stderr.
	Log io.Writer
	// SecretsMode selects keychain or file storage. Empty means auto.
	SecretsMode secrets.Mode
	// Tick is how often the scheduler looks for due connections (30s).
	Tick time.Duration
	// RunTimeout bounds one collection run (30m).
	RunTimeout time.Duration
	// OnReady is called with the dashboard URL once the listener is up.
	OnReady func(url string)

	store   *store.Store
	secrets *secrets.Store
	profile *policy.Profile
	book    *fix.Book
	baseURL string

	ctx    context.Context // cancelled on Close; parent of every run
	cancel context.CancelFunc
	sem    chan struct{}
	wg     sync.WaitGroup

	mu      sync.Mutex
	running map[string]bool // connection id -> a worker owns it
	again   map[string]bool // a run was requested while one was in flight

	snapMu sync.Mutex // one snapshot build at a time
	opened bool
}

func (s *Server) logf(format string, args ...any) {
	w := s.Log
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintf(w, time.Now().Format("15:04:05")+" "+format+"\n", args...)
}

// Open prepares the data directory, database, secrets store, profile and
// fix recipes. Run calls it; tests call it directly to use the server
// without HTTP. Call Close when done.
func (s *Server) Open() error {
	if s.opened {
		return nil
	}
	if s.DataDir == "" {
		return errors.New("server: no data directory")
	}
	if s.Profile == "" {
		s.Profile = DefaultProfile
	}
	if s.Version == "" {
		s.Version = "dev"
	}
	if s.Tick <= 0 {
		s.Tick = 30 * time.Second
	}
	if s.RunTimeout <= 0 {
		s.RunTimeout = 30 * time.Minute
	}
	prof, err := policy.Load(s.Profile)
	if err != nil {
		return err
	}
	book, err := fix.Load()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.DataDir, 0o700); err != nil {
		return fmt.Errorf("server: data directory: %w", err)
	}
	// The directory holds the database and possibly the secrets file.
	if err := os.Chmod(s.DataDir, 0o700); err != nil {
		return fmt.Errorf("server: data directory: %w", err)
	}
	sec, err := secrets.Open(s.DataDir, s.SecretsMode)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(s.DataDir, store.FileName))
	if err != nil {
		return err
	}
	if err := st.AbandonRuns(context.Background()); err != nil {
		st.Close()
		return err
	}
	s.store, s.secrets, s.profile, s.book = st, sec, prof, book
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.sem = make(chan struct{}, MaxConcurrentRuns)
	s.running, s.again = map[string]bool{}, map[string]bool{}
	s.opened = true
	return nil
}

// Close cancels running collections, waits for them and closes the
// database.
func (s *Server) Close() error {
	if !s.opened {
		return nil
	}
	s.mu.Lock() // no run may be queued after this
	s.cancel()
	s.mu.Unlock()
	s.wg.Wait()
	s.opened = false
	return s.store.Close()
}

// Wait blocks until no run is in flight or queued. For tests and scripts.
func (s *Server) Wait() { s.wg.Wait() }

// SecretsBackend says where secrets are kept: "keyring" or "file".
func (s *Server) SecretsBackend() string { return s.secrets.Backend() }

func (s *Server) deps() connector.Deps {
	return connector.Deps{Secrets: s.secrets, BaseURL: s.baseURL}
}

// isLoopbackHost reports whether a host (no port) names this machine only.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// checkAddr refuses addresses other machines can reach unless allowed.
func checkAddr(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("server: address %q: %w (use host:port, e.g. %s)", addr, err, DefaultAddr)
	}
	if isLoopbackHost(host) || allowRemote {
		return nil
	}
	return fmt.Errorf("server: refusing to listen on %q: the dashboard has no sign-in, so it only binds to this machine (127.0.0.1). Use --allow-remote to override, and put it behind something that authenticates", addr)
}

// RemoteWarning is printed when the server listens beyond loopback.
const RemoteWarning = "WARNING: listening on %s, which other machines can reach. The dashboard has NO SIGN-IN: anyone who can connect can read the inventory, add and remove connections. Put it behind an authenticating proxy or a private network."

// Run opens the server, listens on Addr, runs the scheduler and serves
// until ctx is cancelled, then shuts down gracefully.
func (s *Server) Run(ctx context.Context) error {
	if s.Addr == "" {
		s.Addr = DefaultAddr
	}
	if err := checkAddr(s.Addr, s.AllowRemote); err != nil {
		return err
	}
	if err := s.Open(); err != nil {
		return err
	}
	defer s.Close()

	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	host, _, _ := net.SplitHostPort(s.Addr)
	remote := !isLoopbackHost(host)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1" // the URL to open locally
	}
	s.baseURL = "http://" + net.JoinHostPort(host, port)
	if remote {
		s.logf(RemoteWarning, ln.Addr())
	}

	srv := &http.Server{
		Handler:           s.handler(remote, port),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return s.ctx },
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	s.logf("pq-inventory %s: dashboard at %s (data in %s, secrets in %s, profile %s)", s.Version, s.baseURL, s.DataDir, s.secretsWhere(), s.profile.Name)
	if s.OnReady != nil {
		s.OnReady(s.baseURL)
	}

	schedDone := make(chan struct{})
	go func() { defer close(schedDone); s.schedule(ctx) }()

	select {
	case <-ctx.Done():
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("server: %w", err)
		}
	}
	s.logf("shutting down")
	shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.mu.Lock()
	s.cancel() // stop collections; they are read-only and safe to drop
	s.mu.Unlock()
	if err := srv.Shutdown(shCtx); err != nil {
		srv.Close()
	}
	<-schedDone
	return nil
}

func (s *Server) secretsWhere() string {
	if s.secrets.Backend() == "keyring" {
		return "the OS keychain"
	}
	return filepath.Join(s.DataDir, secrets.ValueFile)
}

// handler builds the HTTP handler. Connector setup routes and webhooks
// (/connect/<kind>/, /webhooks/<kind>) live on their own mux and are
// matched first; everything else goes to the dashboard.
func (s *Server) handler(remote bool, port string) http.Handler {
	routes := http.NewServeMux()
	d := s.deps()
	for _, k := range connector.Kinds() {
		if k.Routes != nil {
			k.Routes(routes, d, s.saveConnection, s.rescan)
		}
	}
	var dash http.Handler
	if s.Dashboard != nil {
		dash = s.Dashboard(s, dashboard.Options{Version: s.Version})
	} else {
		dash = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			fmt.Fprintf(w, "pq-inventory %s is running. This build has no dashboard.\n", s.Version)
		})
	}
	mcpHandler := mcpserver.HTTPHandler(s, s.Version)
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == MCPPath {
			mcpHandler.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/connect/") || strings.HasPrefix(r.URL.Path, "/webhooks/") {
			routes.ServeHTTP(w, r)
			return
		}
		dash.ServeHTTP(w, r)
	})

	// Browsers: refuse state-changing requests from other origins. The
	// dashboard has its own CSRF token; this also covers connector routes.
	// Webhooks come from servers, not browsers, and authenticate themselves
	// (a signature the connector verifies).
	cop := http.NewCrossOriginProtection()
	cop.AddInsecureBypassPattern("/webhooks/")
	var h http.Handler = cop.Handler(root)
	if !remote {
		h = loopbackHostOnly(h, port)
	}
	return h
}

// loopbackHostOnly rejects every request, on every route, whose Host
// header is not localhost, 127.0.0.1 or [::1] with the listening port. A
// page on another site can make the browser resolve its own name to
// 127.0.0.1 (DNS rebinding); such requests carry that site's Host. It is
// not applied when the user chose a public listener with --allow-remote,
// which is also the only setup in which a webhook can arrive.
func loopbackHostOnly(next http.Handler, port string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, p, err := net.SplitHostPort(r.Host)
		if err != nil { // no port in Host: the scheme default
			host, p = r.Host, "80"
		}
		if !isLoopbackHost(host) || p != port {
			http.Error(w, "pq-inventory answers on localhost only (open it as http://127.0.0.1:"+port+"/).", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// saveConnection is handed to connector routes (the GitHub App manifest
// flow) so setup can create or update a connection.
func (s *Server) saveConnection(c connector.Connection) (connector.Connection, error) {
	if _, ok := connector.Lookup(c.Kind); !ok {
		return c, fmt.Errorf("unknown connection kind %q", c.Kind)
	}
	if c.Name == "" {
		c.Name = c.Kind
	}
	return s.store.SaveConnection(s.ctx, c)
}

// rescan is handed to connector routes and webhooks: run this connection
// soon. An empty id means every connection.
func (s *Server) rescan(connID string) {
	if err := s.ScanNow(s.ctx, connID); err != nil {
		s.logf("rescan %s: %v", connID, err)
	}
}
