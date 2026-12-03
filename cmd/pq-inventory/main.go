// Command pq-inventory inventories public-key cryptography, ranks what to fix
// first for the post-quantum migration, and gives a fix for each finding.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/collect/external"
	"github.com/mvdmanish4/pq-inventory/internal/collect/gcp"
	"github.com/mvdmanish4/pq-inventory/internal/collect/github"
	"github.com/mvdmanish4/pq-inventory/internal/collect/repo"
	"github.com/mvdmanish4/pq-inventory/internal/config"
	"github.com/mvdmanish4/pq-inventory/internal/dashboard"
	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/packages"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
	"github.com/mvdmanish4/pq-inventory/internal/report"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// Exit codes.
const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
	exitGate  = 3
)

const usage = `pq-inventory: find where you use RSA and elliptic-curve cryptography,
ranked by risk for the post-quantum migration, with a fix for each.

Usage:
  pq-inventory scan [flags]      run a scan (reads pq-inventory.yaml if present)
  pq-inventory serve [flags]     run the local dashboard and scheduled rescans (127.0.0.1:8765)
  pq-inventory mcp [flags]       serve the inventory to coding agents over MCP (stdio, read-only)
  pq-inventory init [domains]    write pq-inventory.yaml for your team
  pq-inventory doctor [flags]    check credentials and permissions, scan nothing
  pq-inventory profiles          list policy profiles and their rules
  pq-inventory version

Examples:
  pq-inventory scan --domains example.com,api.example.com
  pq-inventory scan --profile cnsa-2.0 --fail-on high --baseline pq-baseline.json

Only scan systems you own or are authorized to test. Everything runs locally;
nothing is sent anywhere except the probes to the targets you name.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "scan":
		return cmdScan(args[1:], stdout, stderr)
	case "serve":
		return cmdServe(args[1:], stdout, stderr)
	case "mcp":
		return cmdMCP(args[1:], os.Stdin, stdout, stderr)
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "doctor":
		return cmdDoctor(args[1:], stdout, stderr)
	case "profiles":
		return cmdProfiles(stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "pq-inventory", version)
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
	return exitUsage
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

type scanOpts struct {
	cfg     *config.Config
	timeout time.Duration
	quiet   bool
}

func parseScan(args []string, stderr io.Writer) (*scanOpts, error) {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", config.DefaultFile, "config file")
	domains := fs.String("domains", "", "comma-separated hosts to probe (host, host:port, ssh://host:port)")
	repo := fs.String("repo", "", "local repository path to scan")
	gh := fs.String("github", "", "GitHub organization")
	gcp := fs.String("gcp", "", "GCP project ID")
	profile := fs.String("profile", "", "policy profile name or YAML path (default interim-2026-12)")
	out := fs.String("out", "", "output directory (default pq-report)")
	formats := fs.String("format", "", "comma-separated formats: md,json,sarif,cbom,html (default md,json)")
	failOn := fs.String("fail-on", "", "exit 3 if a finding at or above this severity (low, medium, high, critical) is not in the baseline")
	baseline := fs.String("baseline", "", "previous inventory.json whose findings do not fail the gate")
	noSSH := fs.Bool("no-ssh", false, "do not probe SSH on port 22 of bare hostnames")
	noJWKS := fs.Bool("no-jwks", false, "do not fetch OIDC discovery / JWKS")
	timeout := fs.Duration("timeout", 8*time.Second, "per-probe timeout")
	quiet := fs.Bool("quiet", false, "print nothing but errors and the gate result")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	cfg, err := config.Load(*cfgPath, set["config"])
	if err != nil {
		return nil, err
	}
	if set["domains"] {
		cfg.Domains = splitList(*domains)
	}
	for name, dst := range map[string]*string{"repo": &cfg.Repo, "github": &cfg.GitHub, "gcp": &cfg.GCP,
		"profile": &cfg.Profile, "out": &cfg.Output, "fail-on": &cfg.FailOn, "baseline": &cfg.Baseline} {
		if set[name] {
			*dst = map[string]string{"repo": *repo, "github": *gh, "gcp": *gcp, "profile": *profile,
				"out": *out, "fail-on": *failOn, "baseline": *baseline}[name]
		}
	}
	if set["format"] {
		cfg.Formats = splitList(*formats)
	}
	if *noSSH {
		f := false
		cfg.SSH = &f
	}
	if *noJWKS {
		f := false
		cfg.JWKS = &f
	}
	if cfg.Profile == "" {
		cfg.Profile = policy.DefaultProfile
	}
	if cfg.Output == "" {
		cfg.Output = "pq-report"
	}
	if len(cfg.Formats) == 0 {
		cfg.Formats = []string{"md", "json"}
	}
	if len(cfg.Domains) == 0 && cfg.Repo == "" && cfg.GitHub == "" && cfg.GCP == "" {
		return nil, errors.New("nothing to scan: give --domains, --repo, --github or --gcp, or run `pq-inventory init`")
	}
	return &scanOpts{cfg: cfg, timeout: *timeout, quiet: *quiet}, nil
}

func cmdScan(args []string, stdout, stderr io.Writer) int {
	o, err := parseScan(args, stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "error:", err)
		}
		return exitUsage
	}
	cfg := o.cfg
	prof, err := policy.Load(cfg.Profile)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}
	var gate policy.Severity
	if cfg.FailOn != "" {
		if gate, err = policy.ParseSeverity(cfg.FailOn); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return exitUsage
		}
	}
	book, err := fix.Load()
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	start := time.Now()
	inputs := map[string]string{}
	var assets []asset.CryptoAsset
	var notes []external.Note

	if len(cfg.Domains) > 0 {
		inputs["domains"] = fmt.Sprint(len(cfg.Domains))
		sc := external.New()
		sc.Timeout = o.timeout
		ssh, jwks := cfg.SSH == nil || *cfg.SSH, cfg.JWKS == nil || *cfg.JWKS
		var targets []external.Target
		for _, d := range cfg.Domains {
			t, err := external.ParseTarget(d, ssh, jwks)
			if err != nil {
				fmt.Fprintln(stderr, "error:", err)
				return exitUsage
			}
			targets = append(targets, t)
		}
		if !o.quiet {
			fmt.Fprintf(stderr, "Probing %d targets (read-only)...\n", len(targets))
		}
		a, n := sc.Scan(ctx, targets)
		assets, notes = append(assets, a...), append(notes, n...)
	}
	collect := func(name string, f func() ([]asset.CryptoAsset, []asset.Note, error)) {
		if !o.quiet {
			fmt.Fprintf(stderr, "Scanning %s (read-only)...\n", name)
		}
		a, n, err := f()
		assets, notes = append(assets, a...), append(notes, n...)
		if err != nil {
			notes = append(notes, asset.Note{Target: name, Probe: name, Detail: err.Error()})
			if !o.quiet {
				fmt.Fprintf(stderr, "warning: %s: %v\n", name, err)
			}
		}
	}
	if cfg.Repo != "" {
		inputs["repo"] = "1"
		collect("repo", func() ([]asset.CryptoAsset, []asset.Note, error) {
			return repo.Scan(ctx, cfg.Repo, repo.Options{Exclude: repoExcludes(cfg.Exclude)})
		})
		collect("packages", func() ([]asset.CryptoAsset, []asset.Note, error) {
			return scanRepoPackages(cfg.Repo, repoExcludes(cfg.Exclude))
		})
	}
	if cfg.GitHub != "" {
		inputs["github"] = "1"
		collect("github", func() ([]asset.CryptoAsset, []asset.Note, error) {
			tok, _ := github.TokenFromEnv(ctx)
			return github.Scan(ctx, github.Options{Org: cfg.GitHub, Token: tok, Deep: true, Exclude: repoExcludes(cfg.Exclude)})
		})
	}
	if cfg.GCP != "" {
		inputs["gcp"] = "1"
		collect("gcp", func() ([]asset.CryptoAsset, []asset.Note, error) {
			return gcp.Scan(ctx, gcp.Options{Project: cfg.GCP})
		})
	}

	cfg.Apply(assets)
	findings := policy.Evaluate(prof, assets, book.For)
	rep := report.Build(version, prof, inputs, findings, notes, time.Since(start))

	if err := os.MkdirAll(cfg.Output, 0o755); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
	var written []string
	for _, f := range cfg.Formats {
		var name string
		var write func(io.Writer, *report.Report) error
		switch f {
		case "md", "markdown":
			name, write = "report.md", report.WriteMarkdown
		case "json":
			name, write = "inventory.json", report.WriteJSON
		case "sarif":
			name, write = "results.sarif", report.WriteSARIF
		case "cbom", "cyclonedx":
			name, write = "cbom.cdx.json", report.WriteCBOM
		case "html":
			name, write = "report.html", func(w io.Writer, r *report.Report) error {
				return dashboard.WriteHTML(w, r, dashboard.Options{Version: version})
			}
		default:
			fmt.Fprintf(stderr, "warning: format %q is not available in this build; skipped\n", f)
			continue
		}
		path := filepath.Join(cfg.Output, name)
		if err := writeFile(path, rep, write); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return exitError
		}
		written = append(written, path)
	}
	if !o.quiet {
		report.WriteSummary(stdout, rep, written)
	}

	if gate != "" {
		base := map[string]bool{}
		if cfg.Baseline != "" {
			if base, err = report.LoadBaseline(cfg.Baseline); err != nil {
				fmt.Fprintln(stderr, "error:", err)
				return exitError
			}
		}
		if failed := report.Gate(findings, gate, base); len(failed) > 0 {
			fmt.Fprintf(stderr, "\nFAIL: %d new findings at or above %s:\n", len(failed), gate)
			for _, f := range failed {
				fmt.Fprintf(stderr, "  [%s] %s %s (%s)\n", f.Severity, f.Asset.Location, f.Asset.Algorithm, f.Classification.Status)
			}
			return exitGate
		}
		if !o.quiet {
			fmt.Fprintf(stdout, "\nGate passed: no new findings at or above %s.\n", gate)
		}
	}
	return exitOK
}

func writeFile(path string, r *report.Report, write func(io.Writer, *report.Report) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := write(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	force := fs.Bool("force", false, "overwrite an existing file")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if _, err := os.Stat(config.DefaultFile); err == nil && !*force {
		fmt.Fprintf(stderr, "%s already exists (use --force to overwrite)\n", config.DefaultFile)
		return exitUsage
	}
	var domains []string
	for _, a := range fs.Args() {
		domains = append(domains, splitList(a)...)
	}
	if err := os.WriteFile(config.DefaultFile, []byte(config.Render(domains)), 0o644); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
	fmt.Fprintf(stdout, "Wrote %s. Edit it, then run: pq-inventory scan\n", config.DefaultFile)
	return exitOK
}

func cmdProfiles(stdout, stderr io.Writer) int {
	for _, n := range policy.BuiltinNames() {
		p, err := policy.Load(n)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return exitError
		}
		fmt.Fprintf(stdout, "%s (v%d): %s\n  %s\n", p.Name, p.Version, p.Title, strings.TrimSpace(p.Description))
		for _, r := range p.Rules {
			fmt.Fprintf(stdout, "  - %-24s %-9s %-9s %s\n", r.ID, r.Status, r.Basis, r.Source)
			if r.Rationale != "" {
				fmt.Fprintf(stdout, "    why (%s): %s %s\n", r.RationaleBasis, r.Rationale, r.RationaleSource)
			}
		}
		fmt.Fprintln(stdout)
	}
	return exitOK
}

// defaultExcludes apply when the config sets none: dependency and build
// trees are someone else's code and would drown the findings.
var defaultExcludes = repo.DefaultExcludes

// scanRepoPackages reads lockfiles and manifests in a local checkout.
func scanRepoPackages(root string, excludes []string) ([]asset.CryptoAsset, []asset.Note, error) {
	found, notes := packages.Scan(os.DirFS(root))
	skip := repo.PathFilter(excludes)
	out := make([]asset.CryptoAsset, 0, len(found))
	for _, a := range found {
		if a.Path != "" && skip(a.Path) {
			continue
		}
		a.Source = asset.SourceRepo
		repo.MarkTestPath(&a)
		a.Finalize()
		out = append(out, a)
	}
	return out, notes, nil
}

func repoExcludes(cfg []string) []string {
	if len(cfg) > 0 {
		return cfg
	}
	return defaultExcludes
}
