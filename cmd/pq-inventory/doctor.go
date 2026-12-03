package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/collect/gcp"
	"github.com/mvdmanish4/pq-inventory/internal/collect/github"
	"github.com/mvdmanish4/pq-inventory/internal/config"
)

// cmdDoctor checks what each collector needs without scanning anything.
// It only makes read-only API calls (token scopes, org and project lookups,
// IAM permission tests).
func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", config.DefaultFile, "config file")
	gh := fs.String("github", "", "GitHub organization to check access for")
	gp := fs.String("gcp", "", "GCP project to check access for")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if cfg, err := config.Load(*cfgPath, false); err == nil {
		if *gh == "" {
			*gh = cfg.GitHub
		}
		if *gp == "" {
			*gp = cfg.GCP
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	ok := true
	line := func(mark, name, detail string) { fmt.Fprintf(stdout, "[%s] %-9s %s\n", mark, name, detail) }
	report := func(name, ready string, problems []string) {
		if len(problems) == 0 {
			line("ok  ", name, ready)
			return
		}
		ok = false
		for i, p := range problems {
			if i == 0 {
				line("MISS", name, p)
			} else {
				line("    ", "", p)
			}
		}
	}
	line("ok  ", "external", "no credentials needed (TLS, SSH, JWKS probes)")
	line("ok  ", "repo", "no credentials needed (reads local files)")

	if *gh == "" {
		line("skip", "github", "pass --github ORG to check token and scopes (classic: repo, read:org; fine-grained: Administration, Contents, Metadata, Members read)")
	} else {
		tok, src := github.TokenFromEnv(ctx)
		report("github", fmt.Sprintf("org %s readable with token from %s", *gh, src),
			github.Check(ctx, github.Options{Org: *gh, Token: tok}))
	}
	if *gp == "" {
		line("skip", "gcp", "pass --gcp PROJECT to check application-default credentials and roles ("+strings.Join(gcp.Roles, ", ")+")")
	} else {
		report("gcp", fmt.Sprintf("project %s readable with your Google credentials (ADC or gcloud login)", *gp),
			gcp.Check(ctx, gcp.Options{Project: *gp}))
	}
	if !ok {
		return exitError
	}
	return exitOK
}
