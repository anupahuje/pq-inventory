package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

// cmdDoctor checks what each collector needs without scanning anything.
func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	gh := fs.String("github", "", "GitHub organization to check access for")
	gcp := fs.String("gcp", "", "GCP project to check access for")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	ok := true
	check := func(name string, pass bool, detail string) {
		mark := "ok  "
		if !pass {
			mark = "MISS"
			ok = false
		}
		fmt.Fprintf(stdout, "[%s] %-10s %s\n", mark, name, detail)
	}
	check("external", true, "no credentials needed (TLS, SSH, JWKS probes)")
	check("repo", true, "no credentials needed (reads local files)")

	ghToken := os.Getenv("GITHUB_TOKEN") != "" || os.Getenv("GH_TOKEN") != ""
	if !ghToken {
		if _, err := exec.LookPath("gh"); err == nil {
			ghToken = exec.Command("gh", "auth", "status").Run() == nil
		}
	}
	detail := "needs GITHUB_TOKEN or a gh login with read:org and repo (read) scopes"
	if ghToken {
		detail = "token found (GITHUB_TOKEN or gh login)"
	}
	if *gh != "" || ghToken {
		check("github", ghToken, detail)
	} else {
		fmt.Fprintf(stdout, "[skip] %-10s %s\n", "github", detail)
	}

	adc := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS") != ""
	if !adc {
		if home, err := os.UserHomeDir(); err == nil {
			_, err := os.Stat(filepath.Join(home, ".config", "gcloud", "application_default_credentials.json"))
			adc = err == nil
		}
	}
	detail = "needs application-default credentials: gcloud auth application-default login; roles: Cloud KMS Viewer, Compute Viewer, Security Reviewer"
	if adc {
		detail = "application-default credentials found"
	}
	if *gcp != "" || adc {
		check("gcp", adc, detail)
	} else {
		fmt.Fprintf(stdout, "[skip] %-10s %s\n", "gcp", detail)
	}
	if !ok {
		return exitError
	}
	return exitOK
}
