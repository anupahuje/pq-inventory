package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/mvdmanish4/pq-inventory/internal/dashboard"
	"github.com/mvdmanish4/pq-inventory/internal/server"
)

// defaultDataDir is ~/.pq-inventory.
func defaultDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".pq-inventory"
	}
	return filepath.Join(home, ".pq-inventory")
}

// cmdServe runs the local server until SIGINT or SIGTERM.
func cmdServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", defaultDataDir(), "data directory (database, uploads, secrets file when there is no OS keychain)")
	addr := fs.String("addr", server.DefaultAddr, "address to listen on")
	profile := fs.String("profile", server.DefaultProfile, "policy profile name or YAML path")
	allowRemote := fs.Bool("allow-remote", false, "allow --addr to be reachable from other machines (the dashboard has no sign-in)")
	open := fs.Bool("open", false, "open the dashboard in the browser")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q\n", fs.Arg(0))
		return exitUsage
	}
	dir, err := filepath.Abs(*data)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}

	srv := &server.Server{
		DataDir: dir, Addr: *addr, Profile: *profile, Version: version, AllowRemote: *allowRemote,
		Dashboard: dashboard.Handler, Log: stderr,
	}
	srv.OnReady = func(url string) {
		fmt.Fprintf(stdout, "Dashboard: %s  (Ctrl-C to stop)\n", url)
		fmt.Fprintf(stdout, "MCP:       %s%s  (read-only, for coding agents)\n", url, server.MCPPath)
		if *open {
			if err := openBrowser(url); err != nil {
				fmt.Fprintf(stderr, "could not open a browser (%v); open %s yourself\n", err, url)
			}
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Run(ctx); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
	return exitOK
}

// openBrowser opens a local URL with the platform's opener.
func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
