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
	"syscall"

	"github.com/mvdmanish4/pq-inventory/internal/mcpserver"
	"github.com/mvdmanish4/pq-inventory/internal/server"
)

// cmdMCP serves the read-only MCP server on stdin and stdout, reading the
// inventory that pq-inventory serve keeps in the data directory. Coding
// agents start it as a subprocess.
func cmdMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", defaultDataDir(), "data directory that pq-inventory serve uses")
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
	rd, err := server.OpenReader(dir)
	if err != nil {
		if errors.Is(err, server.ErrNoData) {
			fmt.Fprintf(stderr, "error: %v. Run `pq-inventory serve` and connect a source first.\n", err)
		} else {
			fmt.Fprintln(stderr, "error:", err)
		}
		return exitError
	}
	defer rd.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := mcpserver.RunStdio(ctx, rd, version, stdin, stdout); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
	return exitOK
}
