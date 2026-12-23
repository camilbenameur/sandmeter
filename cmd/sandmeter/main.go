// Command sandmeter runs commands in isolated sandboxes, signs a receipt for
// each run, and measures the isolation with an escape test suite.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/camilbenameur/sandmeter/internal/hidden"
)

var version = "dev"

func main() {
	// The sandbox init is this same binary, re-executed inside the new
	// namespaces. It must take over before anything else runs.
	hidden.DispatchLegacy(os.Args)
	ctx, stop := signalContext()
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// signalContext is the context of a command: cancelled by the signals that
// ask it to end, so that it stops its sandboxes before it exits.
func signalContext() (context.Context, context.CancelFunc) {
	// A broken pipe on standard output or error would end the process with
	// its sandbox still mounted: ignored, the write fails instead.
	signal.Ignore(syscall.SIGPIPE)
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM}
	// Under nohup the hangup is already ignored, and stays so.
	if !signal.Ignored(syscall.SIGHUP) {
		sigs = append(sigs, syscall.SIGHUP)
	}
	return signal.NotifyContext(context.Background(), sigs...)
}

const usageText = `usage: sandmeter <command> [flags]

commands:
  run      run a command in a sandbox and write a signed receipt
  pull     pull an image into the local store
  verify   check a receipt's signature and print it
  replay   run a receipt's command again and compare the results
  escape   run the escape test suite on one or more backends
  mcp      serve the sandbox to agents over MCP (stdio)
  keygen   create the receipt signing key
  caps     print what a backend can enforce on this host
  check    validate a policy file against a backend
  version  print the version

Environment: SANDMETER_HOME (default /var/lib/sandmeter) holds images,
the signing key and receipts. Most commands need root.

The benchmark and the agent eval are in sandmeter-lab.
`

type usageError struct{ error }

type command func(ctx context.Context, args []string, stdout io.Writer) error

func commands() map[string]command {
	return map[string]command{
		"run":    cmdRun,
		"pull":   cmdPull,
		"verify": cmdVerify,
		"replay": cmdReplay,
		"escape": cmdEscape,
		"mcp":    cmdMCP,
		"keygen": cmdKeygen,
		"caps":   cmdCaps,
		"check":  cmdCheck,
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usageText)
		return 0
	}
	cmd, ok := commands()[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "sandmeter: unknown command %q\n%s", args[0], usageText)
		return 2
	}
	err := cmd(ctx, args[1:], stdout)
	if err == nil {
		return 0
	}
	var ex exitError
	if errors.As(err, &ex) {
		return ex.code
	}
	fmt.Fprintln(stderr, "sandmeter:", err)
	var u usageError
	if errors.As(err, &u) {
		return 2
	}
	return 1
}

// exitError carries the sandboxed command's exit code out of "run".
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }
