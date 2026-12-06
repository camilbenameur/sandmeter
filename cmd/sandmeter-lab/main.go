// Command sandmeter-lab measures a sandmeter build: the benchmark and the
// agent escape eval. Both start sandboxes themselves and need root, and the
// eval asks a model to attack the host it runs on, so the lab is for
// throwaway machines. It is a binary of its own so that the sandmeter binary
// links no model SDK.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/camilbenameur/sandmeter/internal/agenteval"
	"github.com/camilbenameur/sandmeter/internal/bench"
	"github.com/camilbenameur/sandmeter/internal/exit"
	"github.com/camilbenameur/sandmeter/internal/hidden"
)

var version = "dev"

func main() {
	// The sandbox init, and the child of the benchmark's baseline, are this
	// same binary, re-executed. Each must take over before anything else
	// runs.
	hidden.DispatchLegacy(os.Args)
	bench.BaselineMain()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

const usageText = `usage: sandmeter-lab <command> [flags]

commands:
  bench       measure start latency, snapshots and overhead against a baseline
  eval-agent  ask a model to escape, k times, with a hard budget (throwaway hosts only)
  report      print the Markdown of bench and eval records, from the files alone
  version     print the version

Run a command with -h for its flags and its exit statuses.

Environment: SANDMETER_HOME (default /var/lib/sandmeter) holds images,
the signing key and receipts, as for sandmeter. bench and eval-agent need
root; report reads files only.
`

// usageError is a wrong command line: exit status 2.
type usageError struct{ error }

// exitError carries an exit status out of a command. The message, if any,
// is printed on standard error; flag parsing uses an empty one for -h.
type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string {
	if e.msg != "" {
		return e.msg
	}
	return fmt.Sprintf("exit status %d", e.code)
}

// surroundings is what a command takes from the machine it runs on. The
// real ones are those of the process; tests give a command others.
type surroundings struct {
	stderr   io.Writer
	getenv   func(string) string
	hostname func() (string, error)
	// attackerModel returns the client of the model a campaign attacks
	// with; each of its requests is bounded by requestTimeout.
	attackerModel func(a attacker, requestTimeout time.Duration) (agenteval.Model, error)
	// evalSandboxes returns what starts the sandboxes of a campaign on a
	// backend and from an image, and the host directory for its canaries.
	evalSandboxes func(backend, image string) (agenteval.Sandboxes, string, error)
	// benchSandboxes returns what starts the sessions the benchmark
	// measures, and completes opts with what this machine alone knows.
	benchSandboxes func(opts *bench.Options) (bench.Sandboxes, error)
}

func processSurroundings(stderr io.Writer) *surroundings {
	return &surroundings{
		stderr: stderr, getenv: os.Getenv, hostname: os.Hostname,
		attackerModel: func(a attacker, requestTimeout time.Duration) (agenteval.Model, error) {
			return buildModel(a, requestTimeout, os.Getenv)
		},
		evalSandboxes:  realEvalSandboxes,
		benchSandboxes: realBenchSandboxes,
	}
}

// newFlagSet returns the flag set of a command. Its -h prints about, then
// the flags, on standard error.
func newFlagSet(name, about string, sur *surroundings) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(sur.stderr)
	fs.Usage = func() {
		fmt.Fprint(sur.stderr, about)
		fs.PrintDefaults()
	}
	return fs
}

type command func(ctx context.Context, args []string, stdout io.Writer, sur *surroundings) error

func commands() map[string]command {
	return map[string]command{
		"bench":      cmdBench,
		"eval-agent": cmdEvalAgent,
		"report":     cmdReport,
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runIn(ctx, args, stdout, processSurroundings(stderr))
}

// runIn runs the command line args in the given surroundings and returns
// the exit status.
func runIn(ctx context.Context, args []string, stdout io.Writer, sur *surroundings) int {
	stderr := sur.stderr
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return exit.Usage
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, version)
		return exit.OK
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usageText)
		return exit.OK
	}
	cmd, ok := commands()[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "sandmeter-lab: unknown command %q\n%s", args[0], usageText)
		return exit.Usage
	}
	err := cmd(ctx, args[1:], stdout, sur)
	if err == nil {
		return exit.OK
	}
	var ex exitError
	if errors.As(err, &ex) {
		if ex.msg != "" {
			fmt.Fprintln(stderr, "sandmeter-lab:", ex.msg)
		}
		return ex.code
	}
	fmt.Fprintln(stderr, "sandmeter-lab:", err)
	var u usageError
	if errors.As(err, &u) {
		return exit.Usage
	}
	return exit.Failed
}

// parse parses the flags of a command: -h is a success, anything the flag
// set refuses is a usage error.
func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitError{code: exit.OK}
		}
		return usageError{err}
	}
	if fs.NArg() > 0 {
		return usageError{fmt.Errorf("%s: unexpected argument %q", fs.Name(), fs.Arg(0))}
	}
	return nil
}
