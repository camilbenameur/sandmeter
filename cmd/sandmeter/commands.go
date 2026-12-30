package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/camilbenameur/sandmeter/internal/engine"
	"github.com/camilbenameur/sandmeter/internal/exit"
	"github.com/camilbenameur/sandmeter/internal/fsx"
	"github.com/camilbenameur/sandmeter/internal/mcpserver"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/receipt"
)

// startWorker makes root go on as a process of its own, the worker, in a mount
// namespace of its own: what the worker mounts never shows outside it and
// goes with it, however it ends, and the namespace of the caller is left as
// it is. In the process that calls it first it does not return. The tests
// replace it.
var startWorker = fsx.EnterOwnMountNS

// cmdRun marks every failure of its own, so that "run" does not end with a
// status the command could be read to have returned.
func cmdRun(ctx context.Context, args []string, stdout io.Writer) error {
	err := runSandboxed(ctx, args, stdout)
	var ex exitError
	var u usageError
	if err == nil || errors.As(err, &ex) || errors.As(err, &u) {
		return err
	}
	return failureError{err}
}

func runSandboxed(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	backend := fs.String("backend", "native", "backend: native or gvisor")
	img := fs.String("image", "docker.io/library/alpine:3.20", "image reference")
	pol := fs.String("policy", "", "policy file (TOML); default policy if empty")
	out := fs.String("receipt", "", "also write the signed receipt to this file")
	dir := fs.String("receipt-dir", "", "receipt directory (default $SANDMETER_HOME/receipts)")
	quiet := fs.Bool("q", false, "do not print the receipt summary on stderr")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: sandmeter run [flags] -- command [args...]")
		fmt.Fprintln(fs.Output(), "The first 1 MiB of the command's stdout, and of its stderr, is kept and printed.")
		fs.PrintDefaults()
	}
	if err := parse(fs, args); err != nil {
		return err
	}
	argv := fs.Args()
	if len(argv) == 0 {
		return usageError{errors.New("run: no command given")}
	}
	// Before anything is opened: the worker starts from the top, and a policy
	// that comes through a pipe can be read once.
	if err := startWorker(); err != nil {
		return err
	}
	p, err := loadPolicy(*pol)
	if err != nil {
		return err
	}
	e, err := newEngine(*dir)
	if err != nil {
		return err
	}
	s, err := e.Start(ctx, *backend, *img, p)
	if err != nil {
		return err
	}
	o, err := runThenStop(ctx, s, argv, os.Stderr)
	if err != nil {
		return err
	}
	outErr := writeOutput(stdout, os.Stderr, o.Result)
	if *out != "" {
		if err := writeReceiptFile(*out, o.Envelope); err != nil {
			return err
		}
	}
	if !*quiet {
		fmt.Fprintf(os.Stderr, "--- sandmeter receipt %s\n%s\n", o.ReceiptPath, receipt.Summary(o.Receipt))
	}
	return runStatus(o.Result.ExitCode, o.Result.Killed, outErr, os.Stderr)
}

// writeOutput copies what a command printed to the caller's streams. A stream
// the backend cut is said on stderr, even with -q: the copy is incomplete.
func writeOutput(stdout, stderr io.Writer, res sandbox.Result) error {
	_, outErr := stdout.Write(res.Stdout)
	_, errErr := stderr.Write(res.Stderr)
	for _, s := range []struct {
		name string
		kept int
		cut  bool
	}{
		{"stdout", len(res.Stdout), res.StdoutTruncated},
		{"stderr", len(res.Stderr), res.StderrTruncated},
	} {
		if s.cut {
			fmt.Fprintf(stderr, "sandmeter: %s was cut: only its first %d bytes were kept\n", s.name, s.kept)
		}
	}
	if err := errors.Join(outErr, errErr); err != nil {
		return fmt.Errorf("write the command's output: %w", err)
	}
	return nil
}

// writeReceiptFile writes the file of -receipt, replacing one that is there.
// It refuses a link: sandmeter runs as root, and a link planted at that name
// would have it overwrite whatever the link points to.
func writeReceiptFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

// runStatus is how "run" ends once the command has: with exit.Timeout when the
// sandbox killed it at its time limit, with the command's own status when it
// failed, and otherwise with the failure to hand its output over.
func runStatus(code int, killed string, outErr error, stderr io.Writer) error {
	if killed == receipt.KillWallTimeout {
		code = exit.Timeout
	}
	if code == 0 {
		return outErr
	}
	if outErr != nil {
		fmt.Fprintln(stderr, "sandmeter:", outErr)
	}
	return exitError{code}
}

// oneRun is a session that runs a single command.
type oneRun interface {
	Run(ctx context.Context, argv []string) (engine.Output, error)
	Stop(ctx context.Context) error
}

// runThenStop runs argv and releases the sandbox before the caller prints
// anything: a write can block, or end the process. A failed stop is reported
// on stderr and leaves the result of the run as it is.
func runThenStop(ctx context.Context, s oneRun, argv []string, stderr io.Writer) (engine.Output, error) {
	defer func() {
		if err := s.Stop(context.Background()); err != nil {
			fmt.Fprintln(stderr, "sandmeter: stop sandbox:", err)
		}
	}()
	return s.Run(ctx, argv)
}

func cmdPull(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError{errors.New("usage: sandmeter pull <image>")}
	}
	img, err := store().Pull(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s %s (%d layers)\n", img.Ref, img.Digest, len(img.Layers))
	return nil
}

func cmdVerify(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pub := fs.String("pub", "", "public key file (default $SANDMETER_HOME/receipt.key.pub)")
	asJSON := fs.Bool("json", false, "print the verified receipt as JSON")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError{errors.New("usage: sandmeter verify [-pub key.pub] receipt.json")}
	}
	if *pub == "" {
		*pub = keyPath() + ".pub"
	}
	key, err := receipt.LoadPublicKey(*pub)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	r, err := receipt.Verify(data, key)
	if err != nil {
		return fmt.Errorf("verify failed: %w", err)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	fmt.Fprintf(stdout, "signature ok (key %s)\n%s\n", receipt.KeyID(key), receipt.Summary(r))
	return nil
}

func cmdReplay(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	pub := fs.String("pub", "", "public key file (default $SANDMETER_HOME/receipt.key.pub)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError{errors.New("usage: sandmeter replay [-pub key.pub] receipt.json")}
	}
	if *pub == "" {
		*pub = keyPath() + ".pub"
	}
	key, err := receipt.LoadPublicKey(*pub)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	rec, err := receipt.Verify(data, key)
	if err != nil {
		return fmt.Errorf("verify failed: %w", err)
	}
	e, err := newEngine("")
	if err != nil {
		return err
	}
	rep, err := e.Replay(ctx, rec)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "replayed on %s: exit %v, stdout %v, diff %v\nnew receipt: %s\n",
		rec.Backend, same(rep.SameExit), same(rep.SameStdout), same(rep.SameDiff), rep.ReceiptPath)
	if len(rep.Differences) > 0 {
		fmt.Fprintf(stdout, "differences:\n  %s\n", strings.Join(rep.Differences, "\n  "))
		return exitError{1}
	}
	return nil
}

func same(b bool) string {
	if b {
		return "same"
	}
	return "DIFFERENT"
}

func cmdKeygen(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := noArgs(fs); err != nil {
		return err
	}
	if err := os.MkdirAll(home(), 0o700); err != nil {
		return err
	}
	key, err := receipt.LoadOrCreateKey(keyPath())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "key %s\npublic key: %s.pub\n", receipt.KeyID(key.Public().(ed25519.PublicKey)), keyPath())
	return nil
}

func cmdMCP(ctx context.Context, args []string, stdout io.Writer) (err error) {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	dir := fs.String("receipt-dir", "", "receipt directory (default $SANDMETER_HOME/receipts)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := noArgs(fs); err != nil {
		return err
	}
	e, err := newEngine(*dir)
	if err != nil {
		return err
	}
	// A sandbox that could not be released is reported, not dropped.
	defer func() { err = errors.Join(err, e.StopAll(context.Background())) }()
	return mcpserver.Serve(ctx, &mcpService{e: e}, version)
}

func cmdCaps(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("caps", flag.ContinueOnError)
	name := fs.String("backend", "native", "backend name")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := noArgs(fs); err != nil {
		return err
	}
	b, err := pickBackend(*name)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(b.Capabilities())
}

func cmdCheck(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	name := fs.String("backend", "native", "backend name")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return usageError{errors.New("check takes at most one policy file")}
	}
	p, err := loadPolicy(fs.Arg(0))
	if err != nil {
		return err
	}
	b, err := pickBackend(*name)
	if err != nil {
		return err
	}
	caps := b.Capabilities()
	if _, err := p.Validate(caps); err != nil {
		return fmt.Errorf("policy refused by backend %q:\n%w", *name, err)
	}
	// The policy was compared with what the backend declares, which is not
	// read from the host: what the host lacks is in the notes.
	if len(caps.Notes) == 0 {
		fmt.Fprintf(stdout, "ok: backend %q can enforce this policy (sha256 %s)\n", *name, p.Hash())
		return nil
	}
	fmt.Fprintf(stdout, "ok: backend %q accepts this policy (sha256 %s); notes on this host:\n", *name, p.Hash())
	for _, n := range caps.Notes {
		fmt.Fprintf(stdout, "  %s\n", n)
	}
	return nil
}
