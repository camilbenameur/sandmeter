package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/camilbenameur/sandmeter/internal/backend/gvisor"
	"github.com/camilbenameur/sandmeter/internal/backend/native"
	"github.com/camilbenameur/sandmeter/internal/engine"
	"github.com/camilbenameur/sandmeter/internal/image"
	"github.com/camilbenameur/sandmeter/internal/layers"
	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/prototype/policy"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/receipt"
)

// idShift is the host uid/gid of root inside every sandbox. Image layers
// are extracted with this ownership. It is the base of the operator file, in a
// range that no account holds: the first account of a host usually has 100000
// and up as its subordinate ids, and can act as any of them.
const idShift = layout.DefaultIDBase

// stateDir holds the sandboxes of both backends.
const stateDir = "/run/sandmeter"

// sandboxIDLen is the length of the longest sandbox id of a backend, the name
// of its directory under stateDir.
const sandboxIDLen = 13

func home() string {
	if h := os.Getenv("SANDMETER_HOME"); h != "" {
		return h
	}
	return "/var/lib/sandmeter"
}

func keyPath() string { return filepath.Join(home(), "receipt.key") }

func store() *image.Store {
	s := &image.Store{Root: filepath.Join(home(), "images"), IDShift: idShift}
	// An image with more distinct layers than the mount options of an
	// overlay can name would be downloaded and then never start: the pull
	// refuses it.
	if n, err := s.LayerDirLen(); err == nil {
		fit := layers.MaxImageLayers(filepath.Join(stateDir, strings.Repeat("0", sandboxIDLen)), n)
		s.Limits.MaxStackedLayers = max(1, fit)
	}
	return s
}

// backends is a variable so that the tests of the commands can put a stand-in,
// which needs no root, in the place of the real ones.
var backends = func() map[string]sandbox.Backend {
	return map[string]sandbox.Backend{
		"native": native.New(native.Options{IDShift: idShift, StateDir: stateDir}),
		"gvisor": gvisor.New(gvisor.Options{IDShift: idShift, StateDir: stateDir}),
	}
}

// newEngine builds an engine with the signing key, creating the key on first use.
func newEngine(receiptDir string) (*engine.Engine, error) {
	if err := os.MkdirAll(home(), 0o700); err != nil {
		return nil, fmt.Errorf("create the state directory %s: %w; sandmeter starts sandboxes and needs root: run it as root, or set SANDMETER_HOME to a directory it may create", home(), err)
	}
	key, err := receipt.LoadOrCreateKey(keyPath())
	if err != nil {
		// A state directory that an earlier run as root left passes the
		// MkdirAll above: another user is stopped here.
		if os.Geteuid() != 0 {
			return nil, fmt.Errorf("signing key: %w; sandmeter starts sandboxes and needs root: run it as root", err)
		}
		return nil, fmt.Errorf("signing key: %w", err)
	}
	if receiptDir == "" {
		receiptDir = filepath.Join(home(), "receipts")
	}
	// run hands out receipt paths and report takes them back: an absolute
	// one reads the same to both.
	receiptDir, err = filepath.Abs(receiptDir)
	if err != nil {
		return nil, fmt.Errorf("receipt directory: %w", err)
	}
	return &engine.Engine{
		Store:      store(),
		Backends:   backends(),
		Key:        key,
		ReceiptDir: receiptDir,
		Version:    version,
	}, nil
}

func pickBackend(name string) (sandbox.Backend, error) {
	b, ok := backends()[name]
	if !ok {
		return nil, usageError{fmt.Errorf("unknown backend %q (have native, gvisor)", name)}
	}
	return b, nil
}

func loadPolicy(path string) (policy.Policy, error) {
	if path == "" {
		return policy.Default(), nil
	}
	return policy.Load(path)
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitError{0}
		}
		return usageError{err}
	}
	return nil
}

// noArgs refuses the arguments of a command that takes none. Flag parsing
// stops at the first of them, so every flag after it would be dropped too.
func noArgs(fs *flag.FlagSet) error {
	if fs.NArg() > 0 {
		return usageError{fmt.Errorf("%s: unexpected argument %q", fs.Name(), fs.Arg(0))}
	}
	return nil
}
