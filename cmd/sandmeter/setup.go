package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/camilbenameur/sandmeter/internal/backend/gvisor"
	"github.com/camilbenameur/sandmeter/internal/backend/native"
	"github.com/camilbenameur/sandmeter/internal/engine"
	"github.com/camilbenameur/sandmeter/internal/image"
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

func home() string {
	if h := os.Getenv("SANDMETER_HOME"); h != "" {
		return h
	}
	return "/var/lib/sandmeter"
}

func keyPath() string { return filepath.Join(home(), "receipt.key") }

func store() *image.Store {
	return &image.Store{Root: filepath.Join(home(), "images"), IDShift: idShift}
}

func backends() map[string]sandbox.Backend {
	return map[string]sandbox.Backend{
		"native": native.New(native.Options{IDShift: idShift}),
		"gvisor": gvisor.New(gvisor.Options{IDShift: idShift}),
	}
}

// newEngine builds an engine with the signing key, creating the key on first use.
func newEngine(receiptDir string) (*engine.Engine, error) {
	if err := os.MkdirAll(home(), 0o700); err != nil {
		return nil, err
	}
	key, err := receipt.LoadOrCreateKey(keyPath())
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	if receiptDir == "" {
		receiptDir = filepath.Join(home(), "receipts")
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
