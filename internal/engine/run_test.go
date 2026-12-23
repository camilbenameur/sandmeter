package engine

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/prototype/policy"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

// fakeSandbox is a sandbox whose writable layer is a directory of the test
// and whose command is exec.
type fakeSandbox struct {
	sandbox.Sandbox
	upper string
	exec  func()
}

func (f *fakeSandbox) Exec(context.Context, []string) (sandbox.Result, error) {
	if f.exec != nil {
		f.exec()
	}
	return sandbox.Result{}, nil
}

func (f *fakeSandbox) Layers() (string, []string) { return f.upper, nil }

func (f *fakeSandbox) DiffBase() string { return "image" }

func fakeSession(t *testing.T, sb *fakeSandbox) *Session {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Session{ID: "fake", Backend: "fake", Policy: policy.Default(), e: &Engine{Key: key, ReceiptDir: t.TempDir()}, sb: sb}
}

// A command that was cancelled still has a receipt that lists what it wrote.
func TestRunCancelledCommandKeepsItsDiff(t *testing.T) {
	upper := t.TempDir()
	if err := os.WriteFile(filepath.Join(upper, "written"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	out, err := fakeSession(t, &fakeSandbox{upper: upper, exec: cancel}).Run(ctx, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if d := out.Receipt.Diff; d.Truncated || len(d.Entries) != 1 {
		t.Errorf("truncated %v with %d entries, want the one file", d.Truncated, len(d.Entries))
	}
}
