package engine

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/prototype/policy"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/receipt"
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

// Run writes no receipt that Verify would refuse for its size.
func TestRunRefusesAnOversizedReceipt(t *testing.T) {
	s := fakeSession(t, &fakeSandbox{upper: t.TempDir()})
	out, err := s.Run(t.Context(), []string{"echo", strings.Repeat("a", receipt.MaxEnvelopeBytes*3/4)})
	if err == nil {
		t.Fatalf("an envelope of %d bytes was accepted", len(out.Envelope))
	}
	if files, err := os.ReadDir(s.e.ReceiptDir); err != nil || len(files) != 0 {
		t.Errorf("%d receipts written, error %v", len(files), err)
	}
}

// An argument that JSON or execve would change is refused with its position,
// and nothing runs: the command would act on another name than the one given,
// and its receipt would sign that name.
func TestRunRefusesAnArgumentItWouldChange(t *testing.T) {
	ran := 0
	s := fakeSession(t, &fakeSandbox{upper: t.TempDir(), exec: func() { ran++ }})
	for _, arg := range []string{"caf\xe9", "a\x00b"} {
		if _, err := s.Run(t.Context(), []string{"rm", arg}); err == nil || !strings.Contains(err.Error(), "argv[1]") {
			t.Errorf("%q: err = %v, want a refusal that names argv[1]", arg, err)
		}
	}
	files, err := os.ReadDir(s.e.ReceiptDir)
	if ran != 0 || err != nil || len(files) != 0 {
		t.Errorf("%d commands ran and %d receipts were written (%v)", ran, len(files), err)
	}

	// Text that is valid UTF-8 is signed as it was given, U+FFFD included.
	argv := []string{"rm", "café", "caf\ufffd", ""}
	out, err := s.Run(t.Context(), argv)
	if err != nil {
		t.Fatal(err)
	}
	r, err := receipt.Verify(out.Envelope, s.e.Key.Public().(ed25519.PublicKey))
	if err != nil || !slices.Equal(r.Argv, argv) || ran != 1 {
		t.Errorf("signed argv %q (%v) after %d commands, want %q", r.Argv, err, ran, argv)
	}
	if got := filepath.Base(out.ReceiptPath); got != "fake-1.json" {
		t.Errorf("the receipt of the first command is %s", got)
	}
}
