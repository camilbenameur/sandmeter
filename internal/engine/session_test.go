package engine

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/prototype/policy"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

// fakeSandbox is a sandbox whose writable layer is a plain directory, which
// Stop removes as the backends do.
type fakeSandbox struct {
	upper   string
	exec    func() // called while the command runs
	layers  func() // called when the engine asks for the layers, before the diff
	stopped chan struct{}
}

func (f *fakeSandbox) ID() string { return "fake" }
func (f *fakeSandbox) Exec(context.Context, []string) (sandbox.Result, error) {
	if f.exec != nil {
		f.exec()
	}
	return sandbox.Result{}, nil
}
func (f *fakeSandbox) Snapshot(context.Context) (sandbox.SnapshotID, error) { return "", nil }
func (f *fakeSandbox) Restore(context.Context, sandbox.SnapshotID) error    { return nil }
func (f *fakeSandbox) Stop(context.Context) error {
	err := os.RemoveAll(f.upper)
	close(f.stopped)
	return err
}
func (f *fakeSandbox) Layers() (string, []string) {
	if f.layers != nil {
		f.layers()
	}
	return f.upper, nil
}
func (f *fakeSandbox) DiffBase() string { return "image" }

func fakeSession(t *testing.T, sb sandbox.Sandbox) *Session {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Key: key}
	s := &Session{ID: "fake", Backend: "fake", Policy: policy.Default(), e: e, sb: sb}
	e.sessions = map[string]*Session{s.ID: s}
	return s
}

// TestStopWaitsForTheReceiptOfARun stops a session between the command and
// the diff of its run: the receipt must still list the whole layer.
func TestStopWaitsForTheReceiptOfARun(t *testing.T) {
	sb := &fakeSandbox{upper: t.TempDir(), stopped: make(chan struct{})}
	if err := os.WriteFile(filepath.Join(sb.upper, "change"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := fakeSession(t, sb)
	stopErr := make(chan error, 1)
	sb.layers = func() {
		go func() { stopErr <- s.Stop(context.Background()) }()
		select {
		case <-sb.stopped:
		case <-time.After(200 * time.Millisecond):
		}
	}
	out, err := s.Run(context.Background(), []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(out.Receipt.Diff.Entries); n != 1 {
		t.Errorf("the signed receipt lists %d entries, want 1", n)
	}
	if err := <-stopErr; err != nil {
		t.Fatal(err)
	}
}

// TestCancelAndTheDiff: a cancel that arrives once the diff has started cuts
// it, and one that ended the command does not.
func TestCancelAndTheDiff(t *testing.T) {
	for _, duringDiff := range []bool{true, false} {
		sb := &fakeSandbox{upper: t.TempDir(), stopped: make(chan struct{})}
		if err := os.WriteFile(filepath.Join(sb.upper, "change"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if duringDiff {
			sb.layers = cancel
		} else {
			sb.exec = cancel
		}
		out, err := fakeSession(t, sb).Run(ctx, []string{"true"})
		if err != nil {
			t.Fatal(err)
		}
		d := out.Receipt.Diff
		if d.Truncated != duringDiff || (len(d.Entries) == 1) == duringDiff {
			t.Errorf("cancel during the diff %v: truncated %v, %d entries", duringDiff, d.Truncated, len(d.Entries))
		}
	}
}
