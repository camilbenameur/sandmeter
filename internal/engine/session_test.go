package engine

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/prototype/policy"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

// sessionSandbox is a sandbox whose writable layer is a plain directory, which
// Stop removes as the backends do.
type sessionSandbox struct {
	upper   string
	exec    func() // called while the command runs
	layers  func() // called when the engine asks for the layers, before the diff
	stopped chan struct{}
	busy    int // how many calls of Stop fail before one succeeds
}

func (f *sessionSandbox) ID() string { return "fake" }
func (f *sessionSandbox) Exec(context.Context, []string) (sandbox.Result, error) {
	if f.exec != nil {
		f.exec()
	}
	return sandbox.Result{}, nil
}
func (f *sessionSandbox) Snapshot(context.Context) (sandbox.SnapshotID, error) { return "", nil }
func (f *sessionSandbox) Restore(context.Context, sandbox.SnapshotID) error    { return nil }
func (f *sessionSandbox) Stop(context.Context) error {
	if f.busy > 0 {
		f.busy--
		return errors.New("device busy")
	}
	err := os.RemoveAll(f.upper)
	close(f.stopped)
	return err
}
func (f *sessionSandbox) Layers() (string, []string) {
	if f.layers != nil {
		f.layers()
	}
	return f.upper, nil
}
func (f *sessionSandbox) DiffBase() string { return "image" }

func stubSession(t *testing.T, sb sandbox.Sandbox) *Session {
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
	sb := &sessionSandbox{upper: t.TempDir(), stopped: make(chan struct{})}
	if err := os.WriteFile(filepath.Join(sb.upper, "change"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := stubSession(t, sb)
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
		sb := &sessionSandbox{upper: t.TempDir(), stopped: make(chan struct{})}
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
		out, err := stubSession(t, sb).Run(ctx, []string{"true"})
		if err != nil {
			t.Fatal(err)
		}
		d := out.Receipt.Diff
		if d.Truncated != duringDiff || (len(d.Entries) == 1) == duringDiff {
			t.Errorf("cancel during the diff %v: truncated %v, %d entries", duringDiff, d.Truncated, len(d.Entries))
		}
	}
}

// TestTheDiffOfACancelledCommandEnds: nobody can cancel that diff any more, so
// it is cut by a time limit, and the receipt is still signed.
func TestTheDiffOfACancelledCommandEnds(t *testing.T) {
	defer func(old time.Duration) { cancelledDiffTime = old }(cancelledDiffTime)
	cancelledDiffTime = time.Millisecond

	sb := &sessionSandbox{upper: t.TempDir(), stopped: make(chan struct{})}
	if err := os.WriteFile(filepath.Join(sb.upper, "change"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	sb.exec = cancel
	sb.layers = func() { time.Sleep(20 * time.Millisecond) }
	out, err := stubSession(t, sb).Run(ctx, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Receipt.Diff.Truncated || len(out.Envelope) == 0 {
		t.Errorf("truncated %v, an envelope of %d bytes; want a signed, truncated diff", out.Receipt.Diff.Truncated, len(out.Envelope))
	}
}

func TestAFailedStopCanBeRetried(t *testing.T) {
	sb := &sessionSandbox{upper: t.TempDir(), stopped: make(chan struct{}), busy: 1}
	s := stubSession(t, sb)
	if err := s.Stop(context.Background()); err == nil {
		t.Fatal("the failure of the sandbox was not reported")
	}
	again, err := s.e.Session(s.ID)
	if err != nil {
		t.Fatalf("the session is gone after a failed stop: %v", err)
	}
	if err := again.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.e.Session(s.ID); err == nil {
		t.Error("the session is still known after it was stopped")
	}
}
