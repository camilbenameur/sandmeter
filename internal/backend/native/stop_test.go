//go:build linux

package native

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/claim"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

// busyFS is a filesystem whose first release fails.
type busyFS struct {
	filesystem
	closes int
}

func (f *busyFS) Close() error {
	f.closes++
	if f.closes == 1 {
		return errors.New("device busy")
	}
	return nil
}

func TestAFailedStopCanBeRetried(t *testing.T) {
	ctx := context.Background()
	files := &busyFS{}
	lock := filepath.Join(t.TempDir(), "000000000001.lock")
	held, err := claim.Take(lock)
	if err != nil {
		t.Fatal(err)
	}
	s := &Sandbox{stack: files, claim: held}
	if err := s.Stop(ctx); err == nil {
		t.Fatal("the failure was not reported")
	}
	// What is left still has an owner.
	if _, err := claim.Abandoned(lock); !errors.Is(err, claim.ErrHeld) {
		t.Errorf("the claim after a failed Stop: %v, want ErrHeld", err)
	}
	// The filesystem may be half released: nothing runs on it.
	if _, err := s.Exec(ctx, []string{"true"}); err == nil {
		t.Error("Exec was accepted after Stop")
	}
	if _, err := s.Snapshot(ctx); err == nil {
		t.Error("Snapshot was accepted after Stop")
	}
	if err := s.Restore(ctx, "image"); err == nil {
		t.Error("Restore was accepted after Stop")
	}
	for range 2 {
		if err := s.Stop(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if files.closes != 2 {
		t.Errorf("%d releases, want 2", files.closes)
	}
	if _, err := claim.Abandoned(lock); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the claim after Stop: %v, want none", err)
	}
}

// A command that could not remove what it made on the host leaves the claim
// behind, so that "sandmeterd gc" finds it.
func TestAStopKeepsTheClaimWhenACommandLeftItsCgroup(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs an init that cannot be started, which root's can")
	}
	ctx := context.Background()
	// A group with something in it cannot be removed.
	group := t.TempDir()
	if err := os.WriteFile(filepath.Join(group, "leftover"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { newCgroup = cgroup.New })
	newCgroup = func(string, string, sandbox.Limits) (*cgroup.Group, error) {
		return &cgroup.Group{Path: group}, nil
	}
	lock := filepath.Join(t.TempDir(), "000000000001.lock")
	held, err := claim.Take(lock)
	if err != nil {
		t.Fatal(err)
	}
	s := &Sandbox{b: &Backend{opts: Options{IDShift: 1879048192}}, stack: &busyFS{closes: 1}, claim: held}
	if _, err := s.Exec(ctx, []string{"true"}); err == nil {
		t.Fatal("a plain user started the init of a sandbox")
	}
	if err := s.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	left, err := claim.Abandoned(lock)
	if err != nil {
		t.Fatalf("the claim after Stop: %v, want one that can be taken over", err)
	}
	left.Close()
}
