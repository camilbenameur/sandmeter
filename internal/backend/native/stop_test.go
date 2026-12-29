//go:build linux

package native

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/claim"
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
