//go:build linux

package native

import (
	"context"
	"errors"
	"testing"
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
	fs := &busyFS{}
	s := &Sandbox{stack: fs}
	if err := s.Stop(ctx); err == nil {
		t.Fatal("the failure was not reported")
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
	if fs.closes != 2 {
		t.Errorf("%d releases, want 2", fs.closes)
	}
}
