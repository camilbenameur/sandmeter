//go:build linux

package state

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
)

// The sweep's reclaimer is the cgroup package's Parent. The two are only
// brought together by the engine and by root tests, so a change of either
// signature is caught here, where every build sees it.
var _ Reclaimer = (*cgroup.Parent)(nil)

// TestSweepRemovesWhatItCannotStampWhenItIsToGoAtOnce: the sandbox that
// filled the filesystem made the stamp impossible to write, and the sweep
// is what frees the space. The orphan is reported, and removed.
func TestSweepRemovesWhatItCannotStampWhenItIsToGoAtOnce(t *testing.T) {
	r := openRegistry(t)
	r.writeAtomic = func(*os.File, string, []byte, os.FileMode) error { return unix.ENOSPC }
	s := orphan(t, r, 1000)
	j := &journal{}
	rep, err := r.Sweep(context.Background(), j.options(0))
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if e := entry(t, rep, s.ID().String()); !e.Removed || !e.Reported {
		t.Errorf("the orphan whose stamp could not be written: %+v", e)
	}
	if exists(s.Dir()) {
		t.Error("the directory of the orphan is still there")
	}
	if len(j.orphans) != 1 {
		t.Errorf("OnOrphan was called %d times, want once", len(j.orphans))
	}
}

// TestSweepCallsOnOrphanAgainWhenTheStampWasNotWritten: where the directory
// is kept and the stamp cannot be written, the next sweep reports the session
// again. That is what the documentation of OnOrphan says it must expect.
func TestSweepCallsOnOrphanAgainWhenTheStampWasNotWritten(t *testing.T) {
	r := openRegistry(t)
	write := r.writeAtomic
	r.writeAtomic = func(*os.File, string, []byte, os.FileMode) error { return unix.ENOSPC }
	s := orphan(t, r, 1000)
	j := &journal{}
	rep, err := r.Sweep(context.Background(), j.options(time.Hour))
	if !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("sweep: %v, want the failure to stamp", err)
	}
	if e := entry(t, rep, s.ID().String()); e.Removed || e.Kept == "" {
		t.Errorf("the orphan was removed or not explained: %+v", e)
	}
	r.writeAtomic = write
	if _, err := r.Sweep(context.Background(), j.options(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(j.orphans) != 2 {
		t.Errorf("OnOrphan was called %d times, want twice: the first stamp was lost", len(j.orphans))
	}
	if _, err := r.Sweep(context.Background(), j.options(time.Hour)); err != nil || len(j.orphans) != 2 {
		t.Errorf("after the stamp was written OnOrphan was called again: %d calls, %v", len(j.orphans), err)
	}
}

// TestBusyWaitsForAShortHold: a process that counts the running commands
// holds each busy lock for an instant. Busy must outwait it, and must give
// up on a command that runs.
func TestBusyWaitsForAShortHold(t *testing.T) {
	if busyPatience != 100*time.Millisecond {
		t.Errorf("busyPatience is %v, want 100ms", busyPatience)
	}
	r := openRegistry(t)
	s := newSession(t, r, 1000)
	hold, err := s.Busy()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		hold()
	}()
	release, err := s.Busy()
	if err != nil {
		t.Fatalf("Busy against a lock held for 30 ms: %v", err)
	}
	// Now it is held for good, and a second command is refused.
	if _, err := s.Busy(); !errors.Is(err, ErrBusy) {
		t.Errorf("Busy against a command that runs: %v, want ErrBusy", err)
	}
	release()
}

// TestOwnFilesComeBeforeTheStamp pins the order in which a removal takes the
// registry's own files: whatever stops it half-way, the stamp that says that
// no report is due outlives the rest.
func TestOwnFilesComeBeforeTheStamp(t *testing.T) {
	if got := ownFiles[len(ownFiles)-1]; got != stampFile {
		t.Errorf("the last of the registry's own files is %q, want the stamp", got)
	}
}
