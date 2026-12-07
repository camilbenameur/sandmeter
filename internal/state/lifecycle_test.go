//go:build linux

package state

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/ids"
)

// TestRemoveAfterTheRegistryWasClosed: a session stays usable when the
// registry it came from is closed, as Registry.Close says. The removal
// worked through the registry's descriptor of the state directory, which
// Close had closed, and failed with EBADF.
func TestRemoveAfterTheRegistryWasClosed(t *testing.T) {
	r := openRegistry(t)
	s := newSession(t, r, 1000)
	fill(t, s.Dir())
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(context.Background()); err != nil {
		t.Fatalf("Remove after the registry was closed: %v", err)
	}
	if exists(s.Dir()) {
		t.Error("the directory is still there")
	}
}

// TestFailedRemoveAfterTheRegistryWasClosedTakesBackTheMark: when the
// removal fails for a real reason, the release mark is taken back through
// the session's own descriptor too, so that a later sweep reports the
// session as the orphan it is.
func TestFailedRemoveAfterTheRegistryWasClosedTakesBackTheMark(t *testing.T) {
	r := openRegistry(t)
	s := newSession(t, r, 1000)
	fill(t, s.Dir())
	r.Close()

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Remove(cancelled); err == nil {
		t.Fatal("Remove with a cancelled context succeeded")
	}
	if exists(filepath.Join(s.Dir(), stampFile)) {
		t.Error("the session is still marked as released after a removal that failed")
	}
	if err := s.Remove(context.Background()); err != nil {
		t.Fatalf("Remove again: %v", err)
	}
}

// TestRemoveOfAClosedSessionSaysWhy: Close gave up the lock, so the session
// is not removed through its Session any more, and the error says so.
func TestRemoveOfAClosedSessionSaysWhy(t *testing.T) {
	r := openRegistry(t)
	s := newSession(t, r, 1000)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	err := s.Remove(context.Background())
	if err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("Remove after Close: %v, want an error that says the session was closed", err)
	}
	if !exists(s.Dir()) {
		t.Error("the directory of a closed session was removed")
	}
	if err := s.Close(); err != nil {
		t.Errorf("a second Close: %v", err)
	}
}

// TestCreateRefusesTheGroupThatChownIgnores: 0xFFFFFFFF is the gid that
// fchown takes for "leave it", so the directory would have stayed root's
// with mode 0710 without anybody having asked for that. It is refused, and
// nothing is left behind.
func TestCreateRefusesTheGroupThatChownIgnores(t *testing.T) {
	r := openRegistry(t)
	gid := uint32(math.MaxUint32)
	if s, err := r.Create(CreateOptions{Owner: 1000, TraverseGID: &gid}); err == nil {
		s.Close()
		t.Fatal("a session was created with group 4294967295")
	}
	entries, err := os.ReadDir(r.Root())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if _, err := ids.Parse(e.Name()); err == nil {
			t.Errorf("session %q was left in the state directory", e.Name())
		}
	}
}

// TestSweepHoldsOneOrphanAtATime: a sweep over many orphans takes the lock
// of the one it works on and of no other, so it needs one descriptor, not
// one per orphan, and the others do not look live to the counts of
// other processes meanwhile.
func TestSweepHoldsOneOrphanAtATime(t *testing.T) {
	r := openRegistry(t)
	var dirs []string
	for i := 0; i < 6; i++ {
		dirs = append(dirs, orphan(t, r, 1000).Dir())
	}
	var heldAt []int
	rep, err := r.Sweep(context.Background(), SweepOptions{OnOrphan: func(Orphan) error {
		n := 0
		for _, d := range dirs {
			h, err := held(d, sessionLockFile)
			if err != nil && !os.IsNotExist(err) {
				t.Errorf("look at %s: %v", d, err)
			}
			if h {
				n++
			}
		}
		heldAt = append(heldAt, n)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(heldAt) != len(dirs) {
		t.Fatalf("OnOrphan was called %d times, want %d", len(heldAt), len(dirs))
	}
	for i, n := range heldAt {
		if n != 1 {
			t.Errorf("while orphan %d was reported, %d sessions were locked by the sweep, want 1", i, n)
		}
	}
	for _, e := range rep.Entries {
		if e.Kind != EntryOrphan || !e.Removed {
			t.Errorf("entry %+v, want an orphan that was removed", e)
		}
	}
}

// nilReclaimer is a Reclaimer whose methods dereference the receiver, as a
// typed nil of *cgroup.Parent would.
type nilReclaimer struct{ called *int }

func (n *nilReclaimer) Reclaim(context.Context, ids.ID) error { *n.called++; return nil }

// TestSweepRefusesATypedNilReclaimer: a nil pointer in the interface is not
// nil, and the first call on it would panic half-way through a sweep that
// had started to remove sessions. It is refused before anything is done, and
// a plain nil interface still means that no cgroups are reclaimed.
func TestSweepRefusesATypedNilReclaimer(t *testing.T) {
	r := openRegistry(t)
	s := orphan(t, r, 1000)
	var typed *nilReclaimer
	if _, err := r.Sweep(context.Background(), SweepOptions{Cgroups: typed}); err == nil || !strings.Contains(err.Error(), "nil") {
		t.Fatalf("Sweep with a typed nil: %v, want an error that names it", err)
	}
	if !exists(s.Dir()) {
		t.Fatal("the sweep removed a session although it refused to run")
	}
	if _, err := r.Sweep(context.Background(), SweepOptions{Cgroups: nil}); err != nil {
		t.Fatalf("Sweep with a nil interface: %v", err)
	}
	if exists(s.Dir()) {
		t.Error("the orphan was not removed by the sweep without cgroups")
	}
}
