package cgroup

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// TestReclaimGroupsSparesAYoungGroup: a worker that is slow to enter its
// leaf, however slow, is not taken for dead while its group is young.
func TestReclaimGroupsSparesAYoungGroup(t *testing.T) {
	f, p := fakeParent(t)
	name := "w-" + strings.Repeat("d", 32)
	g, err := p.NewGroup(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.NewHelperLeaf("worker", sandbox.NoLimit(), sandbox.NoLimit(), sandbox.NoLimit()); err != nil {
		t.Fatal(err)
	}
	k := f.kernel()
	k.young = time.Hour
	strict := &Parent{path: p.path, k: k}
	if got, err := strict.ReclaimGroups(withTimeout(t, 5*time.Second)); err != nil || len(got) != 0 {
		t.Fatalf("reclaimed %v, %v; want nothing: the group was made just now", got, err)
	}
	if !f.exists(f.rel(g.Path())) {
		t.Fatal("a young group was removed")
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(g.Path(), old, old); err != nil {
		t.Fatal(err)
	}
	got, err := strict.ReclaimGroups(withTimeout(t, 5*time.Second))
	if err != nil || !slices.Equal(got, []string{name}) {
		t.Errorf("reclaimed %v, %v; want the old group", got, err)
	}
}

// TestTheProductionKernelHasItsPatience: the delays that keep a live worker
// from being taken for a dead one are not zero, and the polling ones are
// positive.
func TestTheProductionKernelHasItsPatience(t *testing.T) {
	if linux.grace < 100*time.Millisecond || linux.young < 10*time.Second {
		t.Errorf("grace %v and young %v are too short to tell a worker being started from a dead one", linux.grace, linux.young)
	}
	if linux.poll <= 0 || linux.retry <= 0 {
		t.Errorf("poll %v and retry %v must be positive", linux.poll, linux.retry)
	}
}
