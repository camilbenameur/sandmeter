package cgroup

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// testID returns an identifier whose text is the digit repeated.
func testID(t *testing.T, digit string) ids.ID {
	t.Helper()
	id, err := ids.Parse(strings.Repeat(digit, 32))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func withTimeout(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func TestOpenParentCreatesAndEnables(t *testing.T) {
	f := newFakeFS(t, "cpuset cpu io memory pids", "cpu")
	path := filepath.Join(f.root, "sandmeter")
	p, err := openParent(f.kernel(), path)
	if err != nil {
		t.Fatal(err)
	}
	if p.Path() != path {
		t.Errorf("Path() = %q", p.Path())
	}
	if got := f.get("cgroup.subtree_control"); got != "cpu memory pids" {
		t.Errorf("the group above hands down %q, want cpu, memory and pids", got)
	}
	if got := f.get("sandmeter", "cgroup.subtree_control"); got != "cpu memory pids" {
		t.Errorf("the parent hands down %q, want cpu, memory and pids", got)
	}
	// Only what was missing is written to the group above.
	if want := "cgroup.subtree_control=+memory +pids"; !slices.Contains(f.writes, want) {
		t.Errorf("writes %q, want one %q", f.writes, want)
	}

	// Opening it again finds everything in place and writes nothing.
	f.writes = nil
	if _, err := openParent(f.kernel(), path); err != nil {
		t.Fatal(err)
	}
	if len(f.writes) != 0 {
		t.Errorf("a parent that was ready was written to: %q", f.writes)
	}
}

func TestOpenParentRefusals(t *testing.T) {
	f := newFakeFS(t, "cpu memory pids", "")
	k := f.kernel()
	for _, path := range []string{"", "relative/path", f.root + "/a/../b", f.root + "/a/", "/"} {
		if _, err := openParent(k, path); err == nil {
			t.Errorf("accepted the path %q", path)
		}
	}
	// Not on the cgroup filesystem.
	elsewhere := filepath.Join(t.TempDir(), "sandmeter")
	_, err := openParent(k, elsewhere)
	if err == nil || !strings.Contains(err.Error(), "cgroup v2") {
		t.Errorf("a path outside the cgroup filesystem: %v, want an error that names cgroup v2", err)
	}
	if _, serr := os.Stat(elsewhere); !errors.Is(serr, fs.ErrNotExist) {
		t.Errorf("a directory was created outside the cgroup filesystem: %v", serr)
	}
}

// TestOpenParentRemovesWhatItCreated: a parent that cannot be made usable is
// not left behind as an empty group.
func TestOpenParentRemovesWhatItCreated(t *testing.T) {
	f := newFakeFS(t, "cpu memory", "")
	_, err := openParent(f.kernel(), filepath.Join(f.root, "sandmeter"))
	if err == nil || !strings.Contains(err.Error(), "pids") {
		t.Fatalf("error %v, want one that names the missing controller pids", err)
	}
	if got := f.groups(); len(got) != 0 {
		t.Errorf("groups left behind: %v", got)
	}

	// A parent that existed before is not removed when it cannot be used.
	f = newFakeFS(t, "cpu memory pids", "cpu memory pids")
	if err := f.mkdir(filepath.Join(f.root, "existing")); err != nil {
		t.Fatal(err)
	}
	f.fail["existing/cgroup.subtree_control"] = unix.EACCES
	if _, err := openParent(f.kernel(), filepath.Join(f.root, "existing")); !errors.Is(err, unix.EACCES) {
		t.Fatalf("error %v, want EACCES", err)
	}
	if !f.exists("existing") {
		t.Error("a group that OpenParent did not create was removed")
	}
}

// TestOpenParentSaysWhatToDoAboutABusyGroup: the kernel answers EBUSY when a
// group that holds processes is asked to hand controllers down. That is the
// case of a service in the group of its unit and of a program in a
// container, and the bare errno tells an operator nothing.
func TestOpenParentSaysWhatToDoAboutABusyGroup(t *testing.T) {
	// The process sits in the group above the parent it asks for.
	f := newFakeFS(t, "cpu memory pids", "cpu memory pids")
	unit := filepath.Join(f.root, "unit")
	if err := f.mkdir(unit); err != nil {
		t.Fatal(err)
	}
	f.populate(unit, "4242")
	_, err := openParent(f.kernel(), filepath.Join(unit, "sandmeter"))
	if !errors.Is(err, ErrBusyParent) || !errors.Is(err, unix.EBUSY) {
		t.Fatalf("error %v, want one that wraps ErrBusyParent and EBUSY", err)
	}
	for _, want := range []string{unit + " holds processes", "move them into a leaf", "delegated subtree"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error %q does not say %q", err, want)
		}
	}
	if f.exists("unit", "sandmeter") {
		t.Error("the parent that could not be used was left behind")
	}

	// Once the process has moved to a leaf of that group, the same group
	// can be the parent.
	k := f.kernel()
	f.empty(unit)
	if err := moveToLeaf(k, unit, "supervisor", 4242); err != nil {
		t.Fatal(err)
	}
	if got := f.get("unit", "supervisor", "cgroup.procs"); got != "4242" {
		t.Errorf("the leaf holds %q, want the process that moved", got)
	}
	p, err := openParent(k, unit)
	if err != nil {
		t.Fatalf("after the move to a leaf: %v", err)
	}
	if _, err := p.NewSession(testID(t, "a"), sandbox.Limits{CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.NoLimit(), PIDs: sandbox.NoLimit()}, 0); err != nil {
		t.Errorf("a session under the unit's group: %v", err)
	}
}

func TestMoveToLeaf(t *testing.T) {
	f := newFakeFS(t, "cpu memory pids", "cpu memory pids")
	k := f.kernel()
	for _, name := range []string{"", "Supervisor", "a/b", "..", "w-" + strings.Repeat("0", 32), strings.Repeat("a", 32)} {
		if err := moveToLeaf(k, f.root, name, 1); err == nil {
			t.Errorf("accepted the leaf name %q", name)
		}
	}
	// A leaf that exists is used; one that was created and cannot be
	// entered is removed again.
	if err := moveToLeaf(k, f.root, "supervisor", 7); err != nil {
		t.Fatal(err)
	}
	if err := moveToLeaf(k, f.root, "supervisor", 8); err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(f.get("supervisor", "cgroup.procs")); !slices.Equal(got, []string{"7", "8"}) {
		t.Errorf("the leaf holds %v", got)
	}
	f.fail["other/cgroup.procs"] = unix.EACCES
	if err := moveToLeaf(k, f.root, "other", 9); !errors.Is(err, unix.EACCES) {
		t.Fatalf("error %v, want EACCES", err)
	}
	if f.exists("other") {
		t.Error("the leaf that could not be entered was left behind")
	}
}

func TestCurrentFrom(t *testing.T) {
	for text, want := range map[string]string{
		"0::/\n":                               Root,
		"0::/system.slice/sandmeter.service\n": Root + "/system.slice/sandmeter.service",
		"12:pids:/user.slice\n1:name=systemd:/x\n0::/user.slice/user-1000.slice/session-3.scope\n": Root + "/user.slice/user-1000.slice/session-3.scope",
	} {
		got, err := currentFrom(text)
		if err != nil || got != want {
			t.Errorf("currentFrom(%q) = %q, %v; want %q", text, got, err, want)
		}
	}
	for _, text := range []string{"", "12:pids:/user.slice\n", "0::relative\n", "0::/a/../b\n", "0::/gone (deleted)\n"} {
		if got, err := currentFrom(text); err == nil {
			t.Errorf("currentFrom(%q) = %q, want an error", text, got)
		}
	}
	// Whatever this host is, the answer is a group below the root or an
	// error.
	if dir, err := Current(); err == nil && !strings.HasPrefix(dir, Root) {
		t.Errorf("Current() = %q, not below %s", dir, Root)
	}
}

func TestNewGroupNamesOnlyWorkerGroups(t *testing.T) {
	f, p := fakeParent(t)
	for _, name := range []string{
		"", "w-", "worker", strings.Repeat("a", 32), "w-" + strings.Repeat("a", 31), "w-" + strings.Repeat("a", 33),
		"w-" + strings.Repeat("A", 32), "x-" + strings.Repeat("a", 32), "w-" + strings.Repeat("a", 31) + "/", "../w-" + strings.Repeat("a", 32),
	} {
		if g, err := p.NewGroup(name); err == nil {
			t.Errorf("NewGroup accepted the name %q (%s)", name, g.Path())
		}
	}
	if got := f.groups(); !slices.Equal(got, []string{"sandmeter"}) {
		t.Errorf("groups after refused names: %v", got)
	}

	name := "w-" + strings.Repeat("a", 32)
	g, err := p.NewGroup(name)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.get("sandmeter", name, "cgroup.subtree_control"); got != "cpu memory pids" {
		t.Errorf("the worker group hands down %q", got)
	}
	if _, err := p.NewGroup(name); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a second group of the same name: %v, want an error that wraps ErrExist", err)
	}
	// A worker group is a parent: it takes a worker leaf and sessions.
	leaf, err := g.NewHelperLeaf("worker", sandbox.NoLimit(), sandbox.AtMost(1<<30), sandbox.NoLimit())
	if err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{
		"cpu.max": "max 100000", "memory.max": "1073741824", "memory.swap.max": "0", "memory.oom.group": "1", "pids.max": "max",
	} {
		if got := f.get("sandmeter", name, "worker", file); got != want {
			t.Errorf("%s of the worker leaf = %q, want %q", file, got, want)
		}
	}
	if leaf.Path() != filepath.Join(g.Path(), "worker") {
		t.Errorf("leaf path %q", leaf.Path())
	}
	if _, err := g.NewHelperLeaf("fetch", sandbox.AtMost(500), sandbox.AtMost(256<<20), sandbox.AtMost(32)); err != nil {
		t.Fatal(err)
	}
	if got := f.get("sandmeter", name, "fetch", "cpu.max"); got != "50000 100000" {
		t.Errorf("cpu.max of a leaf limited to half a core = %q", got)
	}
	// A limit nobody filled in is refused, and nothing is created.
	if _, err := g.NewHelperLeaf("unfilled", sandbox.NoLimit(), sandbox.Limit{}, sandbox.NoLimit()); err == nil {
		t.Error("a leaf with a limit left at its zero value was created")
	}
	if f.exists("sandmeter", name, "unfilled") {
		t.Error("the refused leaf exists")
	}
}

func TestDestroyKillsAndRemovesTheWholeGroup(t *testing.T) {
	f, p := fakeParent(t)
	g, err := p.NewGroup("w-" + strings.Repeat("b", 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.NewHelperLeaf("worker", sandbox.NoLimit(), sandbox.NoLimit(), sandbox.NoLimit()); err != nil {
		t.Fatal(err)
	}
	s, err := g.NewSession(testID(t, "1"), sandbox.Limits{CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.NoLimit(), PIDs: sandbox.NoLimit()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := s.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	f.populate(leaf.Path(), "100")
	f.populate(filepath.Join(g.Path(), "worker"), "101")

	if err := g.Destroy(withTimeout(t, 5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := f.groups(); !slices.Equal(got, []string{"sandmeter"}) {
		t.Errorf("groups after Destroy: %v", got)
	}
	// One write to cgroup.kill of the group itself: the kernel applies it to
	// everything below.
	if !slices.Equal(f.killed, []string{f.rel(g.Path())}) {
		t.Errorf("cgroup.kill was written to %v, want the group alone", f.killed)
	}
	// Gone is gone.
	if err := g.Destroy(withTimeout(t, time.Second)); err != nil {
		t.Errorf("Destroy of a group that is gone: %v", err)
	}
}

// TestReclaimGroupsRemovesOnlyGroupsWithoutAnOwner: a worker group is
// removed when nobody is in its worker leaf, whatever else it holds, and
// nothing of another name is touched.
func TestReclaimGroupsRemovesOnlyGroupsWithoutAnOwner(t *testing.T) {
	f, p := fakeParent(t)
	name := func(digit string) string { return "w-" + strings.Repeat(digit, 32) }
	noLimits := sandbox.Limits{CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.NoLimit(), PIDs: sandbox.NoLimit()}
	newGroup := func(digit string, workerAlive, withLeaf bool) *Parent {
		t.Helper()
		g, err := p.NewGroup(name(digit))
		if err != nil {
			t.Fatal(err)
		}
		if withLeaf {
			leaf, err := g.NewHelperLeaf("worker", sandbox.NoLimit(), sandbox.NoLimit(), sandbox.NoLimit())
			if err != nil {
				t.Fatal(err)
			}
			if workerAlive {
				f.populate(leaf.Path(), "500")
			}
		}
		return g
	}

	live := newGroup("1", true, true)
	// The owner is dead and a command of one of its sessions still runs.
	dead := newGroup("2", false, true)
	s, err := dead.NewSession(testID(t, "9"), noLimits, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := s.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	f.populate(leaf.Path(), "600")
	// Created, and its creator died before the worker leaf existed.
	newGroup("3", false, false)
	// Not worker groups: a session of a directly started sandmeter with a
	// running command, a leaf, and a group of somebody else's.
	direct, err := p.NewSession(testID(t, "8"), noLimits, 0)
	if err != nil {
		t.Fatal(err)
	}
	directLeaf, err := direct.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	f.populate(directLeaf.Path(), "700")
	if _, err := p.NewHelperLeaf("supervisor", sandbox.NoLimit(), sandbox.NoLimit(), sandbox.NoLimit()); err != nil {
		t.Fatal(err)
	}
	if err := f.mkdir(filepath.Join(p.Path(), "w-not-ours")); err != nil {
		t.Fatal(err)
	}

	got, err := p.ReclaimGroups(withTimeout(t, 5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{name("2"), name("3")}; !slices.Equal(got, want) {
		t.Errorf("reclaimed %v, want %v", got, want)
	}
	want := []string{
		"sandmeter",
		"sandmeter/" + testID(t, "8").String(), "sandmeter/" + testID(t, "8").String() + "/c1",
		"sandmeter/supervisor",
		"sandmeter/" + name("1"), "sandmeter/" + name("1") + "/worker",
		"sandmeter/w-not-ours",
	}
	slices.Sort(want)
	if groups := f.groups(); !slices.Equal(groups, want) {
		t.Errorf("groups left:\n%v\nwant:\n%v", groups, want)
	}
	if f.get(f.rel(directLeaf.Path()), "cgroup.procs") != "700" || f.get(f.rel(live.Path()), "worker", "cgroup.procs") != "500" {
		t.Error("a process outside the reclaimed groups was killed")
	}

	// Nothing left to reclaim.
	if got, err := p.ReclaimGroups(withTimeout(t, time.Second)); err != nil || len(got) != 0 {
		t.Errorf("a second pass reclaimed %v, %v", got, err)
	}
}

// TestReclaimGroupsLooksTwice: a group whose worker arrives between the two
// looks is being created, not abandoned.
func TestReclaimGroupsLooksTwice(t *testing.T) {
	f, p := fakeParent(t)
	g, err := p.NewGroup("w-" + strings.Repeat("c", 32))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := g.NewHelperLeaf("worker", sandbox.NoLimit(), sandbox.NoLimit(), sandbox.NoLimit())
	if err != nil {
		t.Fatal(err)
	}
	k := f.kernel()
	k.grace = 300 * time.Millisecond
	slow := &Parent{path: p.path, k: k}
	go func() {
		time.Sleep(20 * time.Millisecond)
		f.populate(leaf.Path(), "900")
	}()
	got, err := slow.ReclaimGroups(withTimeout(t, 5*time.Second))
	if err != nil || len(got) != 0 {
		t.Errorf("reclaimed %v, %v; want nothing: the worker arrived between the two looks", got, err)
	}
	if !f.exists(f.rel(leaf.Path())) {
		t.Error("the group of a worker that was starting was removed")
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	f.empty(g.Path())
	if _, err := slow.ReclaimGroups(cancelled); !errors.Is(err, context.Canceled) {
		t.Errorf("with a cancelled context: %v", err)
	}
}

func TestReclaimRemovesASessionByItsName(t *testing.T) {
	f, p := fakeParent(t)
	id := testID(t, "4")
	s, err := p.NewSession(id, sandbox.Limits{CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.NoLimit(), PIDs: sandbox.NoLimit()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"c1", "egress"} {
		leaf, err := s.NewLeaf(name)
		if err != nil {
			t.Fatal(err)
		}
		f.populate(leaf.Path(), "77")
	}
	other, err := p.NewSession(testID(t, "5"), sandbox.Limits{CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.NoLimit(), PIDs: sandbox.NoLimit()}, 0)
	if err != nil {
		t.Fatal(err)
	}

	// A second handle on the same parent, as the sweep of another process
	// has: it knows the session by its identifier only.
	sweeper := &Parent{path: p.path, k: f.kernel()}
	if err := sweeper.Reclaim(withTimeout(t, 5*time.Second), id); err != nil {
		t.Fatal(err)
	}
	if got := f.groups(); !slices.Equal(got, []string{"sandmeter", f.rel(other.Path())}) {
		t.Errorf("groups left: %v", got)
	}
	if err := sweeper.Reclaim(withTimeout(t, time.Second), id); err != nil {
		t.Errorf("reclaiming a session that has no group: %v", err)
	}
	if err := sweeper.Reclaim(context.Background(), ids.ID{}); err == nil {
		t.Error("the zero identifier was accepted")
	}
}

// TestReclaimFindsTheSessionOfADeadWorker: a session lives under the group
// of the worker that made it, and the sweep knows it by its identifier
// alone. The processes of a command that still runs there are ended, and
// the group of the worker, which is ReclaimGroups' to remove, stays.
func TestReclaimFindsTheSessionOfADeadWorker(t *testing.T) {
	f, p := fakeParent(t)
	noLimits := sandbox.Limits{CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.NoLimit(), PIDs: sandbox.NoLimit()}
	g, err := p.NewGroup("w-" + strings.Repeat("a", 32))
	if err != nil {
		t.Fatal(err)
	}
	other, err := p.NewGroup("w-" + strings.Repeat("b", 32))
	if err != nil {
		t.Fatal(err)
	}
	id := testID(t, "6")
	s, err := g.NewSession(id, noLimits, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := s.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	f.populate(leaf.Path(), "4242")
	// A session of the same name nowhere else, and one of a neighbour that
	// must stay.
	neighbour, err := other.NewSession(testID(t, "7"), noLimits, 0)
	if err != nil {
		t.Fatal(err)
	}
	nleaf, err := neighbour.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	f.populate(nleaf.Path(), "4343")

	if err := p.Reclaim(withTimeout(t, 5*time.Second), id); err != nil {
		t.Fatal(err)
	}
	if f.exists(f.rel(s.Path())) {
		t.Errorf("the session group of the dead worker was left: %v", f.groups())
	}
	if !slices.Contains(f.killed, f.rel(s.Path())) {
		t.Errorf("cgroup.kill was not written to the session; killed: %v", f.killed)
	}
	if !f.exists(f.rel(g.Path())) {
		t.Error("the group of the worker was removed by Reclaim: it is ReclaimGroups' to remove")
	}
	if f.get(f.rel(nleaf.Path()), "cgroup.procs") != "4343" {
		t.Error("the session of another worker was touched")
	}
}
