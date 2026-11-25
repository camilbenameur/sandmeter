package cgroup

import (
	"context"
	"errors"
	"io/fs"
	"math"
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

var unlimited = sandbox.Limits{CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.NoLimit(), PIDs: sandbox.NoLimit()}

func TestCPUQuota(t *testing.T) {
	for _, tc := range []struct {
		l    sandbox.Limit
		want string
	}{
		{sandbox.NoLimit(), "max 100000"},
		{sandbox.AtMost(10), "1000 100000"},
		{sandbox.AtMost(70), "7000 100000"},
		{sandbox.AtMost(500), "50000 100000"},
		{sandbox.AtMost(1000), "100000 100000"},
		{sandbox.AtMost(1500), "150000 100000"},
		{sandbox.AtMost(64000), "6400000 100000"},
		{sandbox.AtMost(maxQuotaUsec / quotaPerMilli), "17592186044400 100000"},
	} {
		got, err := cpuQuota(tc.l)
		if err != nil || got != tc.want {
			t.Errorf("cpuQuota(%+v) = %q, %v; want %q", tc.l, got, err, tc.want)
		}
	}
	for _, l := range []sandbox.Limit{sandbox.AtMost(1), sandbox.AtMost(MinCPUMillis - 1), sandbox.AtMost(maxQuotaUsec/quotaPerMilli + 1), sandbox.AtMost(math.MaxInt64)} {
		if got, err := cpuQuota(l); err == nil {
			t.Errorf("cpuQuota(%+v) = %q, want an error", l, got)
		}
	}
}

// TestNewSessionWritesTheLimits: the limits are on the session group, with
// swap refused and the whole group killed on out-of-memory, the task limit
// carries the backend's reserve, and the group hands the controllers down to
// its leaves.
func TestNewSessionWritesTheLimits(t *testing.T) {
	f, p := fakeParent(t)
	id := testID(t, "a")
	s, err := p.NewSession(id, sandbox.Limits{
		CPUMillis: sandbox.AtMost(500), MemoryBytes: sandbox.AtMost(256 << 20), PIDs: sandbox.AtMost(64),
	}, 16)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(p.Path(), id.String()); s.Path() != want {
		t.Errorf("Path() = %q, want %q", s.Path(), want)
	}
	rel := f.rel(s.Path())
	for file, want := range map[string]string{
		"cpu.max":                "50000 100000",
		"memory.max":             "268435456",
		"memory.swap.max":        "0",
		"memory.oom.group":       "1",
		"pids.max":               "80",
		"cgroup.subtree_control": "cpu memory pids",
		"cgroup.procs":           "",
	} {
		if got := f.get(rel, file); got != want {
			t.Errorf("%s = %q, want %q", file, got, want)
		}
	}

	got, err := s.ReadBack()
	if err != nil {
		t.Fatal(err)
	}
	want := Applied{CPUMax: "50000 100000", MemoryMax: "268435456", MemorySwapMax: "0", MemoryOOMGroup: "1", PIDsMax: "80"}
	if got != want {
		t.Errorf("ReadBack() = %+v, want %+v", got, want)
	}
	// What the kernel prints is what is reported, not what was written.
	f.put(s.Path(), "memory.max", "268431360\n")
	if got, _ := s.ReadBack(); got.MemoryMax != "268431360" {
		t.Errorf("ReadBack() reports memory.max %q after the kernel rounded it", got.MemoryMax)
	}
}

func TestNewSessionWithoutLimits(t *testing.T) {
	f, p := fakeParent(t)
	s, err := p.NewSession(testID(t, "b"), unlimited, 16)
	if err != nil {
		t.Fatal(err)
	}
	// Swap is refused and the group is killed whole even without a memory
	// limit; the reserve is not a limit by itself.
	for file, want := range map[string]string{
		"cpu.max": "max 100000", "memory.max": "max", "memory.swap.max": "0", "memory.oom.group": "1", "pids.max": "max",
	} {
		if got := f.get(f.rel(s.Path()), file); got != want {
			t.Errorf("%s = %q, want %q", file, got, want)
		}
	}
}

// TestReadBackSaysWhenSwapCannotBeLimited: on a kernel without
// memory.swap.max the session still starts, and what was lost is said where
// the record of the command is built from, instead of being dropped.
func TestReadBackSaysWhenSwapCannotBeLimited(t *testing.T) {
	f, p := fakeParent(t)
	f.noSwap = true
	s, err := p.NewSession(testID(t, "c"), sandbox.Limits{
		CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.AtMost(64 << 20), PIDs: sandbox.NoLimit(),
	}, 0)
	if err != nil {
		t.Fatalf("a session on a kernel without swap accounting: %v", err)
	}
	got, err := s.ReadBack()
	if err != nil {
		t.Fatal(err)
	}
	if !got.SwapUnavailable || got.MemorySwapMax != "" {
		t.Errorf("ReadBack() = %+v, want SwapUnavailable and no value for memory.swap.max", got)
	}
	if got.MemoryMax != "67108864" || got.MemoryOOMGroup != "1" {
		t.Errorf("ReadBack() = %+v: the other limits must still be reported", got)
	}

	// With the file, the flag is not set.
	f.noSwap = false
	s, err = p.NewSession(testID(t, "d"), unlimited, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReadBack(); err != nil || got.SwapUnavailable || got.MemorySwapMax != "0" {
		t.Errorf("ReadBack() = %+v, %v", got, err)
	}

	// Any other file that is missing is an error, with the rest reported.
	if err := os.Remove(filepath.Join(s.Path(), "pids.max")); err != nil {
		t.Fatal(err)
	}
	got, err = s.ReadBack()
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("without pids.max: %v, want an error that wraps ErrNotExist", err)
	}
	if got.PIDsMax != "" || got.CPUMax != "max 100000" {
		t.Errorf("ReadBack() = %+v", got)
	}
}

func TestNewSessionRefusals(t *testing.T) {
	f, p := fakeParent(t)
	id := testID(t, "e")
	ok := sandbox.NoLimit()
	for name, l := range map[string]sandbox.Limits{
		"a processor limit nobody filled in": {MemoryBytes: ok, PIDs: ok},
		"a memory limit nobody filled in":    {CPUMillis: ok, PIDs: ok},
		"a task limit nobody filled in":      {CPUMillis: ok, MemoryBytes: ok},
		"a negative memory limit":            {CPUMillis: ok, MemoryBytes: sandbox.Limit{Value: -1}, PIDs: ok},
		"a limit that is both none and set":  {CPUMillis: ok, MemoryBytes: ok, PIDs: sandbox.Limit{Value: 5, None: true}},
		"a processor limit under the floor":  {CPUMillis: sandbox.AtMost(5), MemoryBytes: ok, PIDs: ok},
	} {
		if _, err := p.NewSession(id, l, 0); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := p.NewSession(id, unlimited, -1); err == nil {
		t.Error("a negative reserve was accepted")
	}
	if _, err := p.NewSession(id, sandbox.Limits{CPUMillis: ok, MemoryBytes: ok, PIDs: sandbox.AtMost(math.MaxInt64)}, 1); err == nil {
		t.Error("a task limit that overflows with its reserve was accepted")
	}
	if _, err := p.NewSession(ids.ID{}, unlimited, 0); err == nil {
		t.Error("the zero identifier was accepted")
	}
	if got := f.groups(); !slices.Equal(got, []string{"sandmeter"}) {
		t.Errorf("groups after refused sessions: %v", got)
	}

	// Two sessions never share a group.
	if _, err := p.NewSession(id, unlimited, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := p.NewSession(id, unlimited, 0); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a second session of the same identifier: %v, want an error that wraps ErrExist", err)
	}
}

// TestNewSessionLeavesNothingWhenItFails: a group whose limits could not all
// be written is removed, at whatever file the failure happens.
func TestNewSessionLeavesNothingWhenItFails(t *testing.T) {
	id := testID(t, "f")
	for _, file := range []string{"cpu.max", "memory.max", "memory.swap.max", "memory.oom.group", "pids.max", "cgroup.subtree_control"} {
		f, p := fakeParent(t)
		f.fail[filepath.Join("sandmeter", id.String(), file)] = unix.EIO
		_, err := p.NewSession(id, sandbox.Limits{CPUMillis: sandbox.AtMost(100), MemoryBytes: sandbox.AtMost(1 << 20), PIDs: sandbox.AtMost(8)}, 0)
		if !errors.Is(err, unix.EIO) {
			t.Errorf("a failed write to %s: error %v, want EIO", file, err)
		}
		if got := f.groups(); !slices.Equal(got, []string{"sandmeter"}) {
			t.Errorf("a failed write to %s left the groups %v", file, got)
		}
	}
}

func TestLeavesOfASession(t *testing.T) {
	f, p := fakeParent(t)
	s, err := p.NewSession(testID(t, "1"), sandbox.Limits{CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.AtMost(1 << 30), PIDs: sandbox.AtMost(100)}, 16)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "C1", "c_1", "1c", "a/b", "..", strings.Repeat("c", 32), testID(t, "a").String(), "w-" + strings.Repeat("a", 32)} {
		if _, err := s.NewLeaf(name); err == nil {
			t.Errorf("NewLeaf accepted the name %q", name)
		}
		if _, err := s.NewHelperLeaf(name, sandbox.NoLimit(), sandbox.NoLimit()); err == nil {
			t.Errorf("NewHelperLeaf accepted the name %q", name)
		}
	}

	leaf, err := s.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	rel := f.rel(leaf.Path())
	// The task limit of the session is on the leaf too; memory and
	// processor limits are the session's alone.
	for file, want := range map[string]string{"pids.max": "116", "memory.max": "max", "cpu.max": "max 100000", "memory.oom.group": "0"} {
		if got := f.get(rel, file); got != want {
			t.Errorf("%s of a command leaf = %q, want %q", file, got, want)
		}
	}
	if _, err := s.NewLeaf("c1"); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a second leaf of the same name: %v", err)
	}

	helper, err := s.NewHelperLeaf("egress", sandbox.AtMost(64<<20), sandbox.AtMost(32))
	if err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{"pids.max": "32", "memory.max": "67108864", "memory.swap.max": "0", "memory.oom.group": "1", "cpu.max": "max 100000"} {
		if got := f.get(f.rel(helper.Path()), file); got != want {
			t.Errorf("%s of a helper leaf = %q, want %q", file, got, want)
		}
	}
	if slices.Contains(f.writes, f.rel(helper.Path())+"/cpu.max=max 100000") {
		t.Error("the processor limit of a helper leaf was written: it is the session's")
	}
	if _, err := s.NewHelperLeaf("unfilled", sandbox.Limit{}, sandbox.NoLimit()); err == nil {
		t.Error("a helper leaf with a limit left at its zero value was created")
	}

	// A leaf whose limit cannot be written is not left behind.
	f.fail[f.rel(s.Path())+"/c2/pids.max"] = unix.EIO
	if _, err := s.NewLeaf("c2"); !errors.Is(err, unix.EIO) {
		t.Errorf("error %v, want EIO", err)
	}
	if f.exists(f.rel(s.Path()), "c2") {
		t.Error("the leaf without its task limit was left behind")
	}
}

func TestLeafProcsKillRemove(t *testing.T) {
	f, p := fakeParent(t)
	s, err := p.NewSession(testID(t, "2"), unlimited, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := s.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	if pids, err := leaf.Procs(); err != nil || len(pids) != 0 {
		t.Errorf("Procs() of an empty leaf = %v, %v", pids, err)
	}
	f.populate(leaf.Path(), "41")
	f.populate(leaf.Path(), "42")
	if pids, err := leaf.Procs(); err != nil || !slices.Equal(pids, []int{41, 42}) {
		t.Errorf("Procs() = %v, %v", pids, err)
	}
	f.put(leaf.Path(), "cgroup.procs", "41\nnot-a-pid\n")
	if pids, err := leaf.Procs(); err == nil {
		t.Errorf("Procs() read %v from a file that holds no process id", pids)
	}
	f.put(leaf.Path(), "cgroup.procs", "41\n42\n")

	file, err := leaf.Open()
	if err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		t.Errorf("Open() did not return a descriptor of the directory: %v", err)
	}
	file.Close()

	if err := leaf.Kill(withTimeout(t, 5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.killed, []string{f.rel(leaf.Path())}) {
		t.Errorf("cgroup.kill was written to %v", f.killed)
	}
	if pids, _ := leaf.Procs(); len(pids) != 0 {
		t.Errorf("processes left after Kill: %v", pids)
	}
	if !f.exists(f.rel(leaf.Path())) {
		t.Error("Kill removed the leaf")
	}

	f.populate(leaf.Path(), "43")
	if err := leaf.Remove(withTimeout(t, 5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if f.exists(f.rel(leaf.Path())) {
		t.Error("the leaf is still there after Remove")
	}
	// Both are idempotent.
	if err := leaf.Remove(withTimeout(t, time.Second)); err != nil {
		t.Errorf("a second Remove: %v", err)
	}
	if err := leaf.Kill(withTimeout(t, time.Second)); err != nil {
		t.Errorf("Kill of a leaf that is gone: %v", err)
	}
}

// TestKillNeverSignalsAProcess: where cgroup.kill is missing, nothing is
// killed and the error says so; no process id from cgroup.procs is used.
func TestKillNeverSignalsAProcess(t *testing.T) {
	f, p := fakeParent(t)
	s, err := p.NewSession(testID(t, "3"), unlimited, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := s.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	// The pid of this test process: a package that signalled what it reads
	// here would kill the test.
	f.populate(leaf.Path(), "1")
	f.put(leaf.Path(), "cgroup.procs", "1\n")
	if err := os.Remove(filepath.Join(leaf.Path(), "cgroup.kill")); err != nil {
		t.Fatal(err)
	}
	err = leaf.Kill(withTimeout(t, 200*time.Millisecond))
	if err == nil || !strings.Contains(err.Error(), "cgroup.kill") {
		t.Errorf("Kill without a cgroup.kill file: %v, want an error that names the file", err)
	}
	if _, serr := os.Stat(filepath.Join(leaf.Path(), "cgroup.kill")); !errors.Is(serr, fs.ErrNotExist) {
		t.Error("cgroup.kill was created: the kernel's files are never created")
	}
}

func TestKillWaitsUntilTheGroupIsEmpty(t *testing.T) {
	f, p := fakeParent(t)
	s, err := p.NewSession(testID(t, "4"), unlimited, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := s.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	// A kill that takes a while: the write succeeds and the group empties
	// later.
	k := f.kernel()
	real := k.write
	k.write = func(dir, name, val string) error {
		if name != "cgroup.kill" {
			return real(dir, name, val)
		}
		go func() {
			time.Sleep(30 * time.Millisecond)
			tmp := filepath.Join(f.root, "events.tmp")
			_ = os.WriteFile(tmp, []byte("populated 0\nfrozen 0\n"), 0o644)
			_ = os.Rename(tmp, filepath.Join(dir, "cgroup.events"))
		}()
		return nil
	}
	slow := &Leaf{path: leaf.path, k: k}
	f.put(leaf.Path(), "cgroup.events", "populated 1\nfrozen 0\n")
	start := time.Now()
	if err := slow.Kill(withTimeout(t, 5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 20*time.Millisecond {
		t.Error("Kill returned before the group was empty")
	}

	// A group that never empties: the context ends the wait, and the error
	// says what was waited for.
	k.write = func(dir, name, val string) error {
		if name != "cgroup.kill" {
			return real(dir, name, val)
		}
		return nil
	}
	f.put(leaf.Path(), "cgroup.events", "populated 1\nfrozen 0\n")
	err = slow.Kill(withTimeout(t, 30*time.Millisecond))
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), leaf.Path()) {
		t.Errorf("error %v, want the deadline and the group", err)
	}
	// A file the package cannot make sense of is an error, not "empty".
	f.put(leaf.Path(), "cgroup.events", "frozen 0\n")
	if err := slow.Kill(withTimeout(t, time.Second)); err == nil {
		t.Error("cgroup.events without a populated line was read as empty")
	}
	f.put(leaf.Path(), "cgroup.events", "garbage\n")
	if err := slow.Kill(withTimeout(t, time.Second)); err == nil {
		t.Error("a malformed cgroup.events was read as empty")
	}
}

func TestSessionRemove(t *testing.T) {
	f, p := fakeParent(t)
	s, err := p.NewSession(testID(t, "5"), unlimited, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"c1", "c2", "egress"} {
		leaf, err := s.NewLeaf(name)
		if err != nil {
			t.Fatal(err)
		}
		f.populate(leaf.Path(), "88")
	}
	// The kernel still calls two of the groups busy for a moment.
	f.busy[f.rel(s.Path())] = 3
	f.busy[f.rel(s.Path())+"/c2"] = 2
	if err := s.Remove(withTimeout(t, 5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := f.groups(); !slices.Equal(got, []string{"sandmeter"}) {
		t.Errorf("groups after Remove: %v", got)
	}
	if !slices.Equal(f.killed, []string{f.rel(s.Path())}) {
		t.Errorf("cgroup.kill was written to %v, want the session group alone", f.killed)
	}
	if err := s.Remove(withTimeout(t, time.Second)); err != nil {
		t.Errorf("a second Remove: %v", err)
	}
}

// TestRemoveReturnsEveryError: a group the kernel keeps busy is given up at
// the deadline, the groups beside it are still removed, every failure is in
// the error, and a later call finishes.
func TestRemoveReturnsEveryError(t *testing.T) {
	f, p := fakeParent(t)
	s, err := p.NewSession(testID(t, "6"), unlimited, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"c1", "c2", "c3"} {
		if _, err := s.NewLeaf(name); err != nil {
			t.Fatal(err)
		}
	}
	rel := f.rel(s.Path())
	f.busy[rel+"/c1"] = math.MaxInt
	k := f.kernel()
	realRmdir := k.rmdir
	k.rmdir = func(path string) error {
		if filepath.Base(path) == "c3" {
			return &os.PathError{Op: "rmdir", Path: path, Err: unix.EPERM}
		}
		return realRmdir(path)
	}
	broken := &Session{path: s.path, k: k}
	err = broken.Remove(withTimeout(t, 50*time.Millisecond))
	if !errors.Is(err, unix.EBUSY) || !errors.Is(err, unix.EPERM) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v, want EBUSY for one leaf, EPERM for another and the deadline", err)
	}
	for _, want := range []string{rel + "/c1", rel + "/c3"} {
		if !strings.Contains(err.Error(), filepath.Join(f.root, want)) {
			t.Errorf("the error %q does not name %s", err, want)
		}
	}
	if got, want := f.groups(), []string{"sandmeter", rel, rel + "/c1", rel + "/c3"}; !slices.Equal(got, want) {
		t.Errorf("groups after a failed Remove: %v, want %v", got, want)
	}

	f.busy[rel+"/c1"] = 0
	if err := s.Remove(withTimeout(t, 5*time.Second)); err != nil {
		t.Fatalf("Remove once the kernel let go: %v", err)
	}
	if got := f.groups(); !slices.Equal(got, []string{"sandmeter"}) {
		t.Errorf("groups left: %v", got)
	}
}

func int64p(v int64) *int64 { return &v }

func sameCounter(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func TestCounters(t *testing.T) {
	f, p := fakeParent(t)
	s, err := p.NewSession(testID(t, "7"), unlimited, 0)
	if err != nil {
		t.Fatal(err)
	}
	newLeaf := func(name string, files map[string]string, remove ...string) *Leaf {
		t.Helper()
		leaf, err := s.NewLeaf(name)
		if err != nil {
			t.Fatal(err)
		}
		for file, content := range files {
			f.put(leaf.Path(), file, content)
		}
		for _, file := range remove {
			if err := os.Remove(filepath.Join(leaf.Path(), file)); err != nil {
				t.Fatal(err)
			}
		}
		return leaf
	}
	full := map[string]string{
		"memory.peak":   "4096\n",
		"pids.peak":     "7\n",
		"memory.events": "low 0\nhigh 0\nmax 2\noom 1\noom_kill 1\noom_group_kill 1\n",
		"cpu.stat":      "usage_usec 1500\nuser_usec 1000\nsystem_usec 500\nnr_periods 0\n",
		"pids.events":   "max 5\n",
	}
	type want struct {
		mem, oom, cpu, pids, hits *int64
		fails                     bool
	}
	for _, tc := range []struct {
		name   string
		files  map[string]string
		remove []string
		want   want
	}{
		{name: "everything", files: full,
			want: want{mem: int64p(4096), oom: int64p(1), cpu: int64p(1500), pids: int64p(7), hits: int64p(5)}},
		{name: "fresh", // a leaf nothing ran in: measured zeros
			want: want{mem: int64p(0), oom: int64p(0), cpu: int64p(0), pids: int64p(0), hits: int64p(0)}},
		{name: "no-peaks", files: full, remove: []string{"memory.peak", "pids.peak", "pids.events"},
			want: want{oom: int64p(1), cpu: int64p(1500)}},
		{name: "no-memory", files: full, remove: []string{"memory.peak", "memory.events"},
			want: want{cpu: int64p(1500), pids: int64p(7), hits: int64p(5)}},
		{name: "nothing", remove: []string{"memory.peak", "pids.peak", "memory.events", "cpu.stat", "pids.events"}},
		{name: "no-keys", files: map[string]string{"memory.events": "low 0\nhigh 0\n", "cpu.stat": "user_usec 3\n", "pids.events": "\n"},
			want: want{mem: int64p(0), pids: int64p(0)}},
		{name: "bad-peak", files: map[string]string{"memory.peak": "abc\n", "pids.events": "max 5\n"},
			want: want{oom: int64p(0), cpu: int64p(0), pids: int64p(0), hits: int64p(5), fails: true}},
		{name: "bad-events", files: map[string]string{"memory.events": "oom_kill\n", "memory.peak": "9\n"},
			want: want{mem: int64p(9), cpu: int64p(0), pids: int64p(0), hits: int64p(0), fails: true}},
		{name: "bad-value", files: map[string]string{"cpu.stat": "usage_usec many\n", "pids.events": "max 1 2\n"},
			want: want{mem: int64p(0), oom: int64p(0), pids: int64p(0), fails: true}},
		{name: "empty-peak", files: map[string]string{"pids.peak": ""},
			want: want{mem: int64p(0), oom: int64p(0), cpu: int64p(0), hits: int64p(0), fails: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := newLeaf(tc.name, tc.files, tc.remove...).Counters()
			if (err != nil) != tc.want.fails {
				t.Fatalf("error %v, want an error: %v", err, tc.want.fails)
			}
			if (c.Err != "") != tc.want.fails {
				t.Errorf("Err = %q, want it set exactly when reading failed", c.Err)
			}
			if c.Scope != "" {
				t.Errorf("Scope = %q: the caller sets it", c.Scope)
			}
			for _, f := range []struct {
				name      string
				got, want *int64
			}{
				{"MemoryPeakBytes", c.MemoryPeakBytes, tc.want.mem}, {"OOMKills", c.OOMKills, tc.want.oom},
				{"CPUUsageUsec", c.CPUUsageUsec, tc.want.cpu}, {"PIDsPeak", c.PIDsPeak, tc.want.pids},
				{"PIDsMaxHits", c.PIDsMaxHits, tc.want.hits},
			} {
				if !sameCounter(f.got, f.want) {
					show := func(p *int64) any {
						if p == nil {
							return "absent"
						}
						return *p
					}
					t.Errorf("%s is %v, want %v", f.name, show(f.got), show(f.want))
				}
			}
		})
	}
}

func TestFlatFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("events", "low 0\nhigh 0\n\nmax 12\noom_kill 3\n")
	m, err := readFlat(dir, "events")
	if err != nil || len(m) != 4 || m["max"] != 12 || m["oom_kill"] != 3 {
		t.Errorf("readFlat = %v, %v", m, err)
	}
	for _, bad := range []string{"key\n", "key x\n", "a 1 2\n", "a 99999999999999999999\n"} {
		write("bad", bad)
		if m, err := readFlat(dir, "bad"); err == nil {
			t.Errorf("readFlat accepted %q as %v", bad, m)
		}
	}
	write("one", " 42\n")
	if v, err := readInt(dir, "one"); err != nil || v != 42 {
		t.Errorf("readInt = %d, %v", v, err)
	}
	if _, err := readInt(dir, "missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("readInt of a missing file: %v", err)
	}
	// A write never creates the file: the kernel provides them, and a
	// missing one must be noticed.
	if err := writeFile(dir, "absent", "1"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("writeFile to a missing file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Error("writeFile created the file")
	}
}
