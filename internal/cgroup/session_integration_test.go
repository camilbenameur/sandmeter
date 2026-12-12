//go:build integration

package cgroup

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// The tests of this file need root and the unified hierarchy. They create
// real groups under a parent of their own, next to the one sandmeter uses,
// and compare the host before and after.

// helperEnv turns the test binary into a helper process: its value names
// the helper.
const helperEnv = "SANDMETER_CGROUP_TEST_HELPER"

func TestMain(m *testing.M) {
	if name := os.Getenv(helperEnv); name != "" {
		os.Exit(runHelper(name))
	}
	os.Exit(testhost.Main(m))
}

func runHelper(name string) int {
	switch name {
	case "move-self":
		return moveSelfHelper()
	}
	fmt.Fprintf(os.Stderr, "unknown helper %q\n", name)
	return 2
}

// rootParentName is the parent group of these tests, below the cgroup root.
func rootParentName() string { return fmt.Sprintf("sandmeter-cgroup-test-%d", os.Getpid()) }

// rootParent declares what the test needs, starts the comparison of the
// host, and opens a parent group that is destroyed, with whatever the test
// left in it, when the test ends.
func rootParent(t *testing.T) *Parent {
	t.Helper()
	testhost.Require(t, testhost.Root, testhost.Cgroup2)
	testhost.AssertClean(t, testhost.Scope{CgroupParents: []string{rootParentName()}})
	p, err := OpenParent(filepath.Join(Root, rootParentName()))
	if err != nil {
		t.Fatalf("open a parent group for the test: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := p.Destroy(ctx); err != nil {
			t.Errorf("destroy the parent group of the test: %v", err)
		}
		// The comparison of the host lists what is below the parent, not
		// the parent itself.
		if _, err := os.Stat(p.Path()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the parent group %s is still there after Destroy: %v", p.Path(), err)
		}
	})
	return p
}

// running is a command started in a leaf.
type running struct {
	cmd  *exec.Cmd
	done chan error
}

// startInLeaf starts cmd inside the leaf, through the descriptor that Open
// returns. The process is killed and reaped when the test ends.
func startInLeaf(t *testing.T, l *Leaf, cmd *exec.Cmd) *running {
	t.Helper()
	f, err := l.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.UseCgroupFD = true
	cmd.SysProcAttr.CgroupFD = int(f.Fd())
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %v in the cgroup %s: %v", cmd.Args, l.Path(), err)
	}
	r := &running{cmd: cmd, done: make(chan error, 1)}
	go func() { r.done <- cmd.Wait() }()
	t.Cleanup(func() {
		// Its own child, not yet reaped: the pid cannot have been reused.
		_ = cmd.Process.Kill()
		select {
		case <-r.done:
		case <-time.After(10 * time.Second):
			t.Errorf("%v (pid %d) did not end within 10s of SIGKILL", cmd.Args, cmd.Process.Pid)
		}
	})
	return r
}

// wait waits for the command to end and reports whether SIGKILL ended it.
func (r *running) wait(t *testing.T, timeout time.Duration) (killed bool) {
	t.Helper()
	select {
	case err := <-r.done:
		r.done <- err // for the cleanup
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return false
		}
		ws, ok := ee.Sys().(syscall.WaitStatus)
		return ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL
	case <-time.After(timeout):
		t.Fatalf("%v (pid %d) did not end within %v", r.cmd.Args, r.cmd.Process.Pid, timeout)
		return false
	}
}

func newID(t *testing.T) ids.ID {
	t.Helper()
	id, err := ids.New()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func deadline(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func show(p *int64) string {
	if p == nil {
		return "absent"
	}
	return fmt.Sprint(*p)
}

// TestRootSessionAndLeafLifecycle: limits as the kernel reports them, a
// command cloned into its leaf, its counters, the kill and the removal.
func TestRootSessionAndLeafLifecycle(t *testing.T) {
	p := rootParent(t)
	id := newID(t)
	s, err := p.NewSession(id, sandbox.Limits{
		CPUMillis: sandbox.AtMost(500), MemoryBytes: sandbox.AtMost(64 << 20), PIDs: sandbox.AtMost(32),
	}, 16)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := s.ReadBack()
	if err != nil {
		t.Fatal(err)
	}
	want := Applied{CPUMax: "50000 100000", MemoryMax: "67108864", MemorySwapMax: "0", MemoryOOMGroup: "1", PIDsMax: "48"}
	if applied.SwapUnavailable {
		// A kernel without swap support: nothing to refuse, and it is said.
		want.MemorySwapMax, want.SwapUnavailable = "", true
	}
	if applied != want {
		t.Errorf("ReadBack() = %+v, want %+v", applied, want)
	}

	leaf, err := s.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(leaf.Path(), "pids.max")); err != nil || strings.TrimSpace(string(b)) != "48" {
		t.Errorf("pids.max of the leaf = %q, %v; want the session's 48", b, err)
	}
	helper, err := s.NewHelperLeaf("egress", sandbox.AtMost(32<<20), sandbox.AtMost(8))
	if err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{"memory.max": "33554432", "pids.max": "8", "memory.oom.group": "1"} {
		if b, err := os.ReadFile(filepath.Join(helper.Path(), file)); err != nil || strings.TrimSpace(string(b)) != want {
			t.Errorf("%s of the helper leaf = %q, %v; want %s", file, b, err, want)
		}
	}

	// A little work, so that the counters have something to show.
	r := startInLeaf(t, leaf, exec.Command("sh", "-c", "i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; exec sleep 300"))
	pid := r.cmd.Process.Pid
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid)); err != nil || !strings.Contains(string(b), "/"+rootParentName()+"/"+id.String()+"/c1") {
		t.Errorf("/proc/%d/cgroup = %q, %v; want the leaf of the session", pid, b, err)
	}
	if pids, err := leaf.Procs(); err != nil || !slices.Equal(pids, []int{pid}) {
		t.Errorf("Procs() = %v, %v; want [%d]", pids, err, pid)
	}
	if pids, err := procs(s.Path()); err != nil || len(pids) != 0 {
		t.Errorf("the session group itself holds the processes %v (%v): it must hold none", pids, err)
	}
	// The loop needs a moment before the sleep takes over.
	var c sandbox.Counters
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if c, err = leaf.Counters(); err != nil {
			t.Fatal(err)
		}
		if c.CPUUsageUsec != nil && *c.CPUUsageUsec > 0 {
			break
		}
	}
	// On the kernels sandmeter supports every counter exists.
	for name, v := range map[string]*int64{
		"MemoryPeakBytes": c.MemoryPeakBytes, "OOMKills": c.OOMKills, "CPUUsageUsec": c.CPUUsageUsec,
		"PIDsPeak": c.PIDsPeak, "PIDsMaxHits": c.PIDsMaxHits,
	} {
		if v == nil {
			t.Errorf("the counter %s is absent on this kernel", name)
		}
	}
	if c.CPUUsageUsec != nil && *c.CPUUsageUsec <= 0 {
		t.Errorf("CPUUsageUsec = %d after a loop of 20000 steps", *c.CPUUsageUsec)
	}
	if c.MemoryPeakBytes != nil && *c.MemoryPeakBytes <= 0 {
		t.Errorf("MemoryPeakBytes = %d for a leaf that ran a shell", *c.MemoryPeakBytes)
	}
	if c.PIDsPeak != nil && *c.PIDsPeak < 1 {
		t.Errorf("PIDsPeak = %d for a leaf that ran a shell", *c.PIDsPeak)
	}
	if (c.OOMKills != nil && *c.OOMKills != 0) || (c.PIDsMaxHits != nil && *c.PIDsMaxHits != 0) {
		t.Errorf("a command within its limits has OOMKills %s and PIDsMaxHits %s", show(c.OOMKills), show(c.PIDsMaxHits))
	}

	if err := leaf.Kill(deadline(t, 10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if !r.wait(t, 10*time.Second) {
		t.Errorf("the command did not die of SIGKILL after Kill: %v", r.cmd.ProcessState)
	}
	if pids, err := leaf.Procs(); err != nil || len(pids) != 0 {
		t.Errorf("processes left in the leaf after Kill: %v, %v", pids, err)
	}
	// The counters of a leaf outlive its processes: they are read after the
	// command ended.
	if c, err := leaf.Counters(); err != nil || c.CPUUsageUsec == nil {
		t.Errorf("counters after the command ended: %+v, %v", c, err)
	}
	if err := leaf.Remove(deadline(t, 10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(leaf.Path()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the leaf is still there after Remove: %v", err)
	}
	if err := s.Remove(deadline(t, 10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Path()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the session group is still there after Remove: %v", err)
	}
	if err := s.Remove(deadline(t, 10*time.Second)); err != nil {
		t.Errorf("a second Remove: %v", err)
	}
	if _, err := p.NewSession(id, sandbox.Limits{CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.NoLimit(), PIDs: sandbox.NoLimit()}, 0); err != nil {
		t.Errorf("a session of the same identifier after the first was removed: %v", err)
	}
}

// TestRootOOMUnderTheSessionLimitIsCountedOnTheLeaf: the memory limit is on
// the session group and the command in a leaf below it. The kill must show
// in the counters of the leaf, which are the ones a record is built from.
func TestRootOOMUnderTheSessionLimitIsCountedOnTheLeaf(t *testing.T) {
	p := rootParent(t)
	s, err := p.NewSession(newID(t), sandbox.Limits{
		CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.AtMost(32 << 20), PIDs: sandbox.AtMost(16),
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := s.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(leaf.Path(), "memory.max")); strings.TrimSpace(string(b)) != "max" {
		t.Fatalf("memory.max of the leaf = %q: the limit under test is the session's", b)
	}
	// The shell doubles a string until the limit stops it.
	r := startInLeaf(t, leaf, exec.Command("sh", "-c", `x=aaaaaaaaaaaaaaaa; while :; do x="$x$x"; done`))
	if !r.wait(t, 30*time.Second) {
		applied, _ := s.ReadBack()
		t.Fatalf("the memory hog ended with %v, want death by SIGKILL from the kernel (limits in force: %+v)", r.cmd.ProcessState, applied)
	}
	c, err := leaf.Counters()
	if err != nil {
		t.Fatal(err)
	}
	if c.OOMKills == nil || *c.OOMKills < 1 {
		ev, _ := os.ReadFile(filepath.Join(leaf.Path(), "memory.events"))
		sev, _ := os.ReadFile(filepath.Join(s.Path(), "memory.events"))
		t.Errorf("OOMKills of the leaf is %s, want at least 1; memory.events of the leaf: %q; of the session: %q", show(c.OOMKills), ev, sev)
	}
}

// TestRootForkRefusedByTheLeafLimitIsCountedOnTheLeaf: the task limit is on
// the session and on the leaf. A fork it refuses must be counted in the
// leaf, on every kernel the tests run on.
func TestRootForkRefusedByTheLeafLimitIsCountedOnTheLeaf(t *testing.T) {
	p := rootParent(t)
	s, err := p.NewSession(newID(t), sandbox.Limits{
		CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.NoLimit(), PIDs: sandbox.AtMost(16),
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := s.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	// Each background sleep needs a task; the shell goes on when a fork
	// fails, so the loop ends by itself.
	startInLeaf(t, leaf, exec.Command("sh", "-c", `i=0; while [ $i -lt 100 ]; do sleep 20 & i=$((i+1)); done 2>/dev/null; wait`))
	var c sandbox.Counters
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if c, err = leaf.Counters(); err != nil {
			t.Fatal(err)
		}
		if c.PIDsMaxHits != nil && *c.PIDsMaxHits > 0 {
			break
		}
	}
	if c.PIDsMaxHits == nil || *c.PIDsMaxHits == 0 {
		ev, _ := os.ReadFile(filepath.Join(leaf.Path(), "pids.events"))
		sev, _ := os.ReadFile(filepath.Join(s.Path(), "pids.events"))
		t.Errorf("PIDsMaxHits of the leaf is %s after 100 forks under a limit of 16; pids.events of the leaf: %q; of the session: %q", show(c.PIDsMaxHits), ev, sev)
	}
	if c.PIDsPeak != nil && *c.PIDsPeak > 16 {
		t.Errorf("PIDsPeak = %d under a limit of 16", *c.PIDsPeak)
	}
	if err := s.Remove(deadline(t, 10*time.Second)); err != nil {
		t.Errorf("remove the session with its sleeping tasks: %v", err)
	}
}

// moveSelfReport is what the helper of TestRootMoveSelfToLeaf found.
type moveSelfReport struct {
	Before        string // the cgroup of the helper when it started
	BusyErr       string // OpenParent on that group while the helper sat in it
	BusyIsWrapped bool   // whether that error wraps ErrBusyParent
	MoveErr       string
	After         string // the cgroup of the helper after the move
	OpenErr       string // OpenParent on the group once the helper left it
	SessionErr    string // a session and a leaf under it, created and removed
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// moveSelfHelper runs in a group that holds it, as a service runs in the
// group of its unit: it tries to use that group as parent, moves itself to a
// leaf, and tries again.
func moveSelfHelper() int {
	var r moveSelfReport
	dir, err := Current()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	r.Before = dir
	_, err = OpenParent(dir)
	r.BusyErr, r.BusyIsWrapped = errText(err), errors.Is(err, ErrBusyParent)
	r.MoveErr = errText(MoveSelfToLeaf(dir, "supervisor"))
	r.After, _ = Current()
	p, err := OpenParent(dir)
	r.OpenErr = errText(err)
	if err == nil {
		r.SessionErr = errText(func() error {
			id, err := ids.New()
			if err != nil {
				return err
			}
			s, err := p.NewSession(id, sandbox.Limits{CPUMillis: sandbox.AtMost(1000), MemoryBytes: sandbox.AtMost(64 << 20), PIDs: sandbox.AtMost(32)}, 0)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if _, err := s.NewLeaf("c1"); err != nil {
				return errors.Join(err, s.Remove(ctx))
			}
			return s.Remove(ctx)
		}())
	}
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	// Stay until the test lets go, so that the group is populated for as
	// long as the test looks at it.
	_, _ = io.Copy(io.Discard, os.Stdin)
	return 0
}

// TestRootMoveSelfToLeaf: a process that sits in the group it wants as
// parent is told what is wrong, and can make it work by moving to a leaf.
func TestRootMoveSelfToLeaf(t *testing.T) {
	p := rootParent(t)
	// A group that stands for the group of a unit: it has the controllers
	// and holds the helper.
	unit := filepath.Join(p.Path(), "unit")
	if err := unix.Mkdir(unit, 0o755); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(unit, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)

	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), helperEnv+"=move-self")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the helper in %s: %v", unit, err)
	}
	waited := false
	defer func() {
		stdin.Close()
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()

	type result struct {
		r   moveSelfReport
		err error
	}
	got := make(chan result, 1)
	go func() {
		var res result
		line, err := bufio.NewReader(stdout).ReadBytes('\n')
		if err != nil {
			res.err = fmt.Errorf("read the report of the helper: %w (got %q)", err, line)
		} else {
			res.err = json.Unmarshal(line, &res.r)
		}
		got <- res
	}()
	var r moveSelfReport
	select {
	case res := <-got:
		if res.err != nil {
			t.Fatal(res.err)
		}
		r = res.r
	case <-time.After(60 * time.Second):
		t.Fatal("the helper did not report within 60s")
	}

	if r.Before != unit {
		t.Errorf("the helper started in %q, want %q", r.Before, unit)
	}
	if !r.BusyIsWrapped || !strings.Contains(r.BusyErr, "move them into a leaf") {
		t.Errorf("OpenParent on the group the process sits in: %q (wraps ErrBusyParent: %v); want the error that says to move to a leaf", r.BusyErr, r.BusyIsWrapped)
	}
	if r.MoveErr != "" {
		t.Errorf("MoveSelfToLeaf: %s", r.MoveErr)
	}
	if want := filepath.Join(unit, "supervisor"); r.After != want {
		t.Errorf("after the move the helper is in %q, want %q", r.After, want)
	}
	if r.OpenErr != "" {
		t.Errorf("OpenParent after the move: %s", r.OpenErr)
	}
	if r.SessionErr != "" {
		t.Errorf("a session under the group after the move: %s", r.SessionErr)
	}
	// Seen from outside: the helper, and nothing else, is in the leaf.
	if pids, err := procs(filepath.Join(unit, "supervisor")); err != nil || !slices.Equal(pids, []int{cmd.Process.Pid}) {
		t.Errorf("the supervisor leaf holds %v (%v), want the helper %d", pids, err, cmd.Process.Pid)
	}
	if pids, err := procs(unit); err != nil || len(pids) != 0 {
		t.Errorf("the group still holds %v (%v) after the move", pids, err)
	}

	stdin.Close()
	err = cmd.Wait()
	waited = true
	if err != nil {
		t.Errorf("the helper ended with %v", err)
	}
}

// TestRootReclaimGroups: a worker group whose worker is gone is removed with
// the session that still runs in it; one whose worker lives is not touched.
func TestRootReclaimGroups(t *testing.T) {
	p := rootParent(t)
	none := sandbox.NoLimit()
	unlimited := sandbox.Limits{CPUMillis: none, MemoryBytes: none, PIDs: none}

	// A worker that died: its leaf is empty, and a command of its session
	// is still running.
	dead, err := p.NewGroup("w-" + newID(t).String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dead.NewHelperLeaf(workerLeaf, none, sandbox.AtMost(1<<30), none); err != nil {
		t.Fatal(err)
	}
	s, err := dead.NewSession(newID(t), unlimited, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := s.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	orphan := startInLeaf(t, leaf, exec.Command("sleep", "300"))

	// A worker that lives.
	live, err := p.NewGroup("w-" + newID(t).String())
	if err != nil {
		t.Fatal(err)
	}
	liveLeaf, err := live.NewHelperLeaf(workerLeaf, sandbox.AtMost(2000), sandbox.AtMost(1<<30), sandbox.AtMost(64))
	if err != nil {
		t.Fatal(err)
	}
	worker := startInLeaf(t, liveLeaf, exec.Command("sleep", "300"))

	// Both groups were made a moment ago: with the production patience the
	// modification time of their directories, which the kernel sets when it
	// makes them, says so, and neither is taken for abandoned. The test does
	// not rely on the time being set again when a group is made below.
	if got, err := p.ReclaimGroups(deadline(t, 20*time.Second)); err != nil || len(got) != 0 {
		t.Fatalf("a group made a moment ago was reclaimed: %v, %v", got, err)
	}
	// Without the age rule the dead worker's group goes and the live one
	// stays.
	k := *p.k
	k.young = 0
	aged := &Parent{path: p.path, k: &k}
	got, err := aged.ReclaimGroups(deadline(t, 20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{filepath.Base(dead.Path())}; !slices.Equal(got, want) {
		t.Errorf("reclaimed %v, want %v", got, want)
	}
	if _, err := os.Stat(dead.Path()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the group of the dead worker is still there: %v", err)
	}
	if !orphan.wait(t, 10*time.Second) {
		t.Errorf("the command of the dead worker's session ended with %v, want death by SIGKILL", orphan.cmd.ProcessState)
	}
	if pids, err := liveLeaf.Procs(); err != nil || !slices.Equal(pids, []int{worker.cmd.Process.Pid}) {
		t.Errorf("the leaf of the live worker holds %v (%v), want %d", pids, err, worker.cmd.Process.Pid)
	}

	if err := live.Destroy(deadline(t, 10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if !worker.wait(t, 10*time.Second) {
		t.Errorf("the live worker ended with %v after Destroy, want death by SIGKILL", worker.cmd.ProcessState)
	}
	if _, err := os.Stat(live.Path()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the group is still there after Destroy: %v", err)
	}
}

// TestRootReclaimSessionOfADeadOwner: another process, which knows the
// session by its identifier only, ends its command and removes its groups.
func TestRootReclaimSessionOfADeadOwner(t *testing.T) {
	p := rootParent(t)
	id := newID(t)
	s, err := p.NewSession(id, sandbox.Limits{CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.AtMost(64 << 20), PIDs: sandbox.AtMost(32)}, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := s.NewLeaf("c1")
	if err != nil {
		t.Fatal(err)
	}
	r := startInLeaf(t, leaf, exec.Command("sh", "-c", "sleep 300 & sleep 300 & wait"))

	sweeper, err := OpenParent(p.Path())
	if err != nil {
		t.Fatal(err)
	}
	if err := sweeper.Reclaim(deadline(t, 20*time.Second), id); err != nil {
		t.Fatal(err)
	}
	if !r.wait(t, 10*time.Second) {
		t.Errorf("the command ended with %v, want death by SIGKILL", r.cmd.ProcessState)
	}
	if _, err := os.Stat(s.Path()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the session group is still there: %v", err)
	}
	if err := sweeper.Reclaim(deadline(t, 10*time.Second), id); err != nil {
		t.Errorf("reclaiming what is gone: %v", err)
	}
}
