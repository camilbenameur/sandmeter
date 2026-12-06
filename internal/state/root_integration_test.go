//go:build integration

package state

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
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/fsx"
	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/layers"
	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// The tests of this file need root, the unified cgroup hierarchy and the
// overlay filesystem: they run what the registry exists for, with real
// mounts, real groups and real deaths, and compare the host before and
// after.

const (
	// rootHelperEnv turns the test binary into a helper of the root tests,
	// and rootArgsEnv tells it what to work on (helperArgs, as JSON).
	rootHelperEnv = "SANDMETER_STATE_ROOT_TEST_HELPER"
	rootArgsEnv   = "SANDMETER_STATE_ROOT_TEST_ARGS"

	// shifted is the host id of root in the sandboxes of these tests.
	shifted = 1879048192
	// bombDepth is how deep the helper nests directories.
	bombDepth = 5000
)

func runRootHelper(name string) int {
	switch name {
	case "owner":
		return ownerHelper()
	case "bomb":
		return bombHelper()
	}
	fmt.Fprintf(os.Stderr, "unknown helper %q\n", name)
	return 2
}

// ownerHelper stands for the process that owns a session and dies: it
// creates the session, its cgroup group and a leaf in which it puts
// itself, and mounts the overlay of the session's layers. It runs in a
// mount namespace of its own, which its parent gave it. It prints the
// identifier of the session and "ready", then waits to be killed.
func ownerHelper() int {
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "owner helper:", err)
		return 1
	}
	a, err := readHelperArgs()
	if err != nil {
		return fail(err)
	}
	r, err := Open(a.State, Options{})
	if err != nil {
		return fail(err)
	}
	s, err := r.Create(CreateOptions{Owner: 4242})
	if err != nil {
		return fail(err)
	}
	parent, err := cgroup.OpenParent(a.CgroupParent)
	if err != nil {
		return fail(err)
	}
	group, err := parent.NewSession(s.ID(), sandbox.Limits{
		CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.AtMost(256 << 20), PIDs: sandbox.AtMost(64),
	}, 0)
	if err != nil {
		return fail(err)
	}
	leaf, err := group.NewLeaf("cmd")
	if err != nil {
		return fail(err)
	}
	procs, err := os.OpenFile(filepath.Join(leaf.Path(), "cgroup.procs"), os.O_WRONLY, 0)
	if err != nil {
		return fail(err)
	}
	if _, err := procs.WriteString(strconv.Itoa(os.Getpid())); err != nil {
		return fail(fmt.Errorf("enter the leaf: %w", err))
	}
	procs.Close()

	// The mounts made from here on stay in this process's namespace.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_SLAVE, ""); err != nil {
		return fail(fmt.Errorf("make the mounts of this namespace slaves: %w", err))
	}
	tree, err := layers.Create(filepath.Join(s.Dir(), "layers"), layers.Config{Image: []string{a.Image}, IDBase: shifted})
	if err != nil {
		return fail(err)
	}
	if _, err := tree.Mount(context.Background()); err != nil {
		return fail(err)
	}
	fmt.Println(s.ID())
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin) // until killed
	return 0
}

// bombHelper runs as the shifted uid, handed a directory of the session as
// descriptor 3, and nests directories bombDepth deep inside it, as a sandbox
// does to make its removal fail.
func bombHelper() int {
	fd := 3
	for i := 0; i < bombDepth; i++ {
		if err := unix.Mkdirat(fd, "d", 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "bomb: level %d: %v\n", i, err)
			return 1
		}
		next, err := unix.Openat(fd, "d", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "bomb: open level %d: %v\n", i, err)
			return 1
		}
		if fd != 3 {
			unix.Close(fd)
		}
		fd = next
	}
	fmt.Println("done")
	return 0
}

// publicCopy copies this test binary to a place that any user can execute
// from: a helper that runs as the shifted uid cannot use the build
// directory, which only root can enter.
func publicCopy(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sandmeter-state-helper-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	path := filepath.Join(dir, "helper")
	dst, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func rootContext(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func rootParentName() string { return fmt.Sprintf("sandmeter-state-test-%d", os.Getpid()) }

// removeStateRoot registers the clean-up of a state directory that the test
// is about to create: when the test ends, any session still in it is an
// error, and the directory is removed with its two files of the registry,
// so that the comparison of the host that follows finds it as it was. It
// must be registered after testhost.AssertClean, whose comparison then runs
// after it.
func removeStateRoot(t *testing.T, stateDir string) {
	t.Helper()
	t.Cleanup(func() {
		entries, err := os.ReadDir(stateDir)
		if errors.Is(err, fs.ErrNotExist) {
			return
		}
		if err != nil {
			t.Errorf("list the state directory of the test: %v", err)
			return
		}
		for _, e := range entries {
			if e.Name() != layout.FormatFile && e.Name() != registryLockFile {
				t.Errorf("the test left %s in its state directory", e.Name())
			}
		}
		parent, err := os.Open(filepath.Dir(stateDir))
		if err != nil {
			t.Errorf("open the directory of the state directory: %v", err)
			return
		}
		defer parent.Close()
		if err := fsx.RemoveTree(context.Background(), parent, filepath.Base(stateDir)); err != nil {
			t.Errorf("remove the state directory of the test: %v", err)
		}
	})
}

// rootRequire declares what the root tests need, starts the comparison of
// the host, and returns the state directory and the cgroup parent of the
// test, which are removed, with whatever the test left in them, when it
// ends.
func rootRequire(t *testing.T) (stateDir string, parent *cgroup.Parent) {
	t.Helper()
	testhost.Require(t, testhost.Root, testhost.Cgroup2, testhost.Overlay)
	stateDir = filepath.Join(t.TempDir(), "state")
	testhost.AssertClean(t, testhost.Scope{CgroupParents: []string{rootParentName()}, StateRoots: []string{stateDir}})
	removeStateRoot(t, stateDir)
	parent, err := cgroup.OpenParent(filepath.Join(cgroup.Root, rootParentName()))
	if err != nil {
		t.Fatalf("open a cgroup parent for the test: %v", err)
	}
	t.Cleanup(func() {
		if err := parent.Destroy(rootContext(t, 20*time.Second)); err != nil {
			t.Errorf("destroy the cgroup parent of the test: %v", err)
		}
	})
	return stateDir, parent
}

// readMountTable returns the mount points of this process's namespace.
func readMountTable(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestRootSweepAfterTheOwnerWasKilled: the owner of a session, which holds
// a mounted overlay and a process in a leaf of the session's group, dies of
// SIGKILL. Nothing is left mounted; one sweep ends the group and removes
// it, reports the orphan exactly once, and keeps the directory until its
// retention is over.
func TestRootSweepAfterTheOwnerWasKilled(t *testing.T) {
	stateDir, parent := rootRequire(t)
	image := t.TempDir()
	if err := os.WriteFile(filepath.Join(image, "hello"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	args, err := json.Marshal(helperArgs{State: stateDir, Image: image, CgroupParent: parent.Path()})
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=NONE")
	cmd.Env = append(os.Environ(), rootHelperEnv+"=owner", rootArgsEnv+"="+string(args))
	// Its own mount namespace, as the service gives its process: what it
	// mounts dies with it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	killed := false
	t.Cleanup(func() {
		if !killed {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		stdin.Close()
	})
	var id ids.ID
	sc := bufio.NewScanner(stdout)
	for ready := false; !ready && sc.Scan(); {
		if sc.Text() == "ready" {
			ready = true
			continue
		}
		if id, err = ids.Parse(sc.Text()); err != nil {
			t.Fatalf("the helper printed %q: %v", sc.Text(), err)
		}
	}
	if id.IsZero() {
		t.Fatalf("the helper did not get ready: %v\n%s", sc.Err(), stderr.String())
	}
	sessionDir := filepath.Join(stateDir, id.String())
	group := filepath.Join(parent.Path(), id.String())

	// The owner is alive: its lock is held, its command is in the group.
	r, err := Open(stateDir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	if live, err := r.Live(4242); err != nil || len(live) != 1 || live[0].ID != id {
		t.Fatalf("Live(4242) = %v, %v; want the session %s", live, err, id)
	}
	if b, err := os.ReadFile(filepath.Join(group, "cmd", "cgroup.procs")); err != nil || strings.TrimSpace(string(b)) == "" {
		t.Fatalf("the leaf of the command holds no process before the kill: %q, %v", b, err)
	}
	if strings.Contains(readMountTable(t), sessionDir) {
		t.Errorf("the overlay of the helper is visible in the mount namespace of the test, which it must not be")
	}

	// The owner dies without a chance to release anything.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	killed = true
	if table := readMountTable(t); strings.Contains(table, sessionDir) {
		t.Errorf("a mount of the dead owner's session is left:\n%s", table)
	}

	var told []Orphan
	opts := SweepOptions{
		Cgroups:         parent,
		RemoveOlderThan: time.Hour,
		OnOrphan:        func(o Orphan) error { told = append(told, o); return nil },
	}
	report, err := r.Sweep(rootContext(t, time.Minute), opts)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	var entry *SweepEntry
	for i := range report.Entries {
		if report.Entries[i].ID == id {
			entry = &report.Entries[i]
		}
	}
	if entry == nil || entry.Kind != EntryOrphan || !entry.CgroupsReclaimed || !entry.Reported || entry.Removed {
		t.Fatalf("the sweep says %+v of the dead owner's session; want an orphan, its cgroups reclaimed, reported, and kept", entry)
	}
	if _, err := os.Stat(group); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the session's cgroup is still there after the sweep: %v", err)
	}
	if len(told) != 1 || told[0].ID != id || !told[0].OwnerKnown || told[0].Owner != 4242 || told[0].Dir != sessionDir {
		t.Errorf("OnOrphan was called with %+v, want once for session %s of uid 4242 in %s", told, id, sessionDir)
	}
	if _, err := os.Stat(sessionDir); err != nil {
		t.Errorf("the directory of the orphan was removed before its retention was over: %v", err)
	}

	// Past the retention: removed, and nobody is told a second time.
	opts.RemoveOlderThan = 0
	if report, err = r.Sweep(rootContext(t, time.Minute), opts); err != nil {
		t.Fatalf("second sweep: %v", err)
	}
	if _, err := os.Stat(sessionDir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the directory of the orphan is still there after its retention: %v\n%+v", err, report)
	}
	if len(told) != 1 {
		t.Errorf("OnOrphan was called %d times in all, want once", len(told))
	}
}

// TestRootRemoveOfADepthBomb: a sandbox nested 5,000 directories deep as the
// shifted uid; the removal of its session, as root, with a constant number
// of descriptors, leaves nothing.
func TestRootRemoveOfADepthBomb(t *testing.T) {
	testhost.Require(t, testhost.Root)
	stateDir := filepath.Join(t.TempDir(), "state")
	testhost.AssertClean(t, testhost.Scope{StateRoots: []string{stateDir}})
	removeStateRoot(t, stateDir)
	r, err := Open(stateDir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	s, err := r.Create(CreateOptions{Owner: 1000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	bomb := filepath.Join(s.Dir(), "rw", "upper")
	if err := os.MkdirAll(bomb, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(bomb, shifted, shifted); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(bomb)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	// The directory is handed over as a descriptor: the shifted uid cannot
	// enter the state directory by path, as in the product.
	cmd := exec.Command(publicCopy(t), "-test.run=NONE")
	cmd.Env = append(os.Environ(), rootHelperEnv+"=bomb")
	cmd.ExtraFiles = []*os.File{dir}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: shifted, Gid: shifted, NoSetGroups: true}}
	if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "done" {
		t.Fatalf("the helper that nests the directories: %v\n%s", err, out)
	}

	// An unprivileged walk by path would fail on its own: it is the
	// removal that has to cope.
	start := time.Now()
	if err := s.Remove(rootContext(t, 2*time.Minute)); err != nil {
		t.Fatalf("remove the session with a tree %d directories deep: %v", bombDepth, err)
	}
	t.Logf("removed in %v", time.Since(start).Round(time.Millisecond))
	if _, err := os.Lstat(s.Dir()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the session directory is still there: %v", err)
	}
	if live, err := r.Live(1000); err != nil || len(live) != 0 {
		t.Errorf("Live after Remove = %v, %v; want none", live, err)
	}
}
