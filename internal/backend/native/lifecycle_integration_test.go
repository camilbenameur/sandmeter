//go:build integration && linux

package native_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/policy"
)

// These tests were written to run on the root job of the CI and were not run
// where they were written.

// leakDescriptor leaves a descriptor open on /etc at the first free number
// from 9 up, not close-on-exec: what a launcher that forgot to close it
// passes down. It returns the descriptor, which the caller closes.
func leakDescriptor(t *testing.T) int {
	t.Helper()
	fd, err := unix.Open("/etc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	// F_DUPFD, unlike F_DUPFD_CLOEXEC, leaves the new descriptor inheritable.
	leaked, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD, 9)
	if err != nil {
		t.Fatalf("leave a descriptor open: %v", err)
	}
	return leaked
}

// sandboxGroups lists the cgroups below the test's parent, which the backend
// makes for its sessions and commands.
func sandboxGroups() []string {
	var out []string
	_ = filepath.WalkDir(filepath.Join(cgroup.Root, parentName()), func(path string, d os.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			out = append(out, path)
		}
		return nil
	})
	return out
}

// processesLeft counts the processes in every cgroup below the test's parent.
func processesLeft() int {
	n := 0
	for _, dir := range sandboxGroups() {
		if b, err := os.ReadFile(filepath.Join(dir, "cgroup.procs")); err == nil {
			n += len(strings.Fields(string(b)))
		}
	}
	return n
}

func TestTheCommandIsNotProcessOneAndItsLeftoversAreGone(t *testing.T) {
	r := newRig(t)
	sb := r.start(nil)

	t.Run("a child that outlives its parent is gone when Exec returns", func(t *testing.T) {
		res, _ := helper(t, sb, sandbox.ExecOptions{}, "background")
		wantExited(t, res, 0)
		// The command ran from the order to the end of its first process; what
		// it left behind is ended by the init within the grace of the reaper.
		if res.Duration > 1500*time.Millisecond {
			t.Errorf("the command took %v to end: the child that was left behind was waited for", res.Duration)
		}
		if n := processesLeft(); n != 0 {
			t.Errorf("%d processes are left in the cgroups of the session", n)
		}
	})

	t.Run("a leftover that ignores SIGTERM is killed", func(t *testing.T) {
		res, _ := helper(t, sb, sandbox.ExecOptions{}, "background-ignore-term")
		wantExited(t, res, 0)
		if res.Duration > 1500*time.Millisecond {
			t.Errorf("the command took %v to end: the init waited for a leftover that does not die of SIGTERM", res.Duration)
		}
		if n := processesLeft(); n != 0 {
			t.Errorf("%d processes are left in the cgroups of the session", n)
		}
	})

	t.Run("orphans are reaped", func(t *testing.T) {
		res, out := helper(t, sb, sandbox.ExecOptions{}, "zombies")
		wantExited(t, res, 0)
		if got := strings.TrimSpace(out.out.String()); got != "0" {
			t.Errorf("%s zombies were left in the sandbox, want 0: process 1 does not reap", got)
		}
	})

	t.Run("the init does not give its secrets", func(t *testing.T) {
		// The profile off is only accepted on a host whose core handler is
		// not piped: this test is about process 1, not about that host.
		overProc(t, corePatternFile, "core")
		for _, profile := range []string{policy.ProfileDefault, policy.ProfileOff} {
			sb := r.start(func(s *sandbox.Spec) { s.SyscallProfile = profile })
			res, out := helper(t, sb, sandbox.ExecOptions{}, "init-secrets")
			wantExited(t, res, 0)
			for _, line := range strings.Split(strings.TrimSpace(out.out.String()), "\n") {
				if strings.HasSuffix(line, " ok") {
					t.Errorf("under profile %s, %q: the command can read process 1", profile, line)
				}
			}
		}
	})
}

// bombPIDs is the limit on tasks of the fork bomb tests: more than the Go
// helper's own runtime threads can use up by themselves (on a host with many
// processors the runtime starts one thread for each when it is busy), and
// small enough for the storm of forks to reach it at once. The helper is also
// given one processor, which keeps its own threads few.
const bombPIDs = 64

func TestAForkBombThatNeverStopsCannotTakeTheInitDown(t *testing.T) {
	r := newRig(t)
	sb := r.start(func(s *sandbox.Spec) { s.Limits.PIDs = sandbox.AtMost(bombPIDs) })
	res, _ := helper(t, sb, sandbox.ExecOptions{Timeout: 3 * time.Second, Env: []string{"GOMAXPROCS=1"}}, "forkbomb-forever")
	if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillWallTimeout {
		t.Fatalf("result %s reason %q exit %d error %q, want killed by the wall clock: an init that fell to the bomb ends with status 125 and no word", res.Status, res.KillReason, res.ExitCode, res.Error)
	}
	if res.Counters.PIDsMaxHits == nil || *res.Counters.PIDsMaxHits == 0 {
		t.Errorf("the limit on processes was never hit: counters %+v", res.Counters)
	}
	if n := processesLeft(); n != 0 {
		t.Errorf("%d processes are left after the bomb", n)
	}
}

func TestStopAndAnExpiredContext(t *testing.T) {
	r := newRig(t)

	t.Run("a context that ended makes nothing", func(t *testing.T) {
		sb := r.start(nil)
		before := len(sandboxGroups())
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := sb.Exec(ctx, []string{helperName, "exit", "0"}, sandbox.ExecOptions{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("Exec with a cancelled context: %v", err)
		}
		if after := len(sandboxGroups()); after != before {
			t.Errorf("%d cgroups before and %d after a command that never started", before, after)
		}
	})

	t.Run("Stop of a running command, and twice", func(t *testing.T) {
		sb := r.start(nil)
		cmd := startCmd(context.Background(), sb, sandbox.ExecOptions{}, helperName, "ready-sleep")
		cmd.waitReady(t)
		begin := time.Now()
		if err := sb.Stop(context.Background()); err != nil {
			t.Errorf("Stop: %v", err)
		}
		stopped := time.Since(begin)
		res := cmd.wait(t, time.Minute)
		if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillStopped {
			t.Fatalf("result %s reason %q", res.Status, res.KillReason)
		}
		// A command that ends on SIGTERM is gone at once; the grace of 2 s is
		// for the one that does not, and is tested with it.
		if stopped > 4*time.Second {
			t.Errorf("Stop took %v", stopped)
		}
		if err := sb.Stop(context.Background()); err != nil {
			t.Errorf("the second Stop: %v", err)
		}
	})
}

// plantInUpper puts, in the writable layer of a sandbox at rest, what a
// command that ran earlier could have left: a symbolic link in place of a
// mount point, or a directory that holds one file.
func plantInUpper(t *testing.T, sb sandbox.Sandbox, name, file string) {
	t.Helper()
	view, err := sb.Layers()
	if err != nil {
		t.Fatalf("Layers: %v", err)
	}
	target := filepath.Join(view.Upper, name)
	if err := os.RemoveAll(target); err != nil {
		t.Fatal(err)
	}
	if file == "" {
		if err := os.Symlink("/etc", target); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := os.MkdirAll(filepath.Dir(filepath.Join(target, file)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, file), []byte("100\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWhatACommandLeftInTheMountPointsDoesNotRedirectTheNextOne(t *testing.T) {
	r := newRig(t)

	for _, tc := range []struct {
		name     string
		readOnly bool
		point    string
	}{
		{"proc replaced by a link", false, "proc"},
		{"sys replaced by a link", false, "sys"},
		{"tmp replaced by a link under a read-only root", true, "tmp"},
		{"workspace replaced by a link under a read-only root", true, "workspace"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb := r.start(func(s *sandbox.Spec) { s.ReadOnlyRoot = tc.readOnly })
			res, _ := helper(t, sb, sandbox.ExecOptions{}, "exit", "0")
			wantExited(t, res, 0)
			plantInUpper(t, sb, tc.point, "")
			res, _ = helper(t, sb, sandbox.ExecOptions{}, "exit", "0")
			if res.Status != sandbox.StatusSetupFailed || !strings.Contains(res.Error, tc.point+" of the root file system is a symbolic link") {
				t.Fatalf("result %s error %q, want a set-up failure that says that %s is a symbolic link", res.Status, res.Error, tc.point)
			}
			// Nothing of the host was mounted over or changed.
			if _, err := os.Stat("/etc/passwd"); err != nil {
				t.Errorf("/etc/passwd: %v", err)
			}
		})
	}

	t.Run("proc replaced by a directory with a fake setting", func(t *testing.T) {
		sb := r.start(func(s *sandbox.Spec) { s.ReadOnlyRoot = false })
		res, _ := helper(t, sb, sandbox.ExecOptions{}, "exit", "0")
		wantExited(t, res, 0)
		plantInUpper(t, sb, "proc", "sys/user/max_user_namespaces")
		res, out := helper(t, sb, sandbox.ExecOptions{}, "cat", "/proc/sys/user/max_user_namespaces")
		wantExited(t, res, 0)
		if got := strings.TrimSpace(out.out.String()); got != "0" {
			t.Errorf("the command reads %q as the user namespace limit, want 0 read through the checked procfs", got)
		}
		for _, s := range res.Enforcement.Settings {
			if s.Name == sandbox.SettingMaxUserNamespaces && s.Value != "0" {
				t.Errorf("the enforcement block says %s", s.Value)
			}
		}
		_, out = helper(t, sb, sandbox.ExecOptions{}, "userns")
		if got := strings.TrimSpace(out.out.String()); got != "ENOSPC" && got != "EPERM" {
			t.Errorf("unshare(CLONE_NEWUSER) answered %q after the fake proc", got)
		}
	})
}
