//go:build integration && linux

package native_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/backend/native"
	"github.com/camilbenameur/sandmeter/internal/caps"
	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/hostprobe"
	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/seccomp"
	"github.com/camilbenameur/sandmeter/internal/testhost"
	"github.com/camilbenameur/sandmeter/policy"
)

// hex16 formats a capability mask the way /proc/<pid>/status does.
func hex16(m uint64) string { return fmt.Sprintf("%016x", m) }

// wantExecFailed fails the test unless the command could not be started and
// the result carries the shell's code for it.
func wantExecFailed(t *testing.T, res sandbox.Result, code int) {
	t.Helper()
	if res.Status != sandbox.StatusExecFailed || res.ExitCode != code {
		t.Fatalf("result %s exit %d error %q, want exec-failed with %d", res.Status, res.ExitCode, res.Error, code)
	}
}

func TestBootsAtTheSmallestLimits(t *testing.T) {
	r := newRig(t)
	sb := r.start(func(s *sandbox.Spec) {
		s.Limits.MemoryBytes = sandbox.AtMost(16 << 20)
		s.Limits.PIDs = sandbox.AtMost(1)
	})
	res, _ := helper(t, sb, sandbox.ExecOptions{}, "exit", "0")
	wantExited(t, res, 0)
}

func TestWhatTheCommandFindsIsWhatWasAsked(t *testing.T) {
	parentKeyring, err := sessionKeyring()
	if err != nil {
		t.Skipf("the keyring of the test process cannot be read: %v", err)
	}
	// A descriptor the launcher left open and inheritable, on a directory of
	// the host: the command must not find it.
	leakDescriptor(t, 9)
	defer unix.Close(9)
	r := newRig(t)
	sb := r.start(func(s *sandbox.Spec) {
		s.Env = []string{"TEST_PARENT_KEYRING=" + strconv.Itoa(parentKeyring), "PATH=/"}
	})
	res, out := helper(t, sb, sandbox.ExecOptions{}, "report")
	wantExited(t, res, 0)
	rep := readReport(t, out)

	if rep.Pid == 1 || rep.Ppid != 1 {
		t.Errorf("the command is process %d with parent %d, want a child of process 1", rep.Pid, rep.Ppid)
	}
	if rep.Uid != 0 || rep.Gid != 0 {
		t.Errorf("the command runs as %d:%d inside", rep.Uid, rep.Gid)
	}
	st := rep.Status
	for field, want := range map[string]string{
		"CapEff":     hex16(caps.Mask()),
		"CapPrm":     hex16(caps.Mask()),
		"CapBnd":     hex16(caps.Mask()),
		"CapAmb":     hex16(0),
		"NoNewPrivs": "1",
		"Seccomp":    "2",
		"Umask":      "0022",
		"SigBlk":     hex16(0),
		"SigIgn":     hex16(0),
	} {
		if st[field] != want {
			t.Errorf("%s is %q, want %q", field, st[field], want)
		}
	}
	if rep.Hostname != "native-test" {
		t.Errorf("host name %q", rep.Hostname)
	}
	if rep.Cgroup != "0::/" {
		t.Errorf("cgroup file %q: the command should see its group as the root of its cgroup namespace", rep.Cgroup)
	}
	if rep.Core != [2]uint64{1, 1} {
		t.Errorf("core limit %v, want 1/1", rep.Core)
	}
	if rep.Nofile[0] > 4096 || rep.Nofile[1] > 4096 {
		t.Errorf("descriptor limit %v, want at most 4096", rep.Nofile)
	}
	for fd, target := range rep.Fds {
		n, _ := strconv.Atoi(fd)
		// The listing of the descriptors is itself a descriptor, and the Go
		// runtime may hold a read-only one on the cpu.max file of the cgroup.
		if n > 2 && !(strings.HasPrefix(target, "/proc/") && strings.HasSuffix(target, "/fd")) && !strings.HasSuffix(target, "/cpu.max") {
			t.Errorf("descriptor %s of the command is open on %q: the launcher's descriptors reach the command", fd, target)
		}
	}
	if rep.Keyring != 0 && rep.Keyring == parentKeyring {
		t.Errorf("the command shares the session keyring %d of its launcher", rep.Keyring)
	}
	if len(rep.Ifaces) != 1 || rep.Ifaces[0] != "lo" {
		t.Errorf("network interfaces %v, want only lo", rep.Ifaces)
	}
	envSeen := strings.Join(rep.Env, "\n")
	if !strings.Contains(envSeen, "GOMAXPROCS=") {
		t.Logf("environment: %v", rep.Env)
	}

	// The same facts, as the supervisor read them from the kernel.
	rules, err := seccomp.Named(policy.ProfileDefault)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := rules.Program()
	if err != nil {
		t.Fatal(err)
	}
	e := res.Enforcement
	if e.SeccompSHA256 != prog.Digest() || e.SyscallProfile != policy.ProfileDefault {
		t.Errorf("enforcement filter %q digest %q, want the digest %q", e.SyscallProfile, e.SeccompSHA256, prog.Digest())
	}
	if e.Workload.CapEff != hex16(caps.Mask()) || e.Init.CapEff != hex16(caps.InitMask()) {
		t.Errorf("enforcement capabilities: workload %q init %q", e.Workload.CapEff, e.Init.CapEff)
	}
	for who, p := range map[string]sandbox.Posture{"workload": e.Workload, "init": e.Init} {
		if p.NoNewPrivs == nil || !*p.NoNewPrivs {
			t.Errorf("%s: no_new_privs not read back as set", who)
		}
		if p.SeccompMode == nil {
			t.Errorf("%s: seccomp mode not read back", who)
		}
	}
	base := strconv.Itoa(int(layout.DefaultIDBase))
	if want := "0 " + base + " 65536"; e.UIDMap != want || e.GIDMap != want {
		t.Errorf("id maps %q and %q, want %q", e.UIDMap, e.GIDMap, want)
	}
	byName := map[string]string{}
	for _, s := range e.Settings {
		byName[s.Name] = s.Value
	}
	if byName[sandbox.SettingMaxUserNamespaces] != "0" {
		t.Errorf("user.max_user_namespaces read back as %q", byName[sandbox.SettingMaxUserNamespaces])
	}
	for _, name := range []string{sandbox.SettingMaxInotifyInstances, sandbox.SettingMaxInotifyWatches} {
		if byName[name] == "" {
			t.Errorf("%s was not read back", name)
		}
	}
	if e.MemoryMax != strconv.Itoa(512<<20) || e.PIDsMax == "" || e.CPUMax == "" {
		t.Errorf("cgroup limits read back as cpu %q memory %q pids %q", e.CPUMax, e.MemoryMax, e.PIDsMax)
	}
	if e.MountOptions == "" {
		t.Error("the options of the root were not read back")
	}
	if res.Counters.Scope != sandbox.ScopeInitAndWorkload {
		t.Errorf("counter scope %q", res.Counters.Scope)
	}
	// The sandbox's own name resolves.
	_, hosts := helper(t, sb, sandbox.ExecOptions{}, "cat", "/etc/hosts")
	if !strings.Contains(hosts.out.String(), "native-test") {
		t.Errorf("/etc/hosts does not name the sandbox: %q", hosts.out.String())
	}
}

func TestEveryWayACommandEnds(t *testing.T) {
	r := newRig(t)
	sb := r.start(nil)

	t.Run("exit code", func(t *testing.T) {
		res, _ := helper(t, sb, sandbox.ExecOptions{}, "exit", "7")
		wantExited(t, res, 7)
	})
	for _, tc := range []struct {
		name string
		mode []string
		want unix.Signal
	}{
		{"segmentation fault", []string{"segv"}, unix.SIGSEGV},
		{"abort", []string{"abort"}, unix.SIGABRT},
		{"terminated by itself", []string{"raise", strconv.Itoa(int(unix.SIGTERM))}, unix.SIGTERM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, _ := helper(t, sb, sandbox.ExecOptions{}, tc.mode[0], tc.mode[1:]...)
			if res.Status != sandbox.StatusSignalled || res.Signal != int(tc.want) {
				t.Fatalf("result %s signal %d exit %d, want signalled %d", res.Status, res.Signal, res.ExitCode, int(tc.want))
			}
		})
	}
	t.Run("no such program", func(t *testing.T) {
		res, out := exec1(t, sb, sandbox.ExecOptions{}, "/does-not-exist")
		wantExecFailed(t, res, sandbox.ExitNotFound)
		if !strings.Contains(out.err.String(), "/does-not-exist") {
			t.Errorf("stderr %q does not name the program", out.err.String())
		}
	})
	t.Run("not executable", func(t *testing.T) {
		res, _ := exec1(t, sb, sandbox.ExecOptions{}, "/data")
		wantExecFailed(t, res, sandbox.ExitNotExecutable)
	})
	t.Run("no such working directory", func(t *testing.T) {
		res, _ := helper(t, sb, sandbox.ExecOptions{Workdir: "/nowhere"}, "exit", "0")
		wantExecFailed(t, res, sandbox.ExitNotFound)
	})
	t.Run("the sandbox is still usable", func(t *testing.T) {
		res, _ := helper(t, sb, sandbox.ExecOptions{}, "exit", "0")
		wantExited(t, res, 0)
	})
}

func TestStopWallAndContext(t *testing.T) {
	r := newRig(t)

	t.Run("wall clock", func(t *testing.T) {
		sb := r.start(nil)
		start := time.Now()
		res, _ := helper(t, sb, sandbox.ExecOptions{Timeout: time.Second}, "sleep")
		if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillWallTimeout {
			t.Fatalf("result %s reason %q", res.Status, res.KillReason)
		}
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("the timeout took %v", d)
		}
	})

	t.Run("context", func(t *testing.T) {
		sb := r.start(nil)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		res, err := sb.Exec(ctx, []string{helperName, "sleep"}, sandbox.ExecOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillCancelled {
			t.Fatalf("result %s reason %q", res.Status, res.KillReason)
		}
	})

	t.Run("stop", func(t *testing.T) {
		sb := r.start(nil)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if err := sb.Stop(ctx); err != nil {
				t.Errorf("Stop: %v", err)
			}
		}()
		res, _ := helper(t, sb, sandbox.ExecOptions{}, "sleep")
		wg.Wait()
		if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillStopped {
			t.Fatalf("result %s reason %q", res.Status, res.KillReason)
		}
		if _, err := sb.Exec(context.Background(), []string{helperName, "exit", "0"}, sandbox.ExecOptions{}); err == nil {
			t.Error("a command ran after Stop")
		}
	})
}

func TestTheInitIgnoresSignals(t *testing.T) {
	r := newRig(t)
	sb := r.start(nil)
	res, out := helper(t, sb, sandbox.ExecOptions{}, "signal-init")
	wantExited(t, res, 0)
	if strings.TrimSpace(out.out.String()) != "done" {
		t.Errorf("stdout %q", out.out.String())
	}
	res, _ = helper(t, sb, sandbox.ExecOptions{}, "exit", "0")
	wantExited(t, res, 0)
}

func TestAForkBombStopsAtTheLimit(t *testing.T) {
	r := newRig(t)
	sb := r.start(func(s *sandbox.Spec) { s.Limits.PIDs = sandbox.AtMost(32) })
	res, out := helper(t, sb, sandbox.ExecOptions{}, "forkbomb")
	wantExited(t, res, 0)
	n, err := strconv.Atoi(strings.TrimSpace(out.out.String()))
	if err != nil || n < 1 || n > 64 {
		t.Fatalf("the helper made %q processes", out.out.String())
	}
	if p := res.Counters.PIDsMaxHits; p != nil && *p == 0 {
		t.Error("the pids limit was never hit")
	}
}

func TestNestedUserNamespacesAreRefused(t *testing.T) {
	r := newRig(t)
	for _, profile := range []string{policy.ProfileDefault, policy.ProfileCompat, policy.ProfileOff} {
		t.Run(profile, func(t *testing.T) {
			sb := r.start(func(s *sandbox.Spec) { s.SyscallProfile = profile })
			res, out := helper(t, sb, sandbox.ExecOptions{}, "userns")
			wantExited(t, res, 0)
			got := strings.TrimSpace(out.out.String())
			// With the filter, the call is refused before the kernel's limit
			// is consulted; without it, the limit of 0 answers.
			ok := got == "ENOSPC" || (profile != policy.ProfileOff && got == "EPERM")
			if !ok {
				t.Errorf("unshare(CLONE_NEWUSER) answered %q under profile %s", got, profile)
			}
		})
	}
}

func TestUnwantedSocketFamilies(t *testing.T) {
	r := newRig(t)
	sb := r.start(nil)
	for name, domain := range map[string]int{"AF_VSOCK": unix.AF_VSOCK, "AF_ALG": unix.AF_ALG} {
		_, out := helper(t, sb, sandbox.ExecOptions{}, "socket", strconv.Itoa(domain))
		if got := strings.TrimSpace(out.out.String()); got != "EAFNOSUPPORT" {
			t.Errorf("%s answered %q, want EAFNOSUPPORT", name, got)
		}
	}
}

func TestInotifyIsBounded(t *testing.T) {
	r := newRig(t)
	sb := r.start(nil)
	res, out := helper(t, sb, sandbox.ExecOptions{}, "inotify")
	wantExited(t, res, 0)
	n, err := strconv.Atoi(strings.TrimSpace(out.out.String()))
	if err != nil {
		t.Fatalf("output %q", out.out.String())
	}
	var limit int
	for _, s := range res.Enforcement.Settings {
		if s.Name == sandbox.SettingMaxInotifyInstances {
			limit, _ = strconv.Atoi(s.Value)
		}
	}
	if limit == 0 || n > limit {
		t.Errorf("%d inotify instances were made under a limit of %d", n, limit)
	}
	_, out = helper(t, sb, sandbox.ExecOptions{}, "fanotify")
	if got := strings.TrimSpace(out.out.String()); got == "ok" {
		t.Error("a fanotify group could be made")
	}
}

func TestTheFileSystemOfTheCommand(t *testing.T) {
	r := newRig(t)

	t.Run("read-only root", func(t *testing.T) {
		sb := r.start(nil)
		for path, want := range map[string]string{"/rootfile": "EROFS", "/tmp/x": "ok", "/workspace/x": "ok"} {
			_, out := helper(t, sb, sandbox.ExecOptions{}, "write", path)
			if got := strings.TrimSpace(out.out.String()); got != want {
				t.Errorf("write %s: %q, want %q", path, got, want)
			}
		}
		// Two commands, one after the other: what the first wrote is there.
		_, out := helper(t, sb, sandbox.ExecOptions{}, "cat", "/tmp/x")
		if out.out.String() != "x" {
			t.Errorf("the second command read %q", out.out.String())
		}
	})

	t.Run("writable root", func(t *testing.T) {
		sb := r.start(func(s *sandbox.Spec) { s.ReadOnlyRoot = false })
		_, out := helper(t, sb, sandbox.ExecOptions{}, "write", "/rootfile")
		if got := strings.TrimSpace(out.out.String()); got != "ok" {
			t.Errorf("write /rootfile: %q", got)
		}
		_, out = helper(t, sb, sandbox.ExecOptions{}, "mknod")
		if got := strings.TrimSpace(out.out.String()); got == "ok" {
			t.Error("a device node could be made")
		}
	})

	t.Run("workspace", func(t *testing.T) {
		ws := filepath.Join(t.TempDir(), "ws")
		if err := os.MkdirAll(filepath.Join(ws, "workspace"), 0o755); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(ws, "workspace", "hello")
		if err := os.WriteFile(file, []byte("hello\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		base := int(layout.DefaultIDBase)
		for _, p := range []string{ws, filepath.Join(ws, "workspace"), file} {
			if err := os.Lchown(p, base, base); err != nil {
				t.Fatal(err)
			}
		}
		sb := r.start(func(s *sandbox.Spec) {
			s.Workspace = ws
			s.Workdir = sandbox.WorkspaceDir
		})
		_, out := helper(t, sb, sandbox.ExecOptions{}, "cat", "/workspace/hello")
		if out.out.String() != "hello\n" {
			t.Errorf("read %q", out.out.String())
		}
		_, out = helper(t, sb, sandbox.ExecOptions{}, "write", "/workspace/new")
		if got := strings.TrimSpace(out.out.String()); got != "ok" {
			t.Errorf("write in the workspace: %q", got)
		}
		if _, err := os.Stat(filepath.Join(ws, "workspace", "new")); err == nil {
			t.Error("a write landed in the workspace layer instead of the writable one")
		}
	})

	t.Run("tmpfs upper", func(t *testing.T) {
		sb := r.start(func(s *sandbox.Spec) {
			s.Storage = sandbox.StorageTmpfs
			s.Limits.DiskBytes = sandbox.AtMost(8 << 20)
			s.Limits.DiskInodes = sandbox.AtMost(sandbox.InodesFor(8 << 20))
		})
		res, out := helper(t, sb, sandbox.ExecOptions{}, "fill", "/tmp/big", strconv.Itoa(16<<20))
		wantExited(t, res, 0)
		if got := strings.TrimSpace(out.out.String()); got != "ENOSPC" {
			t.Errorf("filling the upper answered %q, want ENOSPC", got)
		}
		if res.Storage.Upper != sandbox.StorageTmpfs {
			t.Errorf("storage facts say %q", res.Storage.Upper)
		}
	})
}

func TestOutOfMemory(t *testing.T) {
	r := newRig(t)
	sb := r.start(func(s *sandbox.Spec) { s.Limits.MemoryBytes = sandbox.AtMost(64 << 20) })
	res, _ := helper(t, sb, sandbox.ExecOptions{}, "oom")
	if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillOOM {
		t.Fatalf("result %s reason %q exit %d signal %d", res.Status, res.KillReason, res.ExitCode, res.Signal)
	}
}

func TestTheDescriptorLimitOfTheLauncherIsCapped(t *testing.T) {
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 1024, Max: 1024}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &old); err != nil {
			t.Errorf("restore the descriptor limit: %v", err)
		}
	})
	r := newRig(t)
	sb := r.start(nil)
	_, out := helper(t, sb, sandbox.ExecOptions{}, "report")
	rep := readReport(t, out)
	if rep.Nofile != [2]uint64{1024, 1024} {
		t.Errorf("descriptor limit %v, want the launcher's 1024", rep.Nofile)
	}
}

func TestBelowTheFloor(t *testing.T) {
	r := newRig(t)
	sb := r.start(func(s *sandbox.Spec) {
		s.Floor = sandbox.Floor{MinFreeBytes: 1 << 60, MinFreeInodes: 1 << 40}
	})
	res, err := sb.Exec(context.Background(), []string{helperName, "exit", "0"}, sandbox.ExecOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != sandbox.StatusSetupFailed || !strings.Contains(strings.ToLower(res.Error), "floor") {
		t.Fatalf("result %s error %q, want a set-up failure that names the floor", res.Status, res.Error)
	}
}

func TestOneCommandAtATime(t *testing.T) {
	r := newRig(t)
	sb := r.start(nil)
	done := make(chan sandbox.Result, 1)
	go func() {
		res, _ := helper(t, sb, sandbox.ExecOptions{Timeout: 3 * time.Second}, "sleep")
		done <- res
	}()
	deadline := time.Now().Add(20 * time.Second)
	for {
		_, err := sb.Exec(context.Background(), []string{helperName, "exit", "0"}, sandbox.ExecOptions{})
		if err != nil {
			if !errors.Is(err, sandbox.ErrBusy) {
				t.Fatalf("second command: %v, want ErrBusy", err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the second command was never refused as busy")
		}
	}
	<-done
}

func TestTheSandboxDiesWithItsSupervisor(t *testing.T) {
	r := newRig(t)
	dir := filepath.Dir(r.layer)
	cmd := rerun(supervisorEnv, dir)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "started" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("the supervisor said %q (%v)", line, err)
	}
	parent := filepath.Join(cgroup.Root, parentName())
	procFiles := func() (files []string, pids int) {
		_ = filepath.WalkDir(parent, func(path string, d os.DirEntry, err error) error {
			if err == nil && d.Name() == "cgroup.procs" {
				files = append(files, path)
				if b, err := os.ReadFile(path); err == nil {
					pids += len(strings.Fields(string(b)))
				}
			}
			return nil
		})
		return files, pids
	}
	// The command takes a moment to be in its group.
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, n := procFiles(); n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the sandbox never had a process")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	deadline = time.Now().Add(30 * time.Second)
	for {
		if _, n := procFiles(); n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("processes of the sandbox outlived their supervisor")
		}
		time.Sleep(100 * time.Millisecond)
	}
	// The groups the dead supervisor could not remove: this is the sweep of
	// the service, done by hand.
	files, _ := procFiles()
	for i := len(files) - 1; i >= 0; i-- {
		if err := unix.Rmdir(filepath.Dir(files[i])); err != nil && !os.IsNotExist(err) {
			t.Errorf("remove %s: %v", filepath.Dir(files[i]), err)
		}
	}
}

func TestTheMountNamespaceMustBePrivate(t *testing.T) {
	testhost.Require(t, testhost.Root)
	dir := t.TempDir()
	out, err := rerun(hostNSEnv, dir).Output()
	if err != nil {
		t.Fatalf("the program: %v\n%s", err, out)
	}
	if !strings.HasPrefix(string(out), "refused:") {
		t.Fatalf("a backend started in the host's mount namespace: %q", out)
	}
}

func TestTheUsernsTrialAnswersYes(t *testing.T) {
	testhost.Require(t, testhost.Root)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	trial := native.Trials(layout.DefaultIDBase)[hostprobe.CheckUsernsLimit]
	if trial == nil {
		t.Fatal("the backend supplies no trial for the user namespace limit")
	}
	got := trial(ctx)
	if got.ID != hostprobe.CheckUsernsLimit || got.Outcome != hostprobe.Yes {
		t.Fatalf("trial answered %s %s: %s", got.ID, got.Outcome, got.Detail)
	}
}
