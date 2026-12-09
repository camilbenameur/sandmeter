//go:build integration && linux

package native_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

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

// threadStatus reads /proc/thread-self/status of the calling thread.
func threadStatus() map[string]string {
	st := map[string]string{}
	if b, err := os.ReadFile("/proc/thread-self/status"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				st[k] = strings.TrimSpace(v)
			}
		}
	}
	return st
}

// inLauncherState runs f on a thread in the state a careless launcher leaves
// it in: umask 077, SIGHUP and SIGUSR1 ignored, SIGUSR2 blocked, and a session
// keyring of its own. A command must find none of it. f runs on a goroutine
// that is locked to its thread and never unlocked, so that the thread, with
// its blocked signal and its keyring, ends with the goroutine; the umask and
// the ignored signals belong to the process and are put back. f must not call
// t.Fatal. The id of the keyring that f ran with is returned.
func inLauncherState(t *testing.T, f func()) int {
	t.Helper()
	oldUmask := unix.Umask(0o077)
	signal.Ignore(syscall.SIGHUP, syscall.SIGUSR1)
	defer func() {
		unix.Umask(oldUmask)
		signal.Reset(syscall.SIGHUP, syscall.SIGUSR1)
	}()
	type outcome struct {
		ring int
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with this goroutine
		ring, err := unix.KeyctlJoinSessionKeyring("sandmeter-native-test")
		if err != nil {
			done <- outcome{err: fmt.Errorf("join a session keyring: %w", err)}
			return
		}
		set := uint64(1) << (unix.SIGUSR2 - 1)
		if _, _, errno := unix.RawSyscall6(unix.SYS_RT_SIGPROCMASK, unix.SIG_BLOCK, uintptr(unsafe.Pointer(&set)), 0, 8, 0, 0); errno != 0 {
			done <- outcome{err: fmt.Errorf("block SIGUSR2: %w", errno)}
			return
		}
		// The state is what the test says it is, or the test proves nothing.
		st := threadStatus()
		bit := func(sig syscall.Signal) uint64 { return 1 << (uint(sig) - 1) }
		mask := func(field string) uint64 {
			v, _ := strconv.ParseUint(st[field], 16, 64)
			return v
		}
		switch {
		case st["Umask"] != "0077":
			done <- outcome{err: fmt.Errorf("the umask of the thread is %q, want 0077", st["Umask"])}
			return
		case mask("SigBlk")&bit(syscall.SIGUSR2) == 0:
			done <- outcome{err: fmt.Errorf("SigBlk is %q: SIGUSR2 is not blocked", st["SigBlk"])}
			return
		case mask("SigIgn")&bit(syscall.SIGHUP) == 0 || mask("SigIgn")&bit(syscall.SIGUSR1) == 0:
			done <- outcome{err: fmt.Errorf("SigIgn is %q: SIGHUP and SIGUSR1 are not ignored", st["SigIgn"])}
			return
		}
		f()
		done <- outcome{ring: ring}
	}()
	o := <-done
	if o.err != nil {
		t.Fatalf("put the launcher in the state the test needs: %v", o.err)
	}
	return o.ring
}

// limitOf returns the soft and hard value of a line of a limits file.
func limitOf(text, name string) (soft, hard string, ok bool) {
	for _, line := range strings.Split(text, "\n") {
		rest, found := strings.CutPrefix(line, name)
		if !found {
			continue
		}
		if f := strings.Fields(rest); len(f) >= 2 {
			return f[0], f[1], true
		}
	}
	return "", "", false
}

// checkHardening compares what a command finds of the host unit's limits with
// the table: its own limits are the table's, capped by what this process, the
// supervisor, has as hard limits; it is not nice below 0, not in a real-time
// class and not protected from the OOM killer.
func checkHardening(t *testing.T, rep report) {
	t.Helper()
	text := func(v uint64) string {
		if v == ^uint64(0) {
			return "unlimited"
		}
		return strconv.FormatUint(v, 10)
	}
	hard := func(res int) uint64 {
		var l unix.Rlimit
		if err := unix.Getrlimit(res, &l); err != nil {
			t.Fatalf("getrlimit %d: %v", res, err)
		}
		return l.Max
	}
	for _, tc := range []struct {
		name       string
		soft, hard string
	}{
		{"Max core file size", "1", "1"},
		{"Max open files", text(min(4096, hard(unix.RLIMIT_NOFILE))), text(min(4096, hard(unix.RLIMIT_NOFILE)))},
		{"Max locked memory", text(min(8<<20, hard(unix.RLIMIT_MEMLOCK))), text(min(8<<20, hard(unix.RLIMIT_MEMLOCK)))},
		{"Max msgqueue size", text(min(819200, hard(unix.RLIMIT_MSGQUEUE))), text(min(819200, hard(unix.RLIMIT_MSGQUEUE)))},
		{"Max pending signals", text(min(65536, hard(unix.RLIMIT_SIGPENDING))), text(min(65536, hard(unix.RLIMIT_SIGPENDING)))},
		{"Max processes", text(hard(unix.RLIMIT_NPROC)), text(hard(unix.RLIMIT_NPROC))},
		{"Max nice priority", "0", "0"},
		{"Max realtime priority", "0", "0"},
	} {
		soft, h, ok := limitOf(rep.Limits, tc.name)
		if !ok || soft != tc.soft || h != tc.hard {
			t.Errorf("%s reads %q and %q (present %v), want %q and %q", tc.name, soft, h, ok, tc.soft, tc.hard)
		}
	}
	if oom, err := strconv.Atoi(rep.OOMScoreAdj); err != nil || oom < 500 {
		t.Errorf("oom_score_adj is %q, want 500 or more: the sandbox must not be spared by the OOM killer", rep.OOMScoreAdj)
	}
	if rep.Nice == noValue || rep.Nice < 0 {
		t.Errorf("nice value %d, want 0 or more", rep.Nice)
	}
	if rep.Sched == noValue {
		t.Error("the scheduling policy was not read")
	} else if p := rep.Sched &^ 0x40000000; p != 0 && p != 3 && p != 5 {
		t.Errorf("scheduling policy %d, want the normal class (0, 3 or 5)", rep.Sched)
	}
}

// The command finds none of the launcher's session keyring. It is read
// without a filter, because the filter of the other profiles refuses the call
// and the helper then reads nothing, whatever the init did.
func TestTheKeyringOfTheLauncherDoesNotReachTheCommand(t *testing.T) {
	r := newRig(t)
	overProc(t, corePatternFile, "core")
	sb := r.start(func(s *sandbox.Spec) { s.SyscallProfile = policy.ProfileOff })
	var (
		res     sandbox.Result
		execErr error
		out     = &bufs{}
	)
	launcher := inLauncherState(t, func() {
		res, execErr = sb.Exec(context.Background(), []string{helperName, "report"}, out.opts(sandbox.ExecOptions{}))
	})
	if execErr != nil {
		t.Fatalf("Exec: %v", execErr)
	}
	wantExited(t, res, 0)
	rep := readReport(t, out)
	if rep.KeyringErr != "" || rep.Keyring <= 0 {
		t.Fatalf("the helper could not read its session keyring (%d, %q): without a filter the call is allowed, and the test proves nothing", rep.Keyring, rep.KeyringErr)
	}
	if launcher <= 0 {
		t.Fatalf("the launcher's keyring is %d", launcher)
	}
	if rep.Keyring == launcher {
		t.Errorf("the command shares the session keyring %d of its launcher", rep.Keyring)
	}
}

func TestWhatTheCommandFindsIsWhatWasAsked(t *testing.T) {
	// A descriptor the launcher left open and inheritable, on a directory of
	// the host: the command must not find it.
	leaked := leakDescriptor(t)
	defer unix.Close(leaked)
	r := newRig(t)
	sb := r.start(func(s *sandbox.Spec) { s.Env = []string{"PATH=/"} })
	// The command is started from a thread whose umask, signals and keyring
	// are not the defaults: that it finds the defaults is what is tested.
	var (
		res     sandbox.Result
		execErr error
		out     = &bufs{}
	)
	inLauncherState(t, func() {
		res, execErr = sb.Exec(context.Background(), []string{helperName, "report"}, out.opts(sandbox.ExecOptions{}))
	})
	if execErr != nil {
		t.Fatalf("Exec: %v", execErr)
	}
	if res.CleanupErr != nil {
		t.Errorf("the teardown failed: %v", res.CleanupErr)
	}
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
	// The session keyring is not asserted here: the filter of this profile
	// refuses keyctl, so the helper cannot read it, and a check that reads -1
	// whatever the init did proves nothing. TestTheKeyringOfTheLauncherDoesNot
	// ReachTheCommand looks without a filter.
	if rep.KeyringErr == "" {
		t.Logf("keyctl answered under the default profile: the filter no longer refuses it, so the assertion of the keyring can move here")
	}
	checkHardening(t, rep)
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
		if got, want := out.err.String(), "/does-not-exist: command not found\n"; got != want {
			t.Errorf("stderr %q, want the line a shell prints, %q", got, want)
		}
		if res.Error != "/does-not-exist: command not found" {
			t.Errorf("error %q", res.Error)
		}
	})
	t.Run("not executable", func(t *testing.T) {
		res, out := exec1(t, sb, sandbox.ExecOptions{}, "/data")
		wantExecFailed(t, res, sandbox.ExitNotExecutable)
		if got, want := out.err.String(), "/data: permission denied\n"; got != want {
			t.Errorf("stderr %q, want the line a shell prints, %q", got, want)
		}
	})
	t.Run("no such working directory", func(t *testing.T) {
		res, out := helper(t, sb, sandbox.ExecOptions{Workdir: "/nowhere"}, "exit", "0")
		wantExecFailed(t, res, sandbox.ExitNotFound)
		if got, want := out.err.String(), "/nowhere: no such file or directory\n"; got != want {
			t.Errorf("stderr %q, want %q", got, want)
		}
		if out.out.Len() != 0 {
			t.Errorf("the command ran in a directory that does not exist: stdout %q", out.out.String())
		}
	})
	t.Run("a name too long for a report", func(t *testing.T) {
		// A path that the kernel can take and that does not exist, longer
		// than a control frame holds: the answer is still a 127.
		long := "/no/" + strings.Repeat("a/", 2040)
		res, out := exec1(t, sb, sandbox.ExecOptions{}, long)
		wantExecFailed(t, res, sandbox.ExitNotFound)
		if len(res.Error) > 1100 || !strings.HasSuffix(res.Error, "...") {
			t.Errorf("the error is %d bytes, want a text cut to about 1 KiB", len(res.Error))
		}
		if !strings.HasPrefix(out.err.String(), long) {
			t.Errorf("stderr does not start with the whole name")
		}
	})
	t.Run("the sandbox is still usable", func(t *testing.T) {
		res, _ := helper(t, sb, sandbox.ExecOptions{}, "exit", "0")
		wantExited(t, res, 0)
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
	sb := r.start(func(s *sandbox.Spec) { s.Limits.PIDs = sandbox.AtMost(bombPIDs) })
	res, out := helper(t, sb, sandbox.ExecOptions{Env: []string{"GOMAXPROCS=1"}}, "forkbomb")
	wantExited(t, res, 0)
	// The count is not exact: the helper's own threads and the reserve for
	// the init's share the leaf. What is asserted is that the storm was
	// stopped by the limit, which the counter of the leaf says, and that it
	// made some processes before and fewer than the loop would have.
	n, err := strconv.Atoi(strings.TrimSpace(out.out.String()))
	if err != nil || n < 1 || n >= 4096 {
		t.Fatalf("the helper made %q processes", out.out.String())
	}
	if p := res.Counters.PIDsMaxHits; p == nil || *p == 0 {
		t.Errorf("the pids limit was never counted as hit: counters %+v", res.Counters)
	}
}

func TestNestedUserNamespacesAreRefused(t *testing.T) {
	r := newRig(t)
	for _, profile := range []string{policy.ProfileDefault, policy.ProfileCompat, policy.ProfileOff} {
		t.Run(profile, func(t *testing.T) {
			// The profile off is only accepted on a host whose core handler
			// is not piped; this test is about the user namespace limit.
			overProc(t, corePatternFile, "core")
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
	fields := strings.Fields(out.out.String())
	if len(fields) != 2 {
		t.Fatalf("output %q, want the number of instances and the error that stopped it", out.out.String())
	}
	n, err := strconv.Atoi(fields[0])
	if err != nil {
		t.Fatalf("output %q", out.out.String())
	}
	var limit int
	for _, s := range res.Enforcement.Settings {
		if s.Name == sandbox.SettingMaxInotifyInstances {
			limit, _ = strconv.Atoi(s.Value)
		}
	}
	// The limit is the one that was read back and it stops the command at
	// exactly that many, with the error of a descriptor-like limit.
	switch {
	case limit == 0:
		t.Errorf("the limit on inotify instances was not read back")
	case limit > 1000:
		// The helper's own descriptor limit and loop end before such a
		// limit does.
		t.Logf("%d inotify instances under a limit of %d (too high for the helper to reach)", n, limit)
	case n != limit || fields[1] != "EMFILE":
		t.Errorf("%d inotify instances were made, stopped by %s, under a limit of %d: want exactly the limit and EMFILE", n, fields[1], limit)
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
		// The files of the workspace layer belong to root inside, and a
		// write lands in the writable layer, not in the layer itself.
		_, out = helper(t, sb, sandbox.ExecOptions{}, "stat", "/workspace/hello")
		if got := strings.Fields(out.out.String()); len(got) < 2 || got[0] != "0" || got[1] != "0" {
			t.Errorf("/workspace/hello is owned by %q inside, want 0 0", strings.TrimSpace(out.out.String()))
		}
		if _, err := os.Stat(filepath.Join(ws, "workspace", "new")); err == nil {
			t.Error("a write landed in the workspace layer instead of the writable one")
		}
		view, err := sb.Layers()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(view.Upper, "workspace", "new")); err != nil {
			t.Errorf("the file written in the workspace is not in the writable layer %s: %v", view.Upper, err)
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
		// The escape suite judges its disk case from these figures: the
		// limit that was set and what the layer holds after the fill.
		st := res.Storage
		if st.Upper != sandbox.StorageTmpfs {
			t.Errorf("storage facts say %q", st.Upper)
		}
		if st.QuotaBytes == nil || *st.QuotaBytes != 8<<20 {
			t.Errorf("quota bytes %v, want %d", st.QuotaBytes, 8<<20)
		}
		if st.QuotaInodes == nil || *st.QuotaInodes != sandbox.InodesFor(8<<20) {
			t.Errorf("quota inodes %v, want %d", st.QuotaInodes, sandbox.InodesFor(8<<20))
		}
		switch {
		case st.UsedBytes == nil || st.UsedInodes == nil:
			t.Errorf("used bytes %v and inodes %v were not measured", st.UsedBytes, st.UsedInodes)
		case *st.UsedBytes <= 0 || *st.UsedBytes > 8<<20:
			t.Errorf("the layer holds %d bytes after a fill that hit its limit of %d", *st.UsedBytes, 8<<20)
		case *st.UsedInodes <= 0 || *st.UsedInodes > *st.QuotaInodes:
			t.Errorf("the layer holds %d inodes of a quota of %d", *st.UsedInodes, *st.QuotaInodes)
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
	if res.Status != sandbox.StatusSetupFailed || !strings.HasPrefix(res.Error, native.ReasonDiskFloor+": ") || !strings.Contains(res.Error, "floor") {
		t.Fatalf("result %s error %q, want a set-up failure whose error starts with %q", res.Status, res.Error, native.ReasonDiskFloor+": ")
	}
}

func TestOneCommandAtATime(t *testing.T) {
	r := newRig(t)
	sb := r.start(nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The first command says that it runs and then waits for as long as the
	// test lets it: nothing here depends on how long anything takes.
	first := startCmd(ctx, sb, sandbox.ExecOptions{}, helperName, "ready-sleep")
	first.waitReady(t)

	if _, err := sb.Exec(context.Background(), []string{helperName, "exit", "0"}, sandbox.ExecOptions{}); !errors.Is(err, sandbox.ErrBusy) {
		t.Errorf("a second command while the first runs: %v, want ErrBusy", err)
	}
	if _, err := sb.Layers(); !errors.Is(err, sandbox.ErrBusy) {
		t.Errorf("Layers while a command runs: %v, want ErrBusy", err)
	}
	if _, err := sb.Snapshot(context.Background()); !errors.Is(err, sandbox.ErrBusy) {
		t.Errorf("Snapshot while a command runs: %v, want ErrBusy", err)
	}
	// Release the first, and the sandbox is free again.
	cancel()
	res := first.wait(t, time.Minute)
	if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillCancelled {
		t.Fatalf("the first command: %s reason %q, want killed by the cancelled context", res.Status, res.KillReason)
	}
	res, _ = helper(t, sb, sandbox.ExecOptions{}, "exit", "0")
	wantExited(t, res, 0)
}

func TestTheSandboxDiesWithItsSupervisor(t *testing.T) {
	r := newRig(t)
	dir := filepath.Dir(r.layer)
	// The supervisor is another run of this binary, with a cgroup parent of
	// its own: the groups to look at are those of the program that is killed,
	// not of the test.
	childParent := parentName() + "-supervisor"
	testhost.AssertClean(t, testhost.Scope{CgroupParents: []string{childParent}})
	parent := filepath.Join(cgroup.Root, childParent)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if p, err := cgroup.OpenParent(parent); err == nil {
			if err := p.Destroy(ctx); err != nil {
				t.Errorf("destroy the parent cgroup of the supervisor: %v", err)
			}
		}
	})
	cmd := rerun(supervisorEnv, dir, parentEnv+"="+childParent)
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
	deadline := time.Now().Add(time.Minute)
	for {
		if _, n := procFiles(); n > 0 {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("the sandbox of the supervisor never had a process: no process in any group below %s", parent)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	killedAt := time.Now()
	_ = cmd.Wait()
	// The sandbox ends with the thread that started it and with the channel
	// to its init: within seconds, not by the sweep of a service.
	deadline = time.Now().Add(5 * time.Second)
	for {
		if _, n := procFiles(); n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("processes of the sandbox outlived their supervisor by %v", time.Since(killedAt))
		}
		time.Sleep(50 * time.Millisecond)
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
	// This process made itself a private mount namespace in TestMain, and a
	// child would inherit it: the program that tries to start a sandbox is
	// run in the mount namespace of process 1, which is the host's.
	nsenter, err := exec.LookPath("nsenter")
	if err != nil {
		t.Fatalf("nsenter (util-linux) is needed to run a program in the host's mount namespace: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(nsenter, "--mount=/proc/1/ns/mnt", "--", self)
	cmd.Env = append(os.Environ(), hostNSEnv+"="+t.TempDir())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the program: %v\n%s", err, out)
	}
	text := string(out)
	if !strings.HasPrefix(text, "refused:") {
		t.Fatalf("a backend started in the host's mount namespace: %q", text)
	}
	if !strings.Contains(text, "EnterPrivateMountNS") {
		t.Errorf("the refusal %q does not name state.EnterPrivateMountNS, so it may be some other refusal", text)
	}
}

func TestTheUsernsTrialAnswersYes(t *testing.T) {
	testhost.Require(t, testhost.Root)
	testhost.AssertClean(t)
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
