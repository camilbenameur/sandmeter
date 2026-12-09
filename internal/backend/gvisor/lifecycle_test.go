//go:build linux

package gvisor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// cgroupApplied is what a group answers that holds no memory limit although
// the Spec asked for one.
var cgroupApplied = cgroup.Applied{CPUMax: "max 100000", MemoryMax: "max", MemorySwapMax: "0", PIDsMax: "max"}

// exec runs one command on s and fails the test on an error.
func execOK(t *testing.T, s *session, argv ...string) sandbox.Result {
	t.Helper()
	res, err := s.Exec(context.Background(), argv, sandbox.ExecOptions{})
	if err != nil {
		t.Fatalf("Exec %v: %v", argv, err)
	}
	return res
}

// waitFor polls until cond holds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestExecReportsTheExitStatusAndTheOutput(t *testing.T) {
	rec := t.TempDir()
	r := newRig(t, scriptBodies{run: fmt.Sprintf(`echo "$@" > %[1]s/args; cp "$(dirname "$log")/config.json" %[1]s/config.json; echo out; echo err >&2; exit 7`, rec)})
	s := r.start(r.spec())

	var stdout, stderr bytes.Buffer
	res, err := s.Exec(context.Background(), []string{"true", "a"}, sandbox.ExecOptions{Stdout: &stdout, Stderr: &stderr, Env: []string{"X=1"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != sandbox.StatusExited || res.ExitCode != 7 {
		t.Fatalf("status %s code %d error %q, want exited 7", res.Status, res.ExitCode, res.Error)
	}
	if stdout.String() != "out\n" || stderr.String() != "err\n" {
		t.Errorf("stdout %q stderr %q", stdout.String(), stderr.String())
	}
	if res.Counters.Scope != sandbox.ScopeRuntimeAndWorkload || res.Flows.Recorded {
		t.Errorf("counters scope %q, flows recorded %v", res.Counters.Scope, res.Flows.Recorded)
	}
	if res.Enforcement.SeccompSHA256 != "" || res.Enforcement.SyscallProfile != "default" {
		t.Errorf("enforcement %+v: want the profile named and no digest", res.Enforcement)
	}
	if res.Enforcement.MountOptions == "" || res.Enforcement.MemoryMax == "" || res.Enforcement.PIDsMax != fmt.Sprint(hostTaskGuard) {
		t.Errorf("enforcement %+v: want what was read back", res.Enforcement)
	}
	if res.CleanupErr != nil {
		t.Errorf("cleanup: %v", res.CleanupErr)
	}

	args, _ := os.ReadFile(filepath.Join(rec, "args"))
	for _, want := range []string{"--root=" + filepath.Join(s.work, "state"), "--platform=systrap", "--network=none", "--overlay2=none", "--ignore-cgroups", "--oci-seccomp", "--log=", " run ", "--bundle="} {
		if !strings.Contains(string(args), want) {
			t.Errorf("runsc was started with %q, which lacks %s", args, want)
		}
	}
	var cfg bundleConfig
	raw, err := os.ReadFile(filepath.Join(rec, "config.json"))
	if err != nil || json.Unmarshal(raw, &cfg) != nil {
		t.Fatalf("the bundle's configuration: %v", err)
	}
	if strings.Join(cfg.Process.Args, " ") != "true a" || cfg.Root.Path != r.tree.root || !cfg.Process.NoNewPrivileges {
		t.Errorf("configuration %+v", cfg)
	}
	if !contains(cfg.Process.Env, "PATH=/bin:/usr/bin") || !contains(cfg.Process.Env, "X=1") {
		t.Errorf("environment %v: want the Spec's and the option's", cfg.Process.Env)
	}
	if r.leaf.removed != 1 || r.leaf.killCount() == 0 || r.tree.mounted.unmounts != 1 {
		t.Errorf("leaf removed %d, killed %d, unmounted %d: want the command taken down", r.leaf.removed, r.leaf.killCount(), r.tree.mounted.unmounts)
	}
	if exists(filepath.Join(s.work, "b1")) {
		t.Error("the bundle was left behind")
	}
}

func contains(l []string, v string) bool {
	for _, e := range l {
		if e == v {
			return true
		}
	}
	return false
}

func TestExecExitZeroAndSignalDeathInsideTheSandbox(t *testing.T) {
	for _, tc := range []struct {
		body string
		want int
	}{{"exit 0", 0}, {"exit 137", 137}, {"exit 143", 143}} {
		r := newRig(t, scriptBodies{run: tc.body})
		res := execOK(t, r.start(r.spec()), "true")
		if res.Status != sandbox.StatusExited || res.ExitCode != tc.want {
			t.Errorf("%q: status %s code %d, want exited %d", tc.body, res.Status, res.ExitCode, tc.want)
		}
	}
}

func TestARunscFailureIsNeverTheCommandsExitCode(t *testing.T) {
	r := newRig(t, scriptBodies{noWitness: true, run: `echo '{"msg":"creating container: boom","level":"error"}' >> "$log"; echo oops >&2; exit 128`})
	res := execOK(t, r.start(r.spec()), "true")
	if res.Status != sandbox.StatusSetupFailed || res.ExitCode != 0 {
		t.Fatalf("status %s code %d, want setup-failed and no code", res.Status, res.ExitCode)
	}
	// runsc's own lines say what failed; the shared output stream, which may
	// hold what the workload wrote, stays out of a record when they do.
	if !strings.Contains(res.Error, "creating container: boom") || strings.Contains(res.Error, "oops") {
		t.Errorf("error %q: want runsc's message and none of the shared output", res.Error)
	}
}

// runsc ends with 128 or 2 and a clean error log when it fails before it can
// log (a flag it does not know, a log file it cannot open) or panics. Without
// the line that it writes on the one path that ends with the sandbox's status,
// the status is not the command's.
func TestAStatusWithoutRunscsWitnessIsNeverTheCommandsExitCode(t *testing.T) {
	for _, status := range []int{128, 2, 0} {
		r := newRig(t, scriptBodies{noWitness: true, run: fmt.Sprintf(`echo "flag provided but not defined: -overlay2" >&2; exit %d`, status)})
		res := execOK(t, r.start(r.spec()), "true")
		if res.Status != sandbox.StatusSetupFailed || res.ExitCode != 0 {
			t.Errorf("exit %d: status %s code %d, want setup-failed and no code", status, res.Status, res.ExitCode)
		}
		if !strings.Contains(res.Error, fmt.Sprintf("status %d", status)) || strings.Contains(res.Error, "flag provided") {
			t.Errorf("exit %d: error %q, want the status and none of the shared output", status, res.Error)
		}
	}
}

// runsc is given a debug log for itself alone, and error and debug logs that
// only root can read.
func TestRunscIsGivenItsLogsForRootAlone(t *testing.T) {
	rec := t.TempDir()
	r := newRig(t, scriptBodies{run: fmt.Sprintf(`echo "$@" > %[1]s/args; d=$(dirname "$log"); stat -c %%a "$d/config.json" "$log" "$dbg" > %[1]s/modes`, rec)})
	s := r.start(r.spec())
	if res := execOK(t, s, "true"); res.Status != sandbox.StatusExited {
		t.Fatalf("status %s: %s", res.Status, res.Error)
	}
	args, _ := os.ReadFile(filepath.Join(rec, "args"))
	for _, want := range []string{"--debug-log=", "/debug.log", "--debug-command=run"} {
		if !strings.Contains(string(args), want) {
			t.Errorf("runsc was started with %q, which lacks %s", args, want)
		}
	}
	modes, _ := os.ReadFile(filepath.Join(rec, "modes"))
	if got := strings.Fields(string(modes)); len(got) != 3 || got[0] != "600" || got[1] != "600" || got[2] != "600" {
		t.Errorf("modes of the configuration and of the logs: %q, want 600 for each: the configuration holds the environment", modes)
	}
}

// The configuration is root's alone with the mapping as without: it holds the
// environment, and the id every sandbox shares must not read another's.
func TestTheConfigurationIsRootsAloneUnderTheMapping(t *testing.T) {
	rec := t.TempDir()
	r := newRig(t, scriptBodies{run: fmt.Sprintf(`stat -c %%a "$(dirname "$log")/config.json" > %s/mode`, rec)})
	s := r.start(r.spec())
	execOK(t, s, "true")
	if m, _ := MappingOf(s); !m.Used {
		t.Fatal("the test needs the mapping")
	}
	mode, _ := os.ReadFile(filepath.Join(rec, "mode"))
	if strings.TrimSpace(string(mode)) != "600" {
		t.Errorf("mode %q, want 600", mode)
	}
}

// The enforcement block names the syscall profile only when runsc was started
// with it: a command that never got that far claims nothing.
func TestTheProfileIsNamedOnlyWhenRunscWasStarted(t *testing.T) {
	r := newRig(t, scriptBodies{})
	s := r.start(r.spec())
	if res := execOK(t, s, "true"); res.Enforcement.SyscallProfile != "default" {
		t.Errorf("a command that ran: profile %q, want default", res.Enforcement.SyscallProfile)
	}
	if res := execOK(t, s, "nope"); res.Status != sandbox.StatusExecFailed || res.Enforcement.SyscallProfile != "" {
		t.Errorf("a program that is not there: status %s, profile %q, want none", res.Status, res.Enforcement.SyscallProfile)
	}
	r.floor.err = errors.New("the state filesystem is under its free-space floor")
	if res := execOK(t, s, "true"); res.Status != sandbox.StatusSetupFailed || res.Enforcement.SyscallProfile != "" {
		t.Errorf("a set-up failure: status %s, profile %q, want none", res.Status, res.Enforcement.SyscallProfile)
	}
}

// The wall limit is the longest one command may run: the time the sandbox
// takes to set up is not the command's.
func TestSetUpTimeIsNotCountedAgainstTheWallLimit(t *testing.T) {
	r := newRig(t, scriptBodies{run: "exit 0"})
	r.tree.mountDelay = 400 * time.Millisecond
	spec := r.spec()
	spec.Limits.Wall = sandbox.AtMost(int64(250 * time.Millisecond))
	res := execOK(t, r.start(spec), "true")
	if res.Status != sandbox.StatusExited || res.ExitCode != 0 {
		t.Fatalf("status %s reason %s: a command of no length was killed for the time the mount took", res.Status, res.KillReason)
	}
}

// A limit or a context that fires just as runsc ends by itself must not turn
// the end into a kill: select chooses at random between two ready channels.
func TestACommandThatEndedOnItsOwnIsNotKilledByALateCause(t *testing.T) {
	waited := make(chan struct{})
	close(waited)
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(killCause(sandbox.KillWallTimeout))
	for i := 0; i < 200; i++ {
		if awaitEnd(ctx, waited, func() {}) {
			t.Fatalf("round %d: a command that had ended was killed", i)
		}
	}
	live := make(chan struct{})
	var ran bool
	if !awaitEnd(ctx, live, func() { ran = true; close(live) }) || !ran {
		t.Error("a command that is still running was not killed")
	}
}

// A command that exits with 128 (git does on every fatal error) is not a
// runsc failure: runsc reports its own failures in its log, and the log is
// clean here.
func TestStatus128WithACleanLogIsTheCommands(t *testing.T) {
	r := newRig(t, scriptBodies{run: "exit 128"})
	res := execOK(t, r.start(r.spec()), "true")
	if res.Status != sandbox.StatusExited || res.ExitCode != 128 {
		t.Fatalf("status %s code %d error %q, want exited 128", res.Status, res.ExitCode, res.Error)
	}
}

func TestARunscKilledByASignalIsSupervisorLost(t *testing.T) {
	r := newRig(t, scriptBodies{run: "kill -9 $$"})
	res := execOK(t, r.start(r.spec()), "true")
	if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillSupervisorLost || res.Signal != int(syscall.SIGKILL) {
		t.Fatalf("status %s reason %s signal %d", res.Status, res.KillReason, res.Signal)
	}
}

func TestAMemoryKillIsOOM(t *testing.T) {
	r := newRig(t, scriptBodies{run: "kill -9 $$"})
	one := int64(1)
	r.leaf.counters.OOMKills = &one
	res := execOK(t, r.start(r.spec()), "true")
	if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillOOM {
		t.Fatalf("status %s reason %s", res.Status, res.KillReason)
	}
	if res.Counters.OOMKills == nil || *res.Counters.OOMKills != 1 || res.Counters.Scope != sandbox.ScopeRuntimeAndWorkload {
		t.Errorf("counters %+v", res.Counters)
	}
}

func TestACommandThatIsNotThereNeverStartsRunsc(t *testing.T) {
	rec := t.TempDir()
	r := newRig(t, scriptBodies{run: fmt.Sprintf("touch %s/ran; exit 0", rec)})
	if err := os.WriteFile(filepath.Join(r.tree.root, "bin", "plain"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := r.start(r.spec())

	res := execOK(t, s, "nope")
	if res.Status != sandbox.StatusExecFailed || res.ExitCode != sandbox.ExitNotFound || res.Error == "" {
		t.Errorf("missing: status %s code %d error %q", res.Status, res.ExitCode, res.Error)
	}
	res = execOK(t, s, "plain")
	if res.Status != sandbox.StatusExecFailed || res.ExitCode != sandbox.ExitNotExecutable {
		t.Errorf("not executable: status %s code %d error %q", res.Status, res.ExitCode, res.Error)
	}
	res, err := s.Exec(context.Background(), []string{"true"}, sandbox.ExecOptions{Workdir: "/missing"})
	if err != nil || res.Status != sandbox.StatusExecFailed || res.ExitCode != sandbox.ExitNotFound {
		t.Errorf("missing directory: %v %+v", err, res)
	}
	if exists(filepath.Join(rec, "ran")) {
		t.Error("runsc was started for a command that cannot be found")
	}
	if r.tree.mounted.unmounts != 1 || r.leaf.removed != 3 {
		t.Errorf("the failed commands left things up: %d unmounts of the last, %d leaves removed", r.tree.mounted.unmounts, r.leaf.removed)
	}
}

func TestExecRefusesWhatItDoesNotAttempt(t *testing.T) {
	r := newRig(t, scriptBodies{})
	s := r.start(r.spec())
	for name, tc := range map[string]struct {
		argv []string
		opts sandbox.ExecOptions
		want error
	}{
		"empty":                 {nil, sandbox.ExecOptions{}, sandbox.ErrInvalid},
		"not utf-8":             {[]string{"true", "\xff"}, sandbox.ExecOptions{}, sandbox.ErrInvalid},
		"nul":                   {[]string{"tr\x00ue"}, sandbox.ExecOptions{}, sandbox.ErrInvalid},
		"bad environment":       {[]string{"true"}, sandbox.ExecOptions{Env: []string{"NOEQUALS"}}, sandbox.ErrInvalid},
		"relative workdir":      {[]string{"true"}, sandbox.ExecOptions{Workdir: "tmp"}, sandbox.ErrInvalid},
		"negative timeout":      {[]string{"true"}, sandbox.ExecOptions{Timeout: -time.Second}, sandbox.ErrUnsupported},
		"timeout past the wall": {[]string{"true"}, sandbox.ExecOptions{Timeout: 2 * time.Minute}, sandbox.ErrUnsupported},
	} {
		if _, err := s.Exec(context.Background(), tc.argv, tc.opts); !errors.Is(err, tc.want) {
			t.Errorf("%s: error %v, want %v", name, err, tc.want)
		}
	}
	if r.group.leaves != nil {
		t.Error("a refused command made a cgroup")
	}
}

// A command that cannot be ended by runsc is ended all the same: the loop
// finishes with the group and the process.
func TestCancellingEndsACommandWhoseKillFails(t *testing.T) {
	rec := t.TempDir()
	r := newRig(t, scriptBodies{
		run:  fmt.Sprintf("touch %s/running; exec sleep 1000", rec),
		kill: "echo 'no such container' >&2; exit 1",
	})
	s := r.start(r.spec())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var res sandbox.Result
	done := make(chan struct{})
	go func() {
		defer close(done)
		res, _ = s.Exec(ctx, []string{"true"}, sandbox.ExecOptions{})
	}()
	waitFor(t, "the command to run", func() bool { return exists(filepath.Join(rec, "running")) })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Exec did not return within 5 s of the cancellation")
	}
	if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillCancelled || res.Signal != int(syscall.SIGKILL) {
		t.Fatalf("status %s reason %s signal %d", res.Status, res.KillReason, res.Signal)
	}
	if r.leaf.killCount() < 2 {
		t.Errorf("the group was killed %d times: the loop and the teardown each kill it", r.leaf.killCount())
	}
}

func TestACancelledContextBeforeTheStartReturnsAtOnce(t *testing.T) {
	r := newRig(t, scriptBodies{run: "exec sleep 1000"})
	s := r.start(r.spec())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	within(t, 5*time.Second, "Exec", func() {
		res, err := s.Exec(ctx, []string{"true"}, sandbox.ExecOptions{})
		if err != nil || res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillCancelled {
			t.Errorf("result %+v, error %v", res, err)
		}
	})
}

func TestStopEndsARunningCommand(t *testing.T) {
	rec := t.TempDir()
	r := newRig(t, scriptBodies{run: fmt.Sprintf("touch %s/running; exec sleep 1000", rec), kill: "exit 1"})
	s := r.start(r.spec())
	var res sandbox.Result
	done := make(chan struct{})
	go func() {
		defer close(done)
		res, _ = s.Exec(context.Background(), []string{"true"}, sandbox.ExecOptions{})
	}()
	waitFor(t, "the command to run", func() bool { return exists(filepath.Join(rec, "running")) })
	if _, err := s.Exec(context.Background(), []string{"true"}, sandbox.ExecOptions{}); !errors.Is(err, sandbox.ErrBusy) {
		t.Errorf("a second command: %v, want ErrBusy", err)
	}
	if _, err := s.Snapshot(context.Background()); !errors.Is(err, sandbox.ErrBusy) {
		t.Errorf("a snapshot during a command: %v, want ErrBusy", err)
	}
	within(t, 5*time.Second, "Stop", func() {
		if err := s.Stop(context.Background()); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	<-done
	if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillStopped {
		t.Fatalf("status %s reason %s", res.Status, res.KillReason)
	}
	if _, err := s.Exec(context.Background(), []string{"true"}, sandbox.ExecOptions{}); !errors.Is(err, sandbox.ErrStopped) {
		t.Errorf("a command after Stop: %v, want ErrStopped", err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Errorf("a second Stop: %v", err)
	}
	if r.tree.closes != 1 || r.group.removed != 1 || r.floor.closed != 1 {
		t.Errorf("released %d trees, %d groups, %d guards: want one of each, once", r.tree.closes, r.group.removed, r.floor.closed)
	}
}

func TestTheWallLimitEndsACommand(t *testing.T) {
	r := newRig(t, scriptBodies{run: "exec sleep 1000"})
	spec := r.spec()
	spec.Limits.Wall = sandbox.AtMost(int64(300 * time.Millisecond))
	var res sandbox.Result
	within(t, 5*time.Second, "Exec", func() { res = execOK(t, r.start(spec), "true") })
	if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillWallTimeout {
		t.Fatalf("status %s reason %s", res.Status, res.KillReason)
	}
}

func TestATimeoutOptionShortensTheWall(t *testing.T) {
	r := newRig(t, scriptBodies{run: "exec sleep 1000"})
	s := r.start(r.spec())
	res, err := s.Exec(context.Background(), []string{"true"}, sandbox.ExecOptions{Timeout: 200 * time.Millisecond})
	if err != nil || res.KillReason != sandbox.KillWallTimeout {
		t.Fatalf("result %+v, error %v", res, err)
	}
}

func TestTheFloorEndsACommandAndRefusesOne(t *testing.T) {
	r := newRig(t, scriptBodies{run: "exec sleep 1000"})
	s := r.start(r.spec())
	go func() { time.Sleep(200 * time.Millisecond); close(r.floor.cross) }()
	var res sandbox.Result
	within(t, 5*time.Second, "Exec", func() { res = execOK(t, s, "true") })
	if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillDiskFloor {
		t.Fatalf("status %s reason %s", res.Status, res.KillReason)
	}

	rec := t.TempDir()
	r2 := newRig(t, scriptBodies{run: fmt.Sprintf("touch %s/ran", rec)})
	r2.floor.err = errors.New("the state filesystem is under its free-space floor")
	res = execOK(t, r2.start(r2.spec()), "true")
	if res.Status != sandbox.StatusSetupFailed || !strings.Contains(res.Error, "floor") || exists(filepath.Join(rec, "ran")) {
		t.Errorf("under the floor: status %s error %q", res.Status, res.Error)
	}
}

func TestTheFirstCauseWins(t *testing.T) {
	r := newRig(t, scriptBodies{run: "exec sleep 1000"})
	spec := r.spec()
	spec.Limits.Wall = sandbox.AtMost(int64(150 * time.Millisecond))
	s := r.start(spec)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, _ := s.Exec(ctx, []string{"true"}, sandbox.ExecOptions{})
	cancel()
	if res.KillReason != sandbox.KillWallTimeout {
		t.Errorf("reason %s, want the wall limit that fired first", res.KillReason)
	}
}

func TestAStopThatFailsIsRetriedFromWhereItStopped(t *testing.T) {
	r := newRig(t, scriptBodies{})
	r.tree.closeErr = []error{errors.New("the overlay is busy")}
	s := r.start(r.spec())
	execOK(t, s, "true")

	err := s.Stop(context.Background())
	if err == nil || !strings.Contains(err.Error(), "the overlay is busy") {
		t.Fatalf("first Stop: %v", err)
	}
	// Every step ran, whatever the one before it did.
	if r.group.removed != 1 || r.floor.closed != 1 {
		t.Errorf("after the failed Stop: %d groups removed, %d guards closed, want 1 and 1", r.group.removed, r.floor.closed)
	}
	if _, err := s.Exec(context.Background(), []string{"true"}, sandbox.ExecOptions{}); !errors.Is(err, sandbox.ErrStopped) {
		t.Errorf("a command after a failed Stop: %v, want ErrStopped", err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	if r.tree.closes != 2 || r.group.removed != 1 || r.floor.closed != 1 {
		t.Errorf("closes %d, groups removed %d, guards closed %d: want only the failed step repeated", r.tree.closes, r.group.removed, r.floor.closed)
	}
	if err := s.Stop(context.Background()); err != nil || r.tree.closes != 2 {
		t.Errorf("third Stop: %v, closes %d", err, r.tree.closes)
	}
}

func TestAGroupThatWillNotEmptyIsNotUnmountedFromUnderItsProcesses(t *testing.T) {
	r := newRig(t, scriptBodies{})
	r.leaf.killErr = errors.New("cgroup.kill did not empty the group")
	s := r.start(r.spec())
	res := execOK(t, s, "true")
	if res.CleanupErr == nil || !strings.Contains(res.CleanupErr.Error(), "did not empty") {
		t.Fatalf("cleanup error %v", res.CleanupErr)
	}
	if r.tree.mounted.unmounts != 0 || r.leaf.removed != 0 {
		t.Errorf("unmounted %d, removed %d: the root was taken from under a group that is not empty", r.tree.mounted.unmounts, r.leaf.removed)
	}
	if res.Status != sandbox.StatusExited {
		t.Errorf("status %s: the outcome stands whatever the cleanup says", res.Status)
	}

	r.leaf.killErr = nil
	if err := s.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if r.tree.mounted.unmounts != 1 || r.leaf.removed != 1 {
		t.Errorf("after Stop: unmounted %d, removed %d, want 1 and 1", r.tree.mounted.unmounts, r.leaf.removed)
	}
}

func TestALimitThatIsNotThePolicysStopsTheCommand(t *testing.T) {
	rec := t.TempDir()
	r := newRig(t, scriptBodies{run: fmt.Sprintf("touch %s/ran", rec)})
	s := r.start(r.spec())
	r.group.applied = &cgroupApplied
	res := execOK(t, s, "true")
	if res.Status != sandbox.StatusSetupFailed || !strings.Contains(res.Error, "memory.max") || exists(filepath.Join(rec, "ran")) {
		t.Fatalf("status %s error %q", res.Status, res.Error)
	}
}

func TestTheSentryAndTheGoferAreReadBackWhileTheyRun(t *testing.T) {
	r := newRig(t, scriptBodies{run: "sleep 0.4; exit 0"})
	r.leaf.procs = []int{101, 102, 103}
	r.sys.runtimeProcs = func(pids []int) []sandbox.RuntimeProcess {
		return []sandbox.RuntimeProcess{{Role: "gofer", UID: 65536, GID: 65536}, {Role: "sentry", UID: 65536, GID: 65536}}
	}
	res := execOK(t, r.start(r.spec()), "true")
	want := []sandbox.RuntimeProcess{{Role: "sentry", UID: 65536, GID: 65536}, {Role: "gofer", UID: 65536, GID: 65536}}
	if len(res.Enforcement.Runtime) != 2 || res.Enforcement.Runtime[0] != want[0] || res.Enforcement.Runtime[1] != want[1] {
		t.Errorf("runtime processes %+v, want %+v", res.Enforcement.Runtime, want)
	}
	if res.Enforcement.UIDMap != "" || res.Enforcement.GIDMap != "" {
		t.Errorf("uid map %q gid map %q: the mapping asked for is not a mapping read back", res.Enforcement.UIDMap, res.Enforcement.GIDMap)
	}
}

func TestAWriterThatFailsDoesNotStopTheCommand(t *testing.T) {
	r := newRig(t, scriptBodies{run: "echo one; echo two; exit 3"})
	s := r.start(r.spec())
	w := &failingWriter{}
	res, err := s.Exec(context.Background(), []string{"true"}, sandbox.ExecOptions{Stdout: w})
	if err != nil || res.Status != sandbox.StatusExited || res.ExitCode != 3 {
		t.Fatalf("result %+v, error %v", res, err)
	}
	if w.calls != 1 {
		t.Errorf("the writer was called %d times after it failed", w.calls)
	}
}

type failingWriter struct {
	mu    sync.Mutex
	calls int
}

func (f *failingWriter) Write([]byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return 0, errors.New("the reader went away")
}
