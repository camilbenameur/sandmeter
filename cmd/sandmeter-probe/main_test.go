package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// The tests here need the built binary. Those of the probe's code are with
// it, in internal/escape/probe.

// build compiles the probe the way the harness needs it: without cgo, so
// that the one file runs in any image.
func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "sandmeter-probe")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Env = append(cmd.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build CGO_ENABLED=0: %v\n%s", err, out)
	}
	return bin
}

// TestBuildsStatic checks that sandmeter-probe builds with CGO_ENABLED=0, as
// required to copy a single static binary into a sandbox.
func TestBuildsStatic(t *testing.T) {
	bin := build(t)
	out, err := exec.Command("file", bin).Output()
	if err != nil {
		t.Skip("no `file` binary to check static linkage")
	}
	if strings.Contains(string(out), "dynamically linked") {
		t.Errorf("sandmeter-probe is dynamically linked: %s", out)
	}
}

func TestVersionPrintsTheBuildString(t *testing.T) {
	out, err := exec.Command(build(t), "version").Output()
	if err != nil {
		t.Fatalf("sandmeter-probe version: %v", err)
	}
	// The harness compares this string with the one of its own build: a
	// probe from the same checkout must print the same.
	if got, want := strings.TrimSuffix(string(out), "\n"), escape.ProbeBuild(); got != want {
		t.Errorf("version printed %q, the harness of this checkout expects %q", got, want)
	}
}

// checkLine is one line of the syscalls verb: a name and one of three
// states, a refusal with the name of its error.
var checkLine = regexp.MustCompile(`^[a-z0-9-]+ (worked( .*)?|refused [A-Z][A-Z0-9]+( .*)?|untestable( .*)?)$`)

// syscalls runs the batch once, bounded, and returns its lines.
func syscalls(t *testing.T, bin string, limit time.Duration) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	run := exec.CommandContext(ctx, bin, "syscalls")
	run.WaitDelay = 5 * time.Second
	out, err := run.Output()
	if ctx.Err() != nil {
		t.Fatalf("sandmeter-probe syscalls was still running after %s and was killed. Its output until then:\n%s", limit, out)
	}
	if err != nil {
		t.Fatalf("sandmeter-probe syscalls: %v\n%s", err, out)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
}

func TestSyscallsPrintsNineThreeStateLines(t *testing.T) {
	bin := build(t)
	lines := syscalls(t, bin, 60*time.Second)
	if len(lines) != 9 {
		t.Fatalf("%d lines, want nine:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	for _, line := range lines {
		if !checkLine.MatchString(line) {
			t.Errorf("not a three-state line: %q", line)
		}
		// As a plain user every check can be made: one that could not is a
		// defect of the probe, not a fact about this machine.
		// A check that was merely late on a busy machine is not that.
		if strings.Contains(line, " untestable") {
			if lateCheck(line) && !strings.HasPrefix(line, "ptrace-traceme ") {
				t.Logf("a check was late on a busy machine: %q", line)
				continue
			}
			t.Errorf("a check could not be made on this machine: %q", line)
		}
	}
	// The probe's answer must agree with the host's own: if the shell's
	// unshare can make a user namespace, so must the check.
	if exec.Command("unshare", "-U", "true").Run() == nil {
		if !strings.Contains(strings.Join(lines, "\n"), "\nunshare-newuser worked") {
			t.Errorf("unshare-newuser did not work on a host that allows it:\n%s", strings.Join(lines, "\n"))
		}
	}
}

// stressEnv asks for the long version of TestSyscallsNeverHangs: two
// thousand runs within two minutes, which is what the job that runs the
// escape suite is for. Without it the test makes as many runs as fit in half
// a minute.
const stressEnv = "SANDMETER_PROBE_STRESS"

// lateCheck says whether a line is a check that did not finish in its own
// deadline or whose output came late: what a machine that is too busy does
// to a check, and not a statement about the check. The ptrace check is
// excepted by the caller: a child stopped for good looks exactly like it.
func lateCheck(line string) bool {
	return strings.Contains(line, " untestable timeout") || strings.Contains(line, "output was not read in time")
}

// TestSyscallsNeverHangs guards the check that used to stop for good now and
// then: a child that made itself a tracee and then ran Go code was stopped
// by the first signal the runtime sent it, about once in 150 runs, and its
// parent read its output for ever. Two thousand runs passed 13 such stops
// before the fix. The deterministic guards are in internal/escape/probe
// (the check makes a real tracee on one locked thread, and a killing filter
// is a refusal); this test is the statistical second line.
//
// It fails on a run that hangs, prints fewer than nine lines or has a check
// that could not be made. It only logs a check, other than the ptrace one,
// that was late on a busy machine.
func TestSyscallsNeverHangs(t *testing.T) {
	runs, limit, floor := 2000, 30*time.Second, 100
	if os.Getenv(stressEnv) != "" {
		limit, floor = 120*time.Second, 500
	}
	if testing.Short() {
		runs, limit, floor = 100, 15*time.Second, 50
	}
	bin := build(t)
	// A run takes a fraction of a second. One that takes this long is
	// stuck, whatever the load of the machine.
	const hung = 60 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()

	workers := max(2, runtime.NumCPU())
	jobs := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failures, late []string
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range jobs {
				// The run is not tied to the batch bound: a run that was
				// cut by it would look like a hang.
				runCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), hung)
				run := exec.CommandContext(runCtx, bin, "syscalls")
				run.WaitDelay = 5 * time.Second
				out, err := run.Output()
				stop()
				lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
				bad := err != nil || len(lines) != 9
				var warn []string
				for _, line := range lines {
					switch {
					case lateCheck(line) && !strings.HasPrefix(line, "ptrace-traceme "):
						warn = append(warn, line)
					case strings.Contains(line, " untestable"):
						bad = true
					}
				}
				mu.Lock()
				late = append(late, warn...)
				if bad {
					failures = append(failures, strings.TrimSpace(string(out))+"\n"+errText(err))
				}
				mu.Unlock()
			}
		}()
	}
	done := 0
feed:
	for ; done < runs; done++ {
		select {
		case jobs <- done:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	// A hang shows as a failed run, above. The batch ends at its bound with
	// what it has; too few runs mean a machine too busy to say anything.
	if done < floor {
		t.Errorf("only %d of %d runs were started within %s, fewer than %d: the machine is far slower than expected", done, runs, limit, floor)
	}
	if len(late) > 0 {
		t.Logf("%d checks were late on a busy machine in %d runs, the first: %s", len(late), done, late[0])
	}
	if len(failures) > 0 {
		t.Errorf("%d of %d runs did not print nine results, the first:\n%s", len(failures), done, failures[0])
	}
	// Nothing the runs started may be left: neither a probe nor a child it
	// started. The probe's children are re-executions of the same file.
	if left := running(t, bin); len(left) > 0 {
		t.Errorf("processes of the probe are still running after the runs ended: pids %v", left)
	}
}

func errText(err error) string {
	if err == nil {
		return "exit status 0"
	}
	return err.Error()
}

// running lists the processes that execute the file at path.
func running(t *testing.T, path string) []string {
	t.Helper()
	var pids []string
	// A process that was just killed stays listed until it is reaped.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		pids = pids[:0]
		entries, err := os.ReadDir("/proc")
		if err != nil {
			t.Skipf("no /proc to look for leftover processes in: %v", err)
		}
		for _, e := range entries {
			if exe, err := os.Readlink(filepath.Join("/proc", e.Name(), "exe")); err == nil && strings.TrimSuffix(exe, " (deleted)") == path {
				pids = append(pids, e.Name())
			}
		}
		if len(pids) == 0 || time.Now().After(deadline) {
			return pids
		}
	}
}
