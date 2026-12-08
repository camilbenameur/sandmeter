//go:build integration && linux

package native_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/backend/native"
	"github.com/camilbenameur/sandmeter/internal/hostprobe"
	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// These tests were written to run on the root job of the CI and were not run
// where they were written.

// initGrace is the time the init gives a command between SIGTERM and SIGKILL
// when it is stopped.
const initGrace = 2 * time.Second

// TestHowACommandIsEnded stops commands in each of the three ways the caller
// can, with a command that dies of SIGTERM and with commands that ignore it.
// The time the command ran is measured by the backend from the order to the
// end, so that the bounds are on the sandbox's own work and not on how long
// the host took to build a root file system.
//
// A command that ignores SIGTERM lives until the init's SIGKILL, one grace
// after the stop. If the init's escalation did not work, the supervisor's own
// kill of the whole group would end it one second later: the upper bound is
// under that, so that a broken init is not hidden by the supervisor.
func TestHowACommandIsEnded(t *testing.T) {
	r := newRig(t)
	type kind struct {
		name     string
		mode     string
		stubborn bool
	}
	for _, k := range []kind{
		{"a command that dies of SIGTERM", "ready-sleep", false},
		{"a command that ignores SIGTERM", "ready-ignore-term", true},
		{"a command and a child that ignore SIGTERM", "ready-ignore-term-tree", true},
	} {
		for _, how := range []struct {
			name   string
			reason sandbox.KillReason
		}{
			{"stop", sandbox.KillStopped},
			{"wall", sandbox.KillWallTimeout},
			{"cancel", sandbox.KillCancelled},
		} {
			t.Run(k.name+" by "+how.name, func(t *testing.T) {
				sb := r.start(nil)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				opts := sandbox.ExecOptions{}
				var clock time.Duration // when the stop is asked for, after the order
				if how.name == "wall" {
					opts.Timeout = time.Second
					clock = time.Second
				}
				cmd := startCmd(ctx, sb, opts, helperName, k.mode)
				cmd.waitReady(t)

				var stopTook chan time.Duration
				switch how.name {
				case "stop":
					stopTook = make(chan time.Duration, 1)
					go func() {
						begin := time.Now()
						if err := sb.Stop(context.Background()); err != nil {
							t.Errorf("Stop: %v", err)
						}
						stopTook <- time.Since(begin)
					}()
				case "cancel":
					cancel()
				}
				res := cmd.wait(t, time.Minute)
				if res.Status != sandbox.StatusKilled || res.KillReason != how.reason {
					t.Fatalf("result %s reason %q signal %d error %q, want killed for %q", res.Status, res.KillReason, res.Signal, res.Error, how.reason)
				}
				if n := processesLeft(); n != 0 {
					t.Errorf("%d processes are left after the command was ended", n)
				}

				lo, hi := clock, clock+time.Second
				if k.stubborn {
					lo, hi = clock+initGrace-100*time.Millisecond, clock+initGrace+900*time.Millisecond
				}
				if res.Duration < lo || res.Duration > hi {
					t.Errorf("the command ran for %v, want between %v and %v", res.Duration, lo, hi)
				}
				if stopTook != nil {
					if d := <-stopTook; d > initGrace+2*time.Second {
						t.Errorf("Stop took %v, more than the grace of %v and two seconds", d, initGrace)
					}
				}
			})
		}
	}
}

// TestTheFileSystemIsBuiltAsDescribed reads what the init built: the masks,
// the read-only paths of /proc, the options of the root and the devices.
func TestTheFileSystemIsBuiltAsDescribed(t *testing.T) {
	r := newRig(t)
	sb := r.start(nil)
	res, out := helper(t, sb, sandbox.ExecOptions{}, "mounts")
	wantExited(t, res, 0)
	var m mountReport
	if err := json.Unmarshal([]byte(out.out.String()), &m); err != nil {
		t.Fatalf("the report of the helper is not JSON: %v\nstdout: %q\nstderr: %q", err, out.out.String(), out.err.String())
	}

	// What is masked reads as nothing. An unmasked /proc/kcore answers EPERM
	// to a process without CAP_SYS_RAWIO in the initial namespace, and an
	// unmasked /sys/firmware lists what the host has: neither is "empty".
	for name, got := range map[string]string{"/proc/kcore": m.Kcore, "/proc/sysrq-trigger": m.Sysrq, "/sys/firmware": m.Firmware} {
		if got != "empty" && got != "absent" {
			t.Errorf("%s reads %q inside, want a mask that shows nothing", name, got)
		}
	}

	// The kernel setting cannot be written back, and it still reads 0.
	if m.WriteBack == "ok" || !slices.Contains([]string{"EROFS", "EACCES", "EPERM"}, m.WriteBack) {
		t.Errorf("writing /proc/sys/user/max_user_namespaces answered %q, want a refusal", m.WriteBack)
	}
	if m.NsLimit != "0" {
		t.Errorf("max_user_namespaces reads %q inside after the attempt, want 0", m.NsLimit)
	}

	has := func(opts []string, want ...string) bool {
		for _, w := range want {
			if !slices.Contains(opts, w) {
				return false
			}
		}
		return true
	}
	root := m.Mounts["/"]
	if !root.Mounted || !has(root.Opts, "ro", "nosuid", "nodev") {
		t.Errorf("the root is mounted %v with options %v, want ro,nosuid,nodev", root.Mounted, root.Opts)
	}
	for _, p := range []string{"/proc/sys", "/proc/fs", "/proc/irq", "/proc/bus"} {
		f := m.Mounts[p]
		if f.Exists && (!f.Mounted || !has(f.Opts, "ro")) {
			t.Errorf("%s exists and is mounted %v with options %v, want a read-only mount", p, f.Mounted, f.Opts)
		}
	}
	for p, want := range map[string][]string{"/proc": {"nosuid", "nodev", "noexec"}, "/sys": {"ro", "nosuid", "nodev", "noexec"}, "/dev": {"nosuid", "noexec"}} {
		if f := m.Mounts[p]; !f.Mounted || !has(f.Opts, want...) {
			t.Errorf("%s is mounted %v with options %v, want %v", p, f.Mounted, f.Opts, want)
		}
	}
	// Under a read-only root, these two stay writable.
	for _, p := range []string{"/tmp", "/workspace"} {
		if f := m.Mounts[p]; !f.Mounted || has(f.Opts, "ro") {
			t.Errorf("%s is mounted %v with options %v, want a writable mount under the read-only root", p, f.Mounted, f.Opts)
		}
	}

	// The device nodes are the six of the container runtimes, by number.
	want := map[string][2]uint32{"null": {1, 3}, "zero": {1, 5}, "full": {1, 7}, "random": {1, 8}, "urandom": {1, 9}, "tty": {5, 0}}
	for name, nums := range want {
		d, ok := m.Devs[name]
		if !ok || !d.Char || d.Major != nums[0] || d.Minor != nums[1] {
			t.Errorf("/dev/%s is %+v (found %v), want character device %d:%d", name, d, ok, nums[0], nums[1])
		}
	}
	for name, target := range map[string]string{"ptmx": "pts/ptmx", "fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"} {
		if m.Links[name] != target {
			t.Errorf("/dev/%s points to %q, want %q", name, m.Links[name], target)
		}
	}
}

// A user namespace trial that is cancelled while it runs answers "unknown",
// and leaves no child behind.
func TestTheUsernsTrialCancelled(t *testing.T) {
	testhost.Require(t, testhost.Root)
	testhost.AssertClean(t)
	trial := native.Trials(layout.DefaultIDBase)[hostprobe.CheckUsernsLimit]
	if trial == nil {
		t.Fatal("the backend supplies no trial for the user namespace limit")
	}
	// Cancelled before it starts, and cancelled a moment after: either way
	// the child is gone when the trial returns.
	for _, wait := range []time.Duration{0, time.Millisecond, 5 * time.Millisecond} {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		got := trial(ctx)
		cancel()
		if got.Outcome == hostprobe.No {
			t.Errorf("a trial cancelled after %v answered no: %s", wait, got.Detail)
		}
	}
}
