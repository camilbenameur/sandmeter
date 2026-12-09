//go:build linux

package gvisor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/sandbox/sandboxtest"
	"github.com/camilbenameur/sandmeter/policy"
)

// A command that runs longer than the window of the release is still taken
// down with the whole window: the window starts with the teardown, not with
// the command. With a window made at the start of the command, every step
// below was given a context that had already ended.
func TestTheReleaseWindowStartsWithTheTeardownAndNotWithTheCommand(t *testing.T) {
	rec := t.TempDir()
	r := newRig(t, scriptBodies{
		run: "sleep 1",
		del: fmt.Sprintf("touch %s/deleted", rec),
	})
	r.sys.releaseWindow = 400 * time.Millisecond
	s := r.start(r.spec())

	res := execOK(t, s, "true")
	if res.Status != sandbox.StatusExited || res.CleanupErr != nil {
		t.Fatalf("status %s, cleanup %v, want exited and a clean teardown", res.Status, res.CleanupErr)
	}
	if !exists(filepath.Join(rec, "deleted")) {
		t.Error("runsc delete was not run: its context had ended before the teardown began")
	}
	if r.leaf.killCtxErr != nil || r.leaf.removeCtxErr != nil || r.tree.mounted.ctxErr != nil {
		t.Errorf("the group was killed with %v, removed with %v and the root unmounted with %v: each context was spent before it was used", r.leaf.killCtxErr, r.leaf.removeCtxErr, r.tree.mounted.ctxErr)
	}
	// Nothing was left for the next command.
	if len(s.leftLeaves) != 0 || len(s.leftMounts) != 0 {
		t.Errorf("left behind: %d groups, %d mounts", len(s.leftLeaves), len(s.leftMounts))
	}
}

// leavesOf makes the rig give a new group to each command, and returns them.
func leavesOf(r *rig, n int) []*fakeLeaf {
	out := make([]*fakeLeaf, n)
	for i := range out {
		out[i] = &fakeLeaf{}
	}
	i := 0
	r.group.next = func() *fakeLeaf {
		l := out[min(i, n-1)]
		i++
		return l
	}
	return out
}

// A group that could not be removed after one command is removed before the
// next command starts, and the next command runs.
func TestAGroupLeftByACommandIsReleasedBeforeTheNextOne(t *testing.T) {
	r := newRig(t, scriptBodies{})
	l := leavesOf(r, 2)
	l[0].removeErrs = []error{errors.New("device busy")}
	s := r.start(r.spec())

	first := execOK(t, s, "true")
	if first.CleanupErr == nil || len(s.leftLeaves) != 1 {
		t.Fatalf("first command: cleanup %v, %d groups left, want the failure and one group", first.CleanupErr, len(s.leftLeaves))
	}
	second := execOK(t, s, "true")
	if second.Status != sandbox.StatusExited || second.CleanupErr != nil {
		t.Fatalf("second command: status %s error %q cleanup %v", second.Status, second.Error, second.CleanupErr)
	}
	if l[0].removed != 1 || l[1].removed != 1 || len(s.leftLeaves) != 0 || len(s.leftMounts) != 0 {
		t.Errorf("groups removed %d and %d, left %d groups and %d mounts: want both removed and nothing left", l[0].removed, l[1].removed, len(s.leftLeaves), len(s.leftMounts))
	}
}

// What cannot be released is neither forgotten nor stacked under another
// command: the command is refused with the reason and no new group is made.
func TestACommandIsRefusedWhileAnEarlierOneCannotBeTakenDown(t *testing.T) {
	rec := t.TempDir()
	r := newRig(t, scriptBodies{run: fmt.Sprintf("touch %s/ran", rec)})
	l := leavesOf(r, 3)
	busy := errors.New("device busy")
	l[0].removeErrs = []error{busy, busy, busy}
	s := r.start(r.spec())

	if first := execOK(t, s, "true"); first.CleanupErr == nil {
		t.Fatal("the first command's teardown should have failed")
	}
	if err := os.Remove(filepath.Join(rec, "ran")); err != nil {
		t.Fatal(err)
	}
	second := execOK(t, s, "true")
	if second.Status != sandbox.StatusSetupFailed || !strings.Contains(second.Error, "earlier command") {
		t.Fatalf("second command: status %s error %q, want a set-up failure that names the earlier command", second.Status, second.Error)
	}
	if exists(filepath.Join(rec, "ran")) || len(r.group.leaves) != 1 {
		t.Errorf("runsc ran %v, %d groups made: the refused command must start nothing", exists(filepath.Join(rec, "ran")), len(r.group.leaves))
	}
	if len(s.leftLeaves) != 1 {
		t.Errorf("%d groups are held, want the first one still", len(s.leftLeaves))
	}
	// Stop releases it once the cause is gone.
	l[0].mu.Lock()
	l[0].removeErrs = nil
	l[0].mu.Unlock()
	if err := s.Stop(t.Context()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if l[0].removed != 1 {
		t.Errorf("the held group was removed %d times, want once", l[0].removed)
	}
}

// What a second teardown leaves is added to what a first one left.
func TestWhatTeardownsLeaveIsKeptAndNeverReplaced(t *testing.T) {
	s := &session{}
	l1, l2 := &fakeLeaf{}, &fakeLeaf{}
	m1, m2 := &fakeMounted{}, &fakeMounted{}
	s.leave(l1, m1)
	s.leave(l2, m2)
	if len(s.leftLeaves) != 2 || len(s.leftMounts) != 2 {
		t.Fatalf("%d groups and %d mounts kept, want 2 and 2", len(s.leftLeaves), len(s.leftMounts))
	}
	s.releaseLeft(t.Context(), func(what string, err error) { t.Errorf("%s: %v", what, err) })
	if l1.removed != 1 || l2.removed != 1 || m1.unmounts != 1 || m2.unmounts != 1 || len(s.leftLeaves) != 0 || len(s.leftMounts) != 0 {
		t.Errorf("groups removed %d and %d, mounts released %d and %d", l1.removed, l2.removed, m1.unmounts, m2.unmounts)
	}
}

// A set-up failure is read by whoever drives the command. It does not carry
// the host paths of the session, and it does not carry the shared output of
// runsc and the workload, which the workload can write.
func TestASetupFailureNamesNoHostPathAndCarriesNoWorkloadText(t *testing.T) {
	r := newRig(t, scriptBodies{noWitness: true, run: `echo "{\"msg\":\"cannot open $(dirname "$log")/rootfs: boom\",\"level\":\"error\"}" >> "$log"; echo "SECRET-WORKLOAD-TEXT" >&2; exit 128`})
	spec := r.spec()
	s := r.start(spec)
	res := execOK(t, s, "true")
	if res.Status != sandbox.StatusSetupFailed {
		t.Fatalf("status %s, want a set-up failure", res.Status)
	}
	if !strings.Contains(res.Error, "cannot open <session>/gv/b1/rootfs: boom") {
		t.Errorf("error %q: want runsc's message with the session directory named for what it is", res.Error)
	}
	for _, leak := range []string{spec.Dir, s.work, "SECRET-WORKLOAD-TEXT"} {
		if strings.Contains(res.Error, leak) {
			t.Errorf("error %q holds %q", res.Error, leak)
		}
	}

	// Without runsc's own line, the shared output is not the message either.
	r = newRig(t, scriptBodies{noWitness: true, run: `echo "SECRET-WORKLOAD-TEXT" >&2; exit 128`})
	res = execOK(t, r.start(r.spec()), "true")
	if res.Status != sandbox.StatusSetupFailed || strings.Contains(res.Error, "SECRET-WORKLOAD-TEXT") {
		t.Errorf("status %s, error %q: the shared output must stay in the service's log", res.Status, res.Error)
	}
}

func TestRedactorReplacesTheLongestDirectoryFirst(t *testing.T) {
	redact := redactor("/state/s1/root", "/state/s1", "/state")
	got := redact("open /state/s1/root/etc: no; stat /state/s1/gv/b1; ls /state/other")
	want := "open <root>/etc: no; stat <session>/gv/b1; ls <state>/other"
	if got != want {
		t.Errorf("redact = %q, want %q", got, want)
	}
	if got := redactor("", "", "")("x /y"); got != "x /y" {
		t.Errorf("with no directories: %q", got)
	}
}

// The session group carries a host guard on the task count, which is not the
// policy's limit: the Spec's own stays "none" and is still refused when set.
func TestTheSessionGroupCarriesAHostGuardOnTasks(t *testing.T) {
	r := newRig(t, scriptBodies{})
	s := r.start(r.spec())
	if n, limited := r.group.limits.PIDs.Get(); !limited || n != hostTaskGuard {
		t.Errorf("the group was made with tasks %v (limited %v), want the host guard %d", n, limited, hostTaskGuard)
	}
	if _, limited := s.spec.Limits.PIDs.Get(); limited {
		t.Error("the Spec's task limit was changed: the guard is not the policy's limit")
	}
	res := execOK(t, s, "true")
	if res.Status != sandbox.StatusExited || res.Enforcement.PIDsMax != fmt.Sprint(hostTaskGuard) {
		t.Errorf("status %s, pids.max recorded %q, want the guard that was read back", res.Status, res.Enforcement.PIDsMax)
	}
	c := r.b.Capabilities(sandboxtest.PassingReport())
	if got := c.Control(policy.ControlPIDs); got.Enforced || !strings.Contains(got.Reason, "host guard") || !strings.Contains(got.Reason, "not the policy's limit") {
		t.Errorf("pids capability %+v: want it withdrawn, with the guard named as the host's", got)
	}
}
