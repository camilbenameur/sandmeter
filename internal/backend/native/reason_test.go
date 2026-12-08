//go:build linux

package native

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/sandbox/sandboxtest"
)

// A set-up refusal that a program can act on starts with its reason, and the
// error under the reason is still reachable with errors.Is.
func TestASetupFailureWithAReasonSaysIt(t *testing.T) {
	cause := errors.New("the state filesystem is under its free-space floor")
	r := &runner{setupErr: &setupError{Reason: ReasonDiskFloor, Err: fmt.Errorf("the command is not started: %w", cause)}}
	res := r.conclude()
	if res.Status != sandbox.StatusSetupFailed || !strings.HasPrefix(res.Error, "disk-floor: ") {
		t.Errorf("result %s error %q, want a set-up failure whose error starts with \"disk-floor: \"", res.Status, res.Error)
	}
	if !errors.Is(r.setupErr, cause) {
		t.Error("the error under the reason is lost")
	}
	if ReasonDiskFloor != string(sandbox.KillDiskFloor) {
		t.Errorf("the reason %q is not the name of the kill reason %q", ReasonDiskFloor, sandbox.KillDiskFloor)
	}
	// Without a reason, the error text is the whole answer.
	r = &runner{setupErr: errors.New("create the cgroup of the command: no")}
	if got := r.conclude(); got.Error != "create the cgroup of the command: no" {
		t.Errorf("error %q", got.Error)
	}
}

// A command whose floor check fails is refused before anything is built,
// with the reason.
func TestTheFloorRefusalCarriesItsReason(t *testing.T) {
	dir := t.TempDir()
	f := &floorGuard{dir: dir, minBytes: 1 << 60, minInodes: 1, statfs: unix.Statfs}
	s := &session{spec: sandboxtest.NewSpec(t), floor: f}
	r := &runner{s: s}
	err := r.build()
	var se *setupError
	if !errors.As(err, &se) || se.Reason != ReasonDiskFloor || !errors.Is(err, errBelowFloor) {
		t.Fatalf("build: %v, want a disk-floor refusal that wraps errBelowFloor", err)
	}
}
