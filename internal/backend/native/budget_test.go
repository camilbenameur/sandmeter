//go:build linux

package native

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/sandbox/sandboxtest"
)

// A process that is not in a mount namespace of its own, or cannot tell, is
// refused before anything is made: no cgroup, no layers, and the error names
// the remedy. The check comes after the Spec is validated and before the
// cgroup parent is opened.
func TestStartRefusesAProcessInTheHostsMountNamespace(t *testing.T) {
	for _, tc := range []struct {
		name string
		ns   func() (bool, error)
	}{
		{"shared with the host", func() (bool, error) { return false, nil }},
		{"cannot tell", func() (bool, error) { return false, errors.New("no /proc") }},
		{"no check at all", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := NewBackend(Config{CgroupParent: "/nonexistent/cgroup/parent"})
			if err != nil {
				t.Fatal(err)
			}
			b.(*nativeBackend).privateNS = tc.ns
			spec := sandboxtest.NewSpec(t)
			_, err = b.Start(context.Background(), spec)
			if !errors.Is(err, errNotPrivate) {
				t.Fatalf("Start: %v, want errNotPrivate (and not the error of the cgroup parent, which comes later)", err)
			}
			if !strings.Contains(err.Error(), "EnterPrivateMountNS") {
				t.Errorf("the error %q does not name state.EnterPrivateMountNS", err)
			}
			if entries, _ := os.ReadDir(spec.Dir); len(entries) != 0 {
				t.Errorf("the session directory holds %d entries after a refusal", len(entries))
			}
		})
	}
	// The check is the real one by default.
	b, _ := NewBackend(Config{CgroupParent: "/sys/fs/cgroup/sandmeter"})
	if b.(*nativeBackend).privateNS == nil {
		t.Error("NewBackend sets no check of the mount namespace")
	}
}

// The budget is a bound on the commands that run together, which is what the
// inotify shares assume.
func TestTheBudgetBoundsTheCommandsRunningTogether(t *testing.T) {
	b, _ := NewBackend(Config{CgroupParent: "/sys/fs/cgroup/sandmeter", SandboxBudget: 2})
	nb := b.(*nativeBackend)
	r1, err := nb.admit()
	if err != nil {
		t.Fatal(err)
	}
	r2, err := nb.admit()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nb.admit(); !errors.Is(err, sandbox.ErrBusy) || !strings.Contains(err.Error(), "budget is 2") {
		t.Fatalf("a third command: %v, want ErrBusy that names the budget", err)
	}
	r1()
	r1() // giving a place back twice gives back one
	r3, err := nb.admit()
	if err != nil {
		t.Fatalf("after a command ended: %v", err)
	}
	if _, err := nb.admit(); !errors.Is(err, sandbox.ErrBusy) {
		t.Errorf("a place was given back twice: %v", err)
	}
	r2()
	r3()
	if nb.running != 0 {
		t.Errorf("%d commands counted after all ended", nb.running)
	}
}

// Exec asks for a place before it builds anything, and refuses without
// leaving the session busy.
func TestExecOverTheBudgetIsRefusedAndLeavesTheSessionFree(t *testing.T) {
	b, _ := NewBackend(Config{CgroupParent: "/sys/fs/cgroup/sandmeter", SandboxBudget: 1})
	nb := b.(*nativeBackend)
	hold, err := nb.admit()
	if err != nil {
		t.Fatal(err)
	}
	defer hold()
	f := newFakeSession(t)
	f.backend = nb
	_, err = f.Exec(context.Background(), []string{"true"}, sandbox.ExecOptions{})
	if !errors.Is(err, sandbox.ErrBusy) {
		t.Fatalf("Exec over the budget: %v, want ErrBusy", err)
	}
	rc, err := f.beginRun()
	if err != nil {
		t.Fatalf("the session stayed busy after the refusal: %v", err)
	}
	f.endRun(rc)
}

// The devpts instance of a sandbox is bounded: the pseudo-terminals of all
// the instances come from one pool of the host.
func TestDevptsHasABound(t *testing.T) {
	if !strings.Contains(devptsOptions, "max=") || !strings.Contains(devptsOptions, "newinstance") {
		t.Errorf("devpts options %q: want newinstance and a max", devptsOptions)
	}
}
