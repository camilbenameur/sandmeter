//go:build integration && linux

package native_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/policy"
)

// These tests were written to run on the root job of the CI and were not run
// where they were written.

// Where kernel.core_pattern pipes crashes to a program, the profile off is
// refused: a command could lower its core limit to 0 and crash on purpose,
// which starts the host's handler as root of the host. The other profiles are
// not, and neither is the profile off where the pattern names a file. The
// pattern is shown to the backend over the test's own mount namespace; the
// setting of the host is not changed.
func TestTheProfileOffIsRefusedWhereCrashesArePiped(t *testing.T) {
	r := newRig(t)
	off := func(s *sandbox.Spec) { s.SyscallProfile = policy.ProfileOff }

	overProc(t, corePatternFile, "|/bin/false %P %s")
	before := len(sandboxGroups())
	spec := r.spec(off)
	_, err := r.backend.Start(context.Background(), spec)
	if !errors.Is(err, sandbox.ErrUnsupported) || !strings.Contains(err.Error(), "kernel.core_pattern") {
		t.Fatalf("Start of the profile off over a piped core pattern: %v, want ErrUnsupported that names kernel.core_pattern", err)
	}
	if entries, _ := os.ReadDir(spec.Dir); len(entries) != 0 {
		t.Errorf("%d entries in the session directory after the refusal", len(entries))
	}
	if after := len(sandboxGroups()); after != before {
		t.Errorf("%d cgroups before and %d after a refused Start", before, after)
	}

	// The profiles with a filter are accepted on the same host, and their
	// commands run: the filter refuses the call that would lower the limit.
	for _, profile := range []string{policy.ProfileDefault, policy.ProfileCompat} {
		sb := r.start(func(s *sandbox.Spec) { s.SyscallProfile = profile })
		res, _ := helper(t, sb, sandbox.ExecOptions{}, "exit", "0")
		wantExited(t, res, 0)
	}

	// The same profile over a pattern that names a file.
	overProc(t, corePatternFile, "core")
	sb := r.start(off)
	res, _ := helper(t, sb, sandbox.ExecOptions{}, "exit", "0")
	wantExited(t, res, 0)
}

// A host whose inotify limit is the stock one is refused when the session is
// started, with the value to set, and not by the first command. The limit is
// shown to the backend as in the test above.
func TestAHostWithTheStockInotifyLimitIsRefusedAtStart(t *testing.T) {
	r := newRig(t)
	overProc(t, "/proc/sys/user/max_inotify_instances", "128")
	before := len(sandboxGroups())
	spec := r.spec(nil)
	_, err := r.backend.Start(context.Background(), spec)
	if !errors.Is(err, sandbox.ErrUnsupported) {
		t.Fatalf("Start: %v, want ErrUnsupported", err)
	}
	for _, want := range []string{"fs.inotify.max_user_instances", "256", "sysctl"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %q does not say %q", err, want)
		}
	}
	if entries, _ := os.ReadDir(spec.Dir); len(entries) != 0 {
		t.Errorf("%d entries in the session directory after the refusal", len(entries))
	}
	if after := len(sandboxGroups()); after != before {
		t.Errorf("%d cgroups before and %d after a refused Start", before, after)
	}
}
