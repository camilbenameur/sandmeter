package hostprobe

import (
	"context"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/policy"
)

// TestFullHostPassesEveryCheck is the base of the other tests: on the fake
// host every check says yes, so a test that breaks one thing sees one
// change.
func TestFullHostPassesEveryCheck(t *testing.T) {
	f := newFake()
	r := f.run(t)
	if r.Kernel != "6.8.0-1070-azure" {
		t.Errorf("the report names the kernel %q", r.Kernel)
	}
	for _, c := range r.Checks {
		if c.Outcome != Yes {
			t.Errorf("%s is %s: %s", c.ID, c.Outcome, c.Detail)
		}
		if c.Detail == "" || c.Detail == Blank().Lookup(c.ID).Detail {
			t.Errorf("%s has the detail %q: the check did not run", c.ID, c.Detail)
		}
		if c.Fix != "" {
			t.Errorf("%s passed and still has a fix line: %q", c.ID, c.Fix)
		}
	}
	for _, backend := range []string{policy.BackendNative, policy.BackendGVisor} {
		if ps := r.Problems(backend); len(ps) != 0 {
			t.Errorf("problems of %s on a host that passes: %+v", backend, ps)
		}
	}
	for _, id := range policy.Controls {
		if c := r.Control(id, policy.BackendNative); !c.Enforced {
			t.Errorf("%s is not enforced on a host that passes: %s", id, c.Reason)
		}
	}
	if f.overlayCalls.Load() != 1 || f.tmpfsCalls.Load() != 1 || f.trialCalls.Load() != 2 {
		t.Errorf("the mounts ran %d and %d times and the trials of the backends %d, want once each and twice", f.overlayCalls.Load(), f.tmpfsCalls.Load(), f.trialCalls.Load())
	}
}

// sameShape fails the test unless the report holds every check of the
// table, once, in its order.
func sameShape(t *testing.T, r Report) {
	t.Helper()
	if len(r.Checks) != len(Checks) {
		t.Fatalf("the report holds %d checks, the table %d", len(r.Checks), len(Checks))
	}
	for i, s := range Checks {
		if r.Checks[i].ID != s.ID {
			t.Errorf("check %d of the report is %s, the table has %s there", i, r.Checks[i].ID, s.ID)
		}
		if r.Checks[i].Detail == "" {
			t.Errorf("%s has no detail", s.ID)
		}
	}
}

func TestReportShape(t *testing.T) {
	sameShape(t, newFake().run(t))

	// A host about which nothing can be read: no file, no stat, no link.
	f := newFake()
	f.files = fstest.MapFS{}
	f.stats, f.links, f.statfs = nil, nil, nil
	o := f.options()
	o.host.SeccompAction = func(uint32) error { return unix.ENOSYS }
	o.Trials = nil // a stub trial would answer for a host that cannot be read
	r := runOptions(t, o)
	sameShape(t, r)
	for _, c := range r.Checks {
		if strings.Contains(c.Detail, "the check broke") {
			t.Errorf("%s panicked on an empty file system: %s", c.ID, c.Detail)
		}
		if c.Detail == Blank().Lookup(c.ID).Detail {
			t.Errorf("%s did not run on an empty file system", c.ID)
		}
	}
	// Nothing was verified, so nothing is enforced and no backend runs.
	for _, id := range policy.Controls {
		if c := r.Control(id, policy.BackendNative); c.Enforced {
			t.Errorf("%s is enforced on a host about which nothing is known", id)
		}
	}
	if len(r.Problems(policy.BackendNative)) == 0 {
		t.Error("the native backend has no problem on a host about which nothing is known")
	}

	// The zero options, with only the host replaced: every default applies
	// and the report is whole.
	sameShape(t, runOptions(t, Options{host: o.host}))
}

// TestControlNeedsEveryBackingCheck reads the report the way the consumers
// do: a control is enforced only if every check that backs it passed, and a
// check that could not tell says so in the reason.
func TestControlNeedsEveryBackingCheck(t *testing.T) {
	// limits.memory is backed by the memory controller and by the swap
	// check.
	f := newFake()
	if c := f.run(t).Control(policy.ControlMemory, policy.BackendNative); !c.Enforced {
		t.Fatalf("limits.memory on a host that passes: %+v", c)
	}

	f = newFake().without("sys/fs/cgroup/system.slice/sandmeterd.service/memory.swap.max")
	r := f.run(t)
	want(t, r, CheckCgroupMemory, Yes)
	want(t, r, CheckCgroupSwap, No)
	if c := r.Control(policy.ControlMemory, policy.BackendNative); c.Enforced || !strings.Contains(c.Reason, "swap use is not limited") {
		t.Errorf("limits.memory with swap that cannot be refused: %+v", c)
	}

	// One unknown among the backing checks: not enforced, and the reason
	// starts with the words that say it was not a no.
	f = newFake()
	f.euid = 1000
	r = f.run(t)
	want(t, r, CheckTmpfsUpper, Unknown)
	c := r.Control(policy.ControlTmpfsUpper, policy.BackendNative)
	if c.Enforced || !strings.HasPrefix(c.Reason, "could not be verified") {
		t.Errorf("storage.tmpfs with an unknown check: %+v", c)
	}
}

func TestBlockedCheckIsCutAtItsDeadline(t *testing.T) {
	f := newFake()
	o := f.options()
	o.timeout = time.Second
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	o.host.Uname = func() (string, error) {
		<-release
		return "6.8.0", nil
	}
	o.host.SeccompAction = func(uint32) error {
		<-release
		return nil
	}

	start := time.Now()
	r := runOptions(t, o)
	took := time.Since(start)
	// Two checks block; they run side by side, so the run lasts one
	// deadline and its grace, not two.
	if limit := 2 * o.timeout; took < o.timeout || took > limit {
		t.Errorf("the run took %v with two blocked checks, want between %v and %v", took, o.timeout, limit)
	}
	want(t, r, CheckKernel, Unknown, "did not finish within 1s")
	want(t, r, CheckSeccomp, Unknown, "did not finish within")
	// The others are not held up.
	want(t, r, CheckCgroupCPU, Yes)
	want(t, r, CheckIDRange, Yes)
	want(t, r, CheckProxyListener, Yes)
	if len(r.Problems(policy.BackendNative)) == 0 {
		t.Error("a check that did not finish is not a problem of the backend")
	}
}

func TestBrokenCheckIsUnknown(t *testing.T) {
	f := newFake()
	o := f.options()
	o.host.Statfs = func(string) (FSStat, error) { panic("statfs fell over") }
	r := runOptions(t, o)
	want(t, r, CheckStateSpace, Unknown, "the check broke", "statfs fell over")
	want(t, r, CheckKernel, Yes)
}

func TestCancelledRun(t *testing.T) {
	f := newFake()
	o := f.options()
	o.timeout = 5 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	o.host.Uname = func() (string, error) {
		cancel()
		<-release
		return "", errors.New("unreachable")
	}
	start := time.Now()
	r := Run(ctx, o)
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("a cancelled run took %v", took)
	}
	want(t, r, CheckKernel, Unknown, "cancelled")
}

// TestRunOnThisHost runs the real probe, without privilege, on the machine
// of the test: it must return a whole report quickly and create nothing.
func TestRunOnThisHost(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root this would be the root test: see the integration tests")
	}
	start := time.Now()
	r := Run(context.Background(), Options{MinFreeBytes: 1 << 30, MinFreeInodes: 10000})
	took := time.Since(start)
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	sameShape(t, r)
	if took > 3*time.Second {
		t.Errorf("the probe took %v on this host, want under 3s", took)
	}
	t.Logf("probe of this host in %v, kernel %s", took.Round(time.Millisecond), r.Kernel)
	for _, c := range r.Checks {
		t.Logf("%-18s %-7s %s", c.ID, c.Outcome, c.Detail)
		if c.Fix != "" {
			t.Logf("%-18s fix:    %s", "", c.Fix)
		}
	}
	want(t, r, CheckPrivilege, No)
	// Without root nothing is mounted, and without trials from a backend no
	// child is started.
	for _, id := range []CheckID{CheckOverlay, CheckTmpfsUpper} {
		want(t, r, id, Unknown, needsService)
	}
	for _, id := range []CheckID{CheckUsernsLimit, CheckProxyListener} {
		want(t, r, id, Unknown, "no trial of it was run")
	}
	if r.Kernel == "" {
		t.Error("the report does not name the kernel")
	}
}

// TestNothingOutsideCanForceTheMounts: the rule that the probe never changes
// the mount table of a host has no switch a caller can reach. The type of
// Options.Mounts is a MountPolicy, a struct with no exported field, so a
// caller can build only MountsAuto (the zero value) and MountsNever; and the
// exported fields of Options are plain values and the trials of the
// backends, which run in children of their own, none of them a seam that
// answers who the process is or what the mount table says.
func TestNothingOutsideCanForceTheMounts(t *testing.T) {
	tt := reflect.TypeOf(MountPolicy{})
	if tt.Kind() != reflect.Struct {
		t.Fatalf("MountPolicy is a %s: a caller could convert a number into it", tt.Kind())
	}
	for i := range tt.NumField() {
		if tt.Field(i).IsExported() {
			t.Errorf("MountPolicy has the exported field %s", tt.Field(i).Name)
		}
	}
	if (MountPolicy{}) != MountsAuto || MountsAuto == MountsNever || MountsAuto == mountsForced || MountsNever == mountsForced {
		t.Error("the zero MountPolicy is not MountsAuto, or two modes are the same value")
	}

	var exported []string
	ot := reflect.TypeOf(Options{})
	for i := range ot.NumField() {
		if f := ot.Field(i); f.IsExported() {
			exported = append(exported, f.Name)
		}
	}
	wantFields := []string{"Home", "State", "IDBase", "CgroupParent", "Backends", "RunscPath", "RunscMinimum",
		"MinFreeBytes", "MinFreeInodes", "Mounts", "Trials", "PrivateMountNamespace"}
	if !slices.Equal(exported, wantFields) {
		t.Errorf("the exported fields of Options are %v, want %v: a new one must be a plain value, or a trial that a backend runs in a child of its own, never a function that answers for the machine", exported, wantFields)
	}
}

// TestUnknownOfARequiredCheckHasAFix: an Unknown on a check no backend runs
// without becomes a Problem, and a Problem with nothing to do is no help.
// Every Required check that cannot tell says what to do, whatever the reason
// (an empty host, a refused trial, a deadline, a check that breaks).
func TestUnknownOfARequiredCheckHasAFix(t *testing.T) {
	check := func(t *testing.T, r Report) {
		t.Helper()
		seen := 0
		for _, s := range Checks {
			if c := r.Lookup(s.ID); s.Required && c.Outcome == Unknown {
				seen++
				if c.Fix == "" {
					t.Errorf("%s is unknown (%s) and has no fix line", s.ID, c.Detail)
				}
			}
		}
		if seen == 0 {
			t.Error("no required check was unknown: the case tests nothing")
		}
	}

	t.Run("an empty host, not root", func(t *testing.T) {
		check(t, runOptions(t, Options{Backends: []string{policy.BackendNative, policy.BackendGVisor}, RunscPath: goodRunsc, RunscMinimum: "release-20261019.0"}))
	})
	t.Run("trials refused", func(t *testing.T) {
		f := newFake()
		f.euid = 1000
		check(t, f.run(t))
	})
	t.Run("no trials supplied", func(t *testing.T) {
		f := newFake()
		o := f.options()
		o.Trials = nil
		check(t, runOptions(t, o))
	})
	t.Run("checks that break or run out of time", func(t *testing.T) {
		f := newFake()
		o := f.options()
		o.timeout = 50 * time.Millisecond
		o.host.Statfs = func(string) (FSStat, error) { panic("statfs fell over") }
		o.host.Uname = func() (string, error) {
			time.Sleep(2 * time.Second)
			return "6.8.0", nil
		}
		r := runOptions(t, o)
		want(t, r, CheckStateSpace, Unknown, "the check broke")
		want(t, r, CheckKernel, Unknown, "did not finish within")
		check(t, r)
	})
}
