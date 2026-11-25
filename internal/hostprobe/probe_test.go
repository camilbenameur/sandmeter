package hostprobe

import (
	"context"
	"errors"
	"os"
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
	if f.overlayCalls.Load() != 1 || f.tmpfsCalls.Load() != 1 || f.trialCalls.Load() != 1 {
		t.Errorf("the trials ran %d, %d and %d times, want once each", f.overlayCalls.Load(), f.tmpfsCalls.Load(), f.trialCalls.Load())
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
	o.Host.SeccompAction = func(uint32) error { return unix.ENOSYS }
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
	sameShape(t, runOptions(t, Options{Host: o.Host, timeout: 200 * time.Millisecond}))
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
	o.timeout = 100 * time.Millisecond
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	o.Host.Uname = func() (string, error) {
		<-release
		return "6.8.0", nil
	}
	o.Host.SeccompAction = func(uint32) error {
		<-release
		return nil
	}

	start := time.Now()
	r := runOptions(t, o)
	took := time.Since(start)
	// Two checks block; they run side by side, so the run lasts one
	// deadline and its grace, not two.
	if limit := o.timeout + grace + 200*time.Millisecond; took > limit {
		t.Errorf("the run took %v with two blocked checks, want under %v", took, limit)
	}
	want(t, r, CheckKernel, Unknown, "did not finish within 100ms")
	want(t, r, CheckSeccomp, Unknown, "did not finish within")
	// The others are not held up, except the one that is concluded from the
	// kernel release.
	want(t, r, CheckCgroupCPU, Yes)
	want(t, r, CheckIDRange, Yes)
	want(t, r, CheckProxyListener, Unknown)
	if len(r.Problems(policy.BackendNative)) == 0 {
		t.Error("a check that did not finish is not a problem of the backend")
	}
}

func TestBrokenCheckIsUnknown(t *testing.T) {
	f := newFake()
	o := f.options()
	o.Host.Statfs = func(string) (FSStat, error) { panic("statfs fell over") }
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
	o.Host.Uname = func() (string, error) {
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
	// Without root nothing is mounted and no child is started.
	for _, id := range []CheckID{CheckOverlay, CheckTmpfsUpper, CheckUsernsLimit} {
		want(t, r, id, Unknown, needsService)
	}
	if r.Kernel == "" {
		t.Error("the report does not name the kernel")
	}
}
