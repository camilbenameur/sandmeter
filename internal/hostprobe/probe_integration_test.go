//go:build integration

package hostprobe

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/testhost"
	"github.com/camilbenameur/sandmeter/policy"
)

// The root tests of the probe: the trials for real, on a machine that is
// thrown away afterwards. Each compares the host before and after.

// rootInstallation prepares what the service has when it probes: a home in
// a directory of the test, with its state store marked, and a cgroup of its
// own under the root group. It returns the options of a probe of that
// installation. Trials are forced: the test process lives in the mount
// namespace of the runner.
func rootInstallation(t *testing.T) (o Options, state string) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	state = filepath.Join(home, "state")
	if err := os.MkdirAll(home, layout.DirMode); err != nil {
		t.Fatal(err)
	}
	if err := layout.Ensure(state, layout.StoreState, nil); err != nil {
		t.Fatalf("mark the state store: %v", err)
	}
	// The cgroup of the test process is whatever started it. The service
	// works in a group of its own, to which the group above passes its
	// controllers: an empty group under the root is that, without a unit.
	group := "sandmeter-probe-test-" + strconv.Itoa(os.Getpid())
	if err := os.Mkdir("/sys/fs/cgroup/"+group, 0o755); err != nil {
		t.Fatalf("create a cgroup for the test: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Remove("/sys/fs/cgroup/" + group); err != nil {
			t.Errorf("remove the cgroup of the test: %v", err)
		}
	})
	return Options{
		Home:          home,
		State:         state,
		CgroupParent:  group,
		MinFreeBytes:  64 << 20,
		MinFreeInodes: 1000,
		Trials:        trialsForced,
		Host:          Host{UsernsTrial: reexec},
	}, state
}

// logReport prints a report the way the doctor command would.
func logReport(t *testing.T, r Report) {
	t.Helper()
	t.Logf("kernel %s", r.Kernel)
	for _, c := range r.Checks {
		t.Logf("%-18s %-7s %s", c.ID, c.Outcome, c.Detail)
		if c.Fix != "" {
			t.Logf("%-18s fix:    %s", "", c.Fix)
		}
	}
}

// stateEntries lists what the state directory holds.
func stateEntries(t *testing.T, state string) []string {
	t.Helper()
	entries, err := os.ReadDir(state)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestProbeOnARealHost(t *testing.T) {
	testhost.Require(t, testhost.Root, testhost.Cgroup2, testhost.Overlay)
	o, state := rootInstallation(t)
	scope := testhost.Scope{StateRoots: []string{state}}
	testhost.AssertClean(t, scope)

	before := testhost.Take(scope)
	start := time.Now()
	r := Run(context.Background(), o)
	took := time.Since(start)
	// Compared here as well as at the end of the test: a difference found
	// now was made by the probe and by nothing else.
	if diff := before.Diff(testhost.Take(scope)); len(diff) > 0 {
		t.Errorf("the probe did not leave the host as it found it:\n%s", strings.Join(diff, "\n"))
	}
	logReport(t, r)
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if took > 2*CheckTimeout {
		t.Errorf("the probe took %v", took)
	}

	// Everything the native backend stands on. The installation check is
	// left out: the test binary lives in a build directory.
	for _, id := range []CheckID{
		CheckPrivilege, CheckKernel,
		CheckCgroupV2, CheckCgroupCPU, CheckCgroupMemory, CheckCgroupSwap, CheckCgroupPIDs, CheckCgroupCounters,
		CheckNamespaces, CheckUsernsLimit, CheckIDRange,
		CheckStateSpace, CheckOverlay, CheckTmpfsUpper, CheckSeccomp,
	} {
		if c := r.Lookup(id); c.Outcome != Yes {
			t.Errorf("%s is %s on this host: %s (fix: %s)", id, c.Outcome, c.Detail, c.Fix)
		}
	}
	// The overlay check says what the kernel reported, option by option.
	overlay := r.Lookup(CheckOverlay)
	for _, option := range strings.Split(OverlayOptions, ",") {
		if !strings.Contains(overlay.Detail, option) {
			t.Errorf("the detail of the overlay check does not account for %s: %s", option, overlay.Detail)
		}
	}
	// The group the test made is the one the cgroup checks read.
	if c := r.Lookup(CheckCgroupV2); !strings.Contains(c.Detail, o.CgroupParent) {
		t.Errorf("the cgroup check did not read the group of the test: %s", c.Detail)
	}
	if !strings.Contains(overlay.Detail, "nosuid and nodev") {
		t.Errorf("the detail of the overlay check does not account for the mount flags: %s", overlay.Detail)
	}
	if userns := r.Lookup(CheckUsernsLimit); !strings.Contains(userns.Detail, "ENOSPC") {
		t.Errorf("the detail of the user-namespace trial does not name the errno of the limit: %s", userns.Detail)
	}
	// On a host where those passed, the controls that rest on them hold.
	for _, id := range []policy.ControlID{
		policy.ControlCPU, policy.ControlMemory, policy.ControlPIDs, policy.ControlWall,
		policy.ControlTmpfsUpper, policy.ControlDiskFloor, policy.ControlNetworkNone,
		policy.ControlReadOnlyRoot, policy.ControlSyscallDefault, policy.ControlSyscallCompat,
		policy.ControlNoNestedUserns, policy.ControlWorkspace, policy.ControlSnapshot,
	} {
		if c := r.Control(id, policy.BackendNative); !c.Enforced {
			t.Errorf("%s is not enforced on this host: %s", id, c.Reason)
		}
	}
	// Nothing of the trials is left in the state directory.
	if names := stateEntries(t, state); len(names) != 1 || names[0] != layout.FormatFile {
		t.Errorf("the state directory holds %v after the probe, want the format file alone", names)
	}
}

// TestProbeMountsNothingOnTheHost: without the force, root in the mount
// namespace of the host gets no trial at all. Where the test itself runs in
// a mount namespace of its own (a container), the trials are allowed and
// must leave nothing either.
func TestProbeMountsNothingOnTheHost(t *testing.T) {
	testhost.Require(t, testhost.Root, testhost.Cgroup2, testhost.Overlay)
	o, state := rootInstallation(t)
	o.Trials = TrialsAuto
	scope := testhost.Scope{StateRoots: []string{state}}
	testhost.AssertClean(t, scope)

	own, err1 := os.Readlink("/proc/self/ns/mnt")
	host, err2 := os.Readlink("/proc/1/ns/mnt")
	if err1 != nil || err2 != nil {
		t.Fatalf("the mount namespaces cannot be read: %v, %v", err1, err2)
	}
	r := Run(context.Background(), o)
	logReport(t, r)
	for _, id := range []CheckID{CheckOverlay, CheckTmpfsUpper, CheckUsernsLimit} {
		c := r.Lookup(id)
		if own == host {
			if c.Outcome != Unknown || !strings.Contains(c.Detail, "the mount namespace of the host") {
				t.Errorf("%s in the mount namespace of the host: %s, %s", id, c.Outcome, c.Detail)
			}
		} else if c.Outcome == Unknown && !strings.Contains(c.Detail, needsService) {
			t.Errorf("%s in a mount namespace of its own: %s, %s", id, c.Outcome, c.Detail)
		}
	}
	if names := stateEntries(t, state); len(names) != 1 || names[0] != layout.FormatFile {
		t.Errorf("the state directory holds %v after the probe, want the format file alone", names)
	}
}

// replaced serves the files given in place of the host's, and the host's
// for every other name.
type replaced struct {
	host  fs.FS
	files fstest.MapFS
}

func (r replaced) Open(name string) (fs.File, error) {
	if _, ok := r.files[name]; ok {
		return r.files.Open(name)
	}
	return r.host.Open(name)
}

// TestOverlappingIDRangeOnARealHost: everything real but one file. An entry
// of /etc/subuid on the ids of sandboxes stops both backends, with the
// entry named, before anything is created for a session.
func TestOverlappingIDRangeOnARealHost(t *testing.T) {
	testhost.Require(t, testhost.Root, testhost.Cgroup2, testhost.Overlay)
	o, state := rootInstallation(t)
	testhost.AssertClean(t, testhost.Scope{StateRoots: []string{state}})

	o.Host.FS = replaced{host: os.DirFS("/"), files: fstest.MapFS{
		"etc/subuid": {Data: []byte("builder:1879048000:1000\n")},
	}}
	r := Run(context.Background(), o)
	c := r.Lookup(CheckIDRange)
	if c.Outcome != No || !strings.Contains(c.Detail, "/etc/subuid line 1 (builder:1879048000:1000)") || !strings.Contains(c.Fix, "ids.base") {
		t.Errorf("the id range with an overlapping entry: %s, %q, fix %q", c.Outcome, c.Detail, c.Fix)
	}
	for _, backend := range []string{policy.BackendNative, policy.BackendGVisor} {
		found := false
		for _, p := range r.Problems(backend) {
			found = found || p.ID == string(CheckIDRange)
		}
		if !found {
			t.Errorf("the overlap is not a problem of the %s backend: %+v", backend, r.Problems(backend))
		}
	}
	// The other checks read the real host through the same file system.
	if c := r.Lookup(CheckCgroupV2); c.Outcome != Yes {
		t.Errorf("with one file replaced, the cgroup check reads %s: %s", c.Outcome, c.Detail)
	}
}

// TestTrialChildRefusesAForeignMountNamespace starts the child of the
// user-namespace trial in a user and a pid namespace of its own, but in the
// mount namespace of the test. A procfs mounted there would land on the
// host, so the child must refuse before it mounts: the comparison of the
// host shows that it did.
func TestTrialChildRefusesAForeignMountNamespace(t *testing.T) {
	testhost.Require(t, testhost.Root)
	testhost.AssertClean(t)

	attr := usernsTrialAttr(int(layout.DefaultIDBase), layout.IDCount)
	attr.Cloneflags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWPID
	r, err := answer(t, attr)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Refused, "mount namespace") {
		t.Errorf("in the mount namespace of the test, the child answered %+v", r)
	}
	if r.Write != "" || r.Create != "" || r.Failed != "" {
		t.Errorf("the child went on after refusing: %+v", r)
	}
}

// TestMountTrialsNeedAMarkedStore: a state directory that the service has
// not marked yet is not written to, even by root.
func TestMountTrialsNeedAMarkedStore(t *testing.T) {
	testhost.Require(t, testhost.Root, testhost.Overlay)
	state := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(state, layout.DirMode); err != nil {
		t.Fatal(err)
	}
	testhost.AssertClean(t, testhost.Scope{StateRoots: []string{state}})

	r := Run(context.Background(), Options{
		Home: filepath.Dir(state), State: state,
		MinFreeBytes: 1, MinFreeInodes: 1,
		Trials: trialsForced,
	})
	for _, id := range []CheckID{CheckOverlay, CheckTmpfsUpper} {
		if c := r.Lookup(id); c.Outcome != Unknown || !strings.Contains(c.Detail, "not set up yet") {
			t.Errorf("%s on a directory that is not a store: %s, %s", id, c.Outcome, c.Detail)
		}
	}
	if names := stateEntries(t, state); len(names) != 0 {
		t.Errorf("the probe wrote %v into a directory that is not a store", names)
	}
}
