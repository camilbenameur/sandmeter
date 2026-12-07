package hostprobe

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/camilbenameur/sandmeter/policy"
)

const service = "sys/fs/cgroup/system.slice/sandmeterd.service/"

var cgroupChecks = []CheckID{CheckCgroupV2, CheckCgroupCPU, CheckCgroupMemory, CheckCgroupSwap, CheckCgroupPIDs, CheckCgroupCounters}

func TestCgroupsAllPresent(t *testing.T) {
	r := newFake().run(t)
	for _, id := range cgroupChecks {
		want(t, r, id, Yes)
	}
	want(t, r, CheckCgroupV2, Yes, "/sys/fs/cgroup/system.slice/sandmeterd.service")
	want(t, r, CheckCgroupSwap, Yes, "memory.swap.max is there")
}

func TestNoUnifiedHierarchy(t *testing.T) {
	// A host on cgroup v1: /sys/fs/cgroup holds one directory per
	// controller and no cgroup.controllers.
	f := newFake()
	for name := range f.files {
		if strings.HasPrefix(name, "sys/fs/cgroup/") {
			delete(f.files, name)
		}
	}
	f.files["sys/fs/cgroup/memory/memory.limit_in_bytes"] = file("9223372036854771712\n")
	r := f.run(t)
	for _, id := range []CheckID{CheckCgroupV2, CheckCgroupCPU, CheckCgroupMemory, CheckCgroupPIDs, CheckCgroupSwap, CheckCgroupCounters} {
		c := want(t, r, id, No, "no cgroup v2 hierarchy")
		if !strings.Contains(c.Fix, "unified") {
			t.Errorf("%s: the fix line %q does not name the unified hierarchy", id, c.Fix)
		}
	}
	ps := r.Problems(policy.BackendNative)
	if len(ps) != 4 {
		t.Errorf("problems of the native backend on cgroup v1: %+v", ps)
	}
}

func TestControllerMissingAtTheRoot(t *testing.T) {
	f := newFake()
	f.files["sys/fs/cgroup/cgroup.controllers"] = file("cpuset cpu io memory hugetlb rdma misc\n")
	r := f.run(t)
	c := want(t, r, CheckCgroupPIDs, No, "the pids controller is not in /sys/fs/cgroup/cgroup.controllers")
	if !strings.Contains(c.Fix, "cgroup_disable=pids") {
		t.Errorf("fix line: %q", c.Fix)
	}
	// One check per controller: the others stand.
	want(t, r, CheckCgroupCPU, Yes)
	want(t, r, CheckCgroupMemory, Yes)
	if c := r.Control(policy.ControlPIDs, policy.BackendNative); c.Enforced {
		t.Error("limits.pids is enforced without the pids controller")
	}
	if c := r.Control(policy.ControlMemory, policy.BackendNative); !c.Enforced {
		t.Errorf("limits.memory fell with the pids controller: %s", c.Reason)
	}
	// A missing controller stops the backend: its default limit would be
	// dropped otherwise.
	ps := r.Problems(policy.BackendNative)
	if len(ps) != 1 || ps[0].ID != string(CheckCgroupPIDs) || ps[0].Fix == "" {
		t.Errorf("problems: %+v", ps)
	}
}

func TestControllerNotDelegated(t *testing.T) {
	// The service's own group does not exist yet. The nearest group above
	// it is system.slice, and memory is not passed down to it.
	f := newFake()
	for name := range f.files {
		if strings.HasPrefix(name, service) {
			delete(f.files, name)
		}
	}
	f.files["sys/fs/cgroup/system.slice/cgroup.controllers"] = file("cpu pids\n")
	o := f.options()
	o.CgroupParent = "system.slice/sandmeterd.service/workers"
	r := runOptions(t, o)
	c := want(t, r, CheckCgroupMemory, No, "the memory controller is not passed down to /sys/fs/cgroup/system.slice")
	if !strings.Contains(c.Fix, "Delegate=yes") {
		t.Errorf("the fix line does not name the packaged unit: %q", c.Fix)
	}
	want(t, r, CheckCgroupCPU, Yes, "/sys/fs/cgroup/system.slice")
	want(t, r, CheckCgroupPIDs, Yes)
	want(t, r, CheckCgroupV2, Yes, "does not exist yet", "created under /sys/fs/cgroup/system.slice")
}

func TestCgroupParent(t *testing.T) {
	// A parent that exists is read itself, not the group of the process.
	f := newFake()
	f.group("sandmeter", "cpu memory")
	o := f.options()
	o.CgroupParent = "sandmeter"
	r := runOptions(t, o)
	want(t, r, CheckCgroupV2, Yes, "/sys/fs/cgroup/sandmeter")
	want(t, r, CheckCgroupPIDs, No, "/sys/fs/cgroup/sandmeter")
	want(t, r, CheckCgroupMemory, Yes)

	// A parent under the root that does not exist yet: the root passes
	// every controller down.
	f = newFake()
	o = f.options()
	o.CgroupParent = "sandmeter"
	r = runOptions(t, o)
	want(t, r, CheckCgroupV2, Yes, "created under the root group")
	want(t, r, CheckCgroupPIDs, Yes, "the root group")

	for _, bad := range []string{"../escape", "/sandmeter", "a//b", "."} {
		o.CgroupParent = bad
		r = runOptions(t, o)
		// The value is wrong, which is a fact and not a failure to read:
		// the answer is no, and the fix names what to change.
		c := want(t, r, CheckCgroupV2, No, "not a path below the cgroup root")
		if !strings.Contains(c.Fix, "without a leading or trailing slash") {
			t.Errorf("cgroup.v2 for %q: the fix %q does not say how to write the parent", bad, c.Fix)
		}
		for _, id := range []CheckID{CheckCgroupCPU, CheckCgroupMemory, CheckCgroupPIDs} {
			if c := want(t, r, id, No, "not a path below the cgroup root"); c.Fix == "" {
				t.Errorf("%s for %q has no fix", id, bad)
			}
		}
	}
	o.CgroupParent = "sandmeter/"
	want(t, runOptions(t, o), CheckCgroupV2, No, "not a path below the cgroup root")
}

func TestCgroupThatCannotHoldASubtree(t *testing.T) {
	f := newFake()
	f.files[service+"cgroup.type"] = file("threaded\n")
	want(t, f.run(t), CheckCgroupV2, No, `type "threaded"`)

	f = newFake().without(service + "cgroup.kill")
	want(t, f.run(t), CheckCgroupV2, No, "cgroup.kill")

	// A container that was given the hierarchy read-only.
	f = newFake()
	st := f.statfs["/sys/fs/cgroup"]
	st.ReadOnly = true
	f.statfs["/sys/fs/cgroup"] = st
	want(t, f.run(t), CheckCgroupV2, No, "read-only")

	f = newFake()
	f.files["sys/fs/cgroup/cgroup.controllers"] = &fstest.MapFile{Mode: fs.ModeDir}
	want(t, f.run(t), CheckCgroupV2, Unknown, "could not be read")
}

func TestSwapThatCannotBeRefused(t *testing.T) {
	f := newFake().without(service + "memory.swap.max")
	r := f.run(t)
	c := want(t, r, CheckCgroupSwap, No, "swap use is not limited", "memory.swap.max is missing", "the host has swap")
	if c.Fix == "" {
		t.Error("no fix line")
	}
	// The caveat reaches the control: a memory limit is not what it says.
	if c := r.Control(policy.ControlMemory, policy.BackendNative); c.Enforced || !strings.Contains(c.Reason, "swap use is not limited") {
		t.Errorf("limits.memory: %+v", c)
	}
	// It refuses the policies that set a memory limit, not the backend.
	if ps := r.Problems(policy.BackendNative); len(ps) != 0 {
		t.Errorf("problems: %+v", ps)
	}

	// The same kernel on a host without swap: there is nothing to refuse.
	f = newFake().without(service + "memory.swap.max")
	f.files["proc/swaps"] = file("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n")
	want(t, f.run(t), CheckCgroupSwap, Yes, "the host has no swap")

	f = newFake().without(service+"memory.swap.max", "proc/swaps")
	want(t, f.run(t), CheckCgroupSwap, Unknown, "swap use is not limited", "/proc/swaps")

	// In the root group, where no such file exists, the group of the
	// service is not in sight and nothing is concluded.
	f = newFake()
	for name := range f.files {
		if strings.HasPrefix(name, "sys/fs/cgroup/system.slice/") {
			delete(f.files, name)
		}
	}
	f.files["proc/self/cgroup"] = file("0::/\n")
	r = f.run(t)
	want(t, r, CheckCgroupMemory, Yes, "the root group")
	want(t, r, CheckCgroupSwap, Unknown, "no group with the memory controller is in sight")
	want(t, r, CheckCgroupCounters, Unknown, "memory.peak and pids.peak")
}

func TestPeakCounters(t *testing.T) {
	f := newFake().without(service + "pids.peak")
	r := f.run(t)
	c := want(t, r, CheckCgroupCounters, No, "pids.peak", "never a zero")
	if strings.Contains(c.Detail, "memory.peak") {
		t.Errorf("memory.peak is there and the detail names it: %s", c.Detail)
	}
	// Advisory: receipts lose a counter, nothing is refused.
	if ws := r.Warnings(); len(ws) != 1 || ws[0].ID != CheckCgroupCounters {
		t.Errorf("warnings: %+v", ws)
	}
	if ps := r.Problems(policy.BackendNative); len(ps) != 0 {
		t.Errorf("problems: %+v", ps)
	}
	for _, id := range policy.Controls {
		if c := r.Control(id, policy.BackendNative); !c.Enforced {
			t.Errorf("%s fell with a counter: %s", id, c.Reason)
		}
	}

	f = newFake().without(service+"pids.peak", service+"memory.peak")
	want(t, f.run(t), CheckCgroupCounters, No, "memory.peak and pids.peak")
}

func TestOwnCgroup(t *testing.T) {
	for content, wantRel := range map[string]string{
		"0::/user.slice/user-1000.slice/session-3.scope\n": "user.slice/user-1000.slice/session-3.scope",
		"0::/\n":                         "",
		"12:pids:/x\n0::/system.slice\n": "system.slice",
	} {
		f := newFake()
		f.files["proc/self/cgroup"] = file(content)
		p := newProbe(f.options())
		got, err := p.ownCgroup()
		if err != nil || got != wantRel {
			t.Errorf("%q: %q, %v; want %q", content, got, err, wantRel)
		}
	}
	// A host on cgroup v1 only has no line of the unified hierarchy.
	f := newFake()
	f.files["proc/self/cgroup"] = file("12:pids:/x\n")
	if got, err := newProbe(f.options()).ownCgroup(); err == nil {
		t.Errorf("a v1-only process is in the unified group %q", got)
	}
}
