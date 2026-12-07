package hostprobe

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/policy"
)

func TestKernelRelease(t *testing.T) {
	for _, tc := range []struct {
		release string
		outcome Outcome
		says    string
		tested  bool
	}{
		{"5.15.0-91", No, "kernels below 6.1 are refused", false},
		{"4.19.0", No, "kernels below 6.1 are refused", false},
		{"6.0.19", No, "kernels below 6.1 are refused", false},
		{"6.1.0", Yes, "untested kernel: continuous integration ran 6.8 and 7.0", false},
		{"6.5.0-44", Yes, "untested kernel", false},
		{"6.12.3-arch1-1", Yes, "untested kernel", false},
		{"7.1.0", Yes, "untested kernel", false},
		{"6.8.0-1070-azure", Yes, "continuous integration ran 6.8 and 7.0", true},
		{"7.0.0-1017-azure", Yes, "continuous integration ran 6.8 and 7.0", true},
		{"garbage", Unknown, "could not be read as a version", false},
		{"6", Unknown, "could not be read as a version", false},
		{"6.x", Unknown, "could not be read as a version", false},
		{"", Unknown, "could not be read as a version", false},
	} {
		f := newFake()
		f.uname = tc.release
		r := f.run(t)
		c := want(t, r, CheckKernel, tc.outcome, tc.says)
		if r.Kernel != tc.release {
			t.Errorf("%q: the report names the kernel %q", tc.release, r.Kernel)
		}
		if untested := strings.Contains(c.Detail, "untested"); tc.outcome == Yes && untested == tc.tested {
			t.Errorf("%q: the detail %q, and the release was tested: %v", tc.release, c.Detail, tc.tested)
		}
		if tc.outcome == No && c.Fix == "" {
			t.Errorf("%q: a refused kernel has no fix line", tc.release)
		}
		// A kernel under the floor stops every backend.
		if problems := len(r.Problems(policy.BackendNative)); (tc.outcome != Yes) != (problems > 0) {
			t.Errorf("%q: kernel check %s and %d problems of the native backend", tc.release, tc.outcome, problems)
		}
	}

	f := newFake()
	o := f.options()
	o.host.Uname = func() (string, error) { return "", errors.New("no uname") }
	want(t, runOptions(t, o), CheckKernel, Unknown, "no uname")
}

// TestEgressListenerFollowsTheKernel: the listener behind the egress proxy
// is not tried on each run. It is taken as working only on a kernel line
// the root tests ran, and only when the ids of the proxy are free.
func TestEgressListenerFollowsTheKernel(t *testing.T) {
	f := newFake()
	c := want(t, f.run(t), CheckProxyListener, Yes, "concluded from continuous integration, not tried on this host", "egress-listener", "uid 1879113729")
	if c.Fix != "" {
		t.Errorf("fix line on a passing check: %q", c.Fix)
	}

	f = newFake()
	f.uname = "6.5.0-44-generic"
	r := f.run(t)
	want(t, r, CheckKernel, Yes)
	want(t, r, CheckProxyListener, Unknown, "untested kernel", "6.5.0-44-generic")
	if c := r.Control(policy.ControlNetworkProxy, policy.BackendNative); c.Enforced || !strings.HasPrefix(c.Reason, "could not be verified") {
		t.Errorf("network.proxy on an untested kernel: %+v", c)
	}
	// Nothing else falls with it: the proxy is one control, not the backend.
	if ps := r.Problems(policy.BackendNative); len(ps) != 0 {
		t.Errorf("an untested kernel is a problem of the backend: %+v", ps)
	}

	f = newFake()
	f.uname = "5.15.0"
	want(t, f.run(t), CheckProxyListener, No, "kernels below 6.1 are refused")

	f = newFake()
	f.files["etc/subuid"] = file("svc:1879113729:1\n")
	want(t, f.run(t), CheckProxyListener, No, "ids.range")

	f = newFake()
	o := f.options()
	o.Backends = []string{policy.BackendGVisor}
	want(t, runOptions(t, o), CheckProxyListener, Unknown, "native backend is not enabled")
}

func TestPrivilege(t *testing.T) {
	f := newFake()
	want(t, f.run(t), CheckPrivilege, Yes, "CAP_SYS_ADMIN")

	f = newFake()
	f.euid = 1000
	c := want(t, f.run(t), CheckPrivilege, No, "uid 1000")
	if c.Fix == "" {
		t.Error("no fix line for a probe without root")
	}

	// Root of a user namespace, as in a rootless container.
	f = newFake()
	f.files["proc/self/uid_map"] = file("         0     100000      65536\n")
	want(t, f.run(t), CheckPrivilege, No, "root of a user namespace")

	// Root with a reduced capability set: bit 21 is CAP_SYS_ADMIN.
	f = newFake()
	f.files["proc/self/status"] = file("CapEff:\t00000000a80425fb\n")
	want(t, f.run(t), CheckPrivilege, No, "without CAP_SYS_ADMIN")

	f = newFake().without("proc/self/status")
	want(t, f.run(t), CheckPrivilege, Unknown, "/proc/self/status")
	f = newFake().without("proc/self/uid_map")
	want(t, f.run(t), CheckPrivilege, Unknown, "/proc/self/uid_map")
}

func TestNamespaces(t *testing.T) {
	f := newFake()
	c := want(t, f.run(t), CheckNamespaces, Yes, "user.max_user_namespaces is 63852")
	if strings.Contains(c.Detail, "unprivileged") {
		t.Errorf("no restriction is set and the detail names one: %s", c.Detail)
	}

	// The settings of distributions that hold unprivileged processes only
	// are named, and change nothing.
	f = newFake()
	f.files["proc/sys/kernel/apparmor_restrict_unprivileged_userns"] = file("1\n")
	f.files["proc/sys/kernel/unprivileged_userns_clone"] = file("0\n")
	want(t, f.run(t), CheckNamespaces, Yes, "kernel.unprivileged_userns_clone=0", "kernel.apparmor_restrict_unprivileged_userns=1", "unprivileged processes only")

	f = newFake()
	f.files["proc/sys/user/max_user_namespaces"] = file("0\n")
	r := f.run(t)
	c = want(t, r, CheckNamespaces, No, "user.max_user_namespaces is 0")
	if c.Fix == "" {
		t.Error("no fix line")
	}
	if len(r.Problems(policy.BackendNative)) == 0 {
		t.Error("a host without user namespaces can run the native backend")
	}

	// The network namespace is what network.none is made of.
	f = newFake()
	f.files["proc/sys/user/max_net_namespaces"] = file("0\n")
	r = f.run(t)
	want(t, r, CheckNamespaces, No, "max_net_namespaces is 0")
	if c := r.Control(policy.ControlNetworkNone, policy.BackendNative); c.Enforced {
		t.Error("network.none is enforced without network namespaces")
	}

	// A kernel built without one kind of namespace has no such file.
	f = newFake().without("proc/sys/user/max_cgroup_namespaces")
	want(t, f.run(t), CheckNamespaces, No, "no cgroup namespaces")

	f = newFake()
	f.files["proc/sys/user/max_user_namespaces"] = file("many\n")
	want(t, f.run(t), CheckNamespaces, Unknown, "not a number")
}

func TestSeccomp(t *testing.T) {
	f := newFake()
	want(t, f.run(t), CheckSeccomp, Yes)

	var asked []uint32
	o := f.options()
	o.host.SeccompAction = func(action uint32) error {
		asked = append(asked, action)
		if action == unix.SECCOMP_RET_KILL_PROCESS {
			return unix.EOPNOTSUPP
		}
		return nil
	}
	r := runOptions(t, o)
	want(t, r, CheckSeccomp, No, "kill_process", "ENOTSUP")
	for _, id := range []policy.ControlID{policy.ControlSyscallDefault, policy.ControlSyscallCompat} {
		if c := r.Control(id, policy.BackendNative); c.Enforced {
			t.Errorf("%s is enforced without the filter action", id)
		}
	}
	// A filter is not required to run at all: only the profiles fall.
	if ps := r.Problems(policy.BackendNative); len(ps) != 0 {
		t.Errorf("problems: %+v", ps)
	}
	if len(asked) != len(seccompActions) {
		t.Errorf("the kernel was asked about %d actions, the profiles use %d", len(asked), len(seccompActions))
	}

	o = f.options()
	o.host.SeccompFlag = func(flag uintptr) error {
		if flag != unix.SECCOMP_FILTER_FLAG_TSYNC {
			t.Errorf("asked about the flag %#x", flag)
		}
		return unix.EINVAL
	}
	want(t, runOptions(t, o), CheckSeccomp, No, "all threads", "EINVAL")

	// A filter on the probing process that refuses the question is not an
	// answer.
	o = f.options()
	o.host.SeccompAction = func(uint32) error { return unix.EPERM }
	want(t, runOptions(t, o), CheckSeccomp, Unknown, "EPERM")
}

// TestSeccompAsksTheKernel runs the two real questions. They install
// nothing and need no privilege.
func TestSeccompAsksTheKernel(t *testing.T) {
	for _, a := range seccompActions {
		if err := realSeccompAction(a.action); err != nil {
			t.Errorf("the kernel of this host does not know the action %s: %v", a.name, err)
		}
	}
	if err := realSeccompAction(0x12340000); !errors.Is(err, unix.EOPNOTSUPP) {
		t.Errorf("an action that does not exist: %v, want EOPNOTSUPP", err)
	}
	if err := realSeccompFlag(unix.SECCOMP_FILTER_FLAG_TSYNC); err != nil {
		t.Errorf("the kernel of this host does not take the flag: %v", err)
	}
	if err := realSeccompFlag(1 << 30); !errors.Is(err, unix.EINVAL) {
		t.Errorf("a flag that does not exist: %v, want EINVAL", err)
	}
}

func TestSecurityModules(t *testing.T) {
	// AppArmor only, as on the runners of continuous integration.
	f := newFake()
	c := want(t, f.run(t), CheckLSM, Yes, "apparmor", "AppArmor enabled: Y")
	if strings.Contains(c.Detail, "never run") {
		t.Errorf("AppArmor is reported as untried: %s", c.Detail)
	}

	f = newFake()
	f.files["sys/kernel/security/lsm"] = file("lockdown,capability,yama,selinux")
	f.files["sys/fs/selinux/enforce"] = file("1")
	r := f.run(t)
	want(t, r, CheckLSM, Unknown, "never run under SELinux enforcing")
	// Advisory: a warning, never a refusal.
	if ws := r.Warnings(); len(ws) != 1 || ws[0].ID != CheckLSM {
		t.Errorf("warnings: %+v", ws)
	}
	if ps := r.Problems(policy.BackendNative); len(ps) != 0 {
		t.Errorf("an advisory check became a problem: %+v", ps)
	}

	f = newFake()
	f.files["sys/kernel/security/lsm"] = file("lockdown,capability,yama,selinux")
	f.files["sys/fs/selinux/enforce"] = file("0")
	want(t, f.run(t), CheckLSM, Yes, "SELinux permissive")

	f = newFake()
	f.files["sys/kernel/security/lsm"] = file("capability,smack")
	want(t, f.run(t), CheckLSM, Unknown, "never run under smack")

	f = newFake().without("sys/kernel/security/lsm")
	want(t, f.run(t), CheckLSM, Unknown, "could not be read")
}

func TestCorePattern(t *testing.T) {
	f := newFake()
	want(t, f.run(t), CheckCorePattern, Yes, "no handler")

	f = newFake()
	f.files["proc/sys/kernel/core_pattern"] = file("|/usr/lib/systemd/systemd-coredump %P %u %g %s %t 9223372036854775808 %h %d\n")
	r := f.run(t)
	want(t, r, CheckCorePattern, Unknown, "/usr/lib/systemd/systemd-coredump", "runs on the host", "core limit of 1")
	if ws := r.Warnings(); len(ws) != 1 || ws[0].ID != CheckCorePattern {
		t.Errorf("warnings: %+v", ws)
	}
	if ps := r.Problems(policy.BackendNative); len(ps) != 0 {
		t.Errorf("a piped core handler stops the backend: %+v", ps)
	}

	f = newFake().without("proc/sys/kernel/core_pattern")
	want(t, f.run(t), CheckCorePattern, Unknown, "could not be read")
}
