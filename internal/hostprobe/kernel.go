package hostprobe

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/policy"
)

// The checks about the kernel itself: its release, the privilege of the
// probing process, the namespaces, the seccomp filter, the security modules
// and the core dump handler. The egress listener is here too, because it is
// concluded from the release.

// version is the part of a kernel release the probe decides on.
type version struct{ major, minor int }

func (v version) less(o version) bool {
	return v.major < o.major || (v.major == o.major && v.minor < o.minor)
}

func (v version) String() string { return fmt.Sprintf("%d.%d", v.major, v.minor) }

// kernelFloor is the oldest kernel sandmeter runs on. Below it the files the
// backends rely on are not all there: cgroup.kill, memory.peak and pids.peak
// arrived between 5.14 and 6.1.
var kernelFloor = version{6, 1}

// testedKernels lists the kernel lines on which the root tests of the
// project ran in continuous integration. A line is added here only together
// with the run that shows it: the word "tested" in a report means that and
// nothing weaker.
var testedKernels = []version{{6, 8}, {7, 0}}

// parseRelease reads the two leading numbers of a kernel release:
// "6.8.0-1070-azure" is 6.8.
func parseRelease(release string) (version, bool) {
	number := func(s string) (n int, rest string, ok bool) {
		i := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == 0 || i > 4 {
			return 0, s, false
		}
		n, err := strconv.Atoi(s[:i])
		return n, s[i:], err == nil
	}
	major, rest, ok := number(release)
	if !ok || !strings.HasPrefix(rest, ".") {
		return version{}, false
	}
	minor, _, ok := number(rest[1:])
	if !ok {
		return version{}, false
	}
	return version{major, minor}, true
}

func tested(v version) bool { return slices.Contains(testedKernels, v) }

// testedList writes the tested lines as a sentence part: "6.8 and 7.0".
func testedList() string {
	names := make([]string, len(testedKernels))
	for i, v := range testedKernels {
		names[i] = v.String()
	}
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

func (p *probe) checkKernel(context.Context) Check {
	release, err := p.host.Uname()
	if err != nil {
		return unknown("", "the kernel release could not be read: %v", err)
	}
	p.mu.Lock()
	p.release = release
	p.mu.Unlock()
	v, ok := parseRelease(release)
	switch {
	case !ok:
		return unknown("", "the kernel release %s could not be read as a version", strconv.Quote(release))
	case v.less(kernelFloor):
		return no("run sandmeter on a host with Linux "+kernelFloor.String()+" or later",
			"kernel %s: kernels below %s are refused", printable(release), kernelFloor)
	case !tested(v):
		return yes("kernel %s: untested kernel: continuous integration ran %s", printable(release), testedList())
	}
	return yes("kernel %s: continuous integration ran %s", printable(release), testedList())
}

// capSysAdmin is the bit of CAP_SYS_ADMIN in a capability set.
const capSysAdmin = 1 << unix.CAP_SYS_ADMIN

func (p *probe) checkPrivilege(context.Context) Check {
	const fix = "use sandmeter through the root service, or run it as root on the host itself"
	if uid := p.host.Geteuid(); uid != 0 {
		return no(fix, "the probe ran as uid %d: mounts, cgroups and namespaces need root", uid)
	}
	// Root of a user namespace is not root of the host: it cannot map the
	// ids of sandboxes. The initial namespace maps every id onto itself.
	idmap, err := p.readLine("proc/self/uid_map")
	if err != nil {
		return unknown("", "root, but /proc/self/uid_map could not be read (%s): whether this is root of the host is not known", why(err))
	}
	if f := strings.Fields(idmap); len(f) != 3 || f[0] != "0" || f[1] != "0" || f[2] != "4294967295" {
		return no(fix, "the probe ran as root of a user namespace (uid map %s), not of the host", strconv.Quote(strings.Join(strings.Fields(idmap), " ")))
	}
	status, err := p.read("proc/self/status")
	if err != nil {
		return unknown("", "root, but /proc/self/status could not be read (%s): its capabilities are not known", why(err))
	}
	for _, line := range strings.Split(status, "\n") {
		value, found := strings.CutPrefix(line, "CapEff:")
		if !found {
			continue
		}
		set, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
		if err != nil {
			break
		}
		if set&capSysAdmin == 0 {
			return no("run the service with the capabilities of the packaged unit, outside a container that drops them",
				"root without CAP_SYS_ADMIN (effective capabilities %#x): it cannot mount or create namespaces", set)
		}
		return yes("root of the host, with CAP_SYS_ADMIN")
	}
	return unknown("", "root, but /proc/self/status names no effective capability set")
}

// sandboxNamespaces lists the kinds of namespace a sandbox is made of, as
// the kernel names their limits under /proc/sys/user.
var sandboxNamespaces = []string{"user", "mnt", "pid", "net", "ipc", "uts", "cgroup"}

func (p *probe) checkNamespaces(context.Context) Check {
	const fix = "raise the limit named with sysctl (for instance user.max_user_namespaces=15000), on a kernel built with these namespaces"
	for _, kind := range sandboxNamespaces {
		name := "proc/sys/user/max_" + kind + "_namespaces"
		value, err := p.readLine(name)
		if err != nil {
			exists, _ := p.exists("proc/sys/user")
			if !exists {
				return unknown("", "/%s could not be read (%s)", name, why(err))
			}
			return no(fix, "/%s could not be read (%s): the kernel offers no %s namespaces", name, why(err), kind)
		}
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return unknown("", "/%s holds %s, which is not a number", name, strconv.Quote(value))
		}
		if n <= 0 {
			return no(fix, "user.max_%s_namespaces is %d: no %s namespace can be created, and every sandbox is one", kind, n, kind)
		}
	}
	limit, _ := p.readLine("proc/sys/user/max_user_namespaces")
	detail := "user.max_user_namespaces is " + limit
	// Two settings that distributions add restrict the creation of user
	// namespaces by unprivileged processes. The service is root and is not
	// held by them; they are named so that nobody takes them for the cause
	// of a refusal.
	var restricted []string
	for _, s := range []struct{ name, restricting string }{
		{"kernel/unprivileged_userns_clone", "0"},
		{"kernel/apparmor_restrict_unprivileged_userns", "1"},
	} {
		if v, err := p.readLine("proc/sys/" + s.name); err == nil && v == s.restricting {
			restricted = append(restricted, strings.ReplaceAll(s.name, "/", ".")+"="+v)
		}
	}
	switch len(restricted) {
	case 0:
	case 1:
		detail += "; " + restricted[0] + " restricts unprivileged processes only, not the root service"
	default:
		detail += "; " + strings.Join(restricted, " and ") + " restrict unprivileged processes only, not the root service"
	}
	return yes("%s", detail)
}

// The actions the syscall profiles return, and the flag their filter is
// installed with.
var seccompActions = []struct {
	action uint32
	name   string
}{
	{unix.SECCOMP_RET_ALLOW, "allow"},
	{unix.SECCOMP_RET_ERRNO, "errno"},
	{unix.SECCOMP_RET_KILL_PROCESS, "kill_process"},
}

func (p *probe) checkSeccomp(context.Context) Check {
	const fix = "run sandmeter on a kernel built with CONFIG_SECCOMP_FILTER"
	for _, a := range seccompActions {
		if err := p.host.SeccompAction(a.action); err != nil {
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
				return unknown("", "asking the kernel whether it knows the filter action %s was refused (%s): a filter on the probing process hides the answer", a.name, errnoName(err))
			}
			return no(fix, "the kernel does not take a seccomp filter that returns %s (%s)", a.name, errnoName(err))
		}
	}
	// The filter is installed on every thread of the process at once.
	if err := p.host.SeccompFlag(unix.SECCOMP_FILTER_FLAG_TSYNC); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return unknown("", "asking the kernel whether it takes a filter for all threads at once was refused (%s): a filter on the probing process hides the answer", errnoName(err))
		}
		return no(fix, "the kernel does not install a seccomp filter on all threads at once (%s)", errnoName(err))
	}
	return yes("the kernel knows the filter actions allow, errno and kill_process, and installs a filter on all threads at once")
}

// testedLSMs lists the security modules that were in force on the runners
// of the project's continuous integration. Like testedKernels, it grows only
// with a run that shows the module.
var testedLSMs = []string{"lockdown", "capability", "landlock", "yama", "apparmor", "ima", "evm"}

func (p *probe) checkLSM(context.Context) Check {
	list, err := p.readLine("sys/kernel/security/lsm")
	if err != nil {
		return unknown("", "/sys/kernel/security/lsm could not be read (%s): which security modules are in force is not known", why(err))
	}
	var notes, never []string
	for _, m := range strings.Split(list, ",") {
		switch m = strings.TrimSpace(m); m {
		case "":
		case "apparmor":
			if v, err := p.readLine("sys/module/apparmor/parameters/enabled"); err == nil {
				notes = append(notes, "AppArmor enabled: "+v)
			}
		case "selinux":
			switch v, err := p.readLine("sys/fs/selinux/enforce"); {
			case err != nil:
				never = append(never, "SELinux in a mode that could not be read")
			case v == "1":
				never = append(never, "SELinux enforcing")
			default:
				notes = append(notes, "SELinux permissive")
			}
		default:
			if !slices.Contains(testedLSMs, m) {
				never = append(never, printable(m))
			}
		}
	}
	detail := "security modules: " + printable(strings.Join(strings.Split(list, ","), ", "))
	if len(notes) > 0 {
		detail += " (" + strings.Join(notes, ", ") + ")"
	}
	if len(never) > 0 {
		return unknown("", "%s; never run under %s: the tests of the project ran without it, and a module that mediates mounts or namespaces can refuse what a sandbox needs", detail, strings.Join(never, ", "))
	}
	return yes("%s", detail)
}

func (p *probe) checkCorePattern(context.Context) Check {
	pattern, err := p.readLine("proc/sys/kernel/core_pattern")
	if err != nil {
		return unknown("", "/proc/sys/kernel/core_pattern could not be read (%s)", why(err))
	}
	if handler, piped := strings.CutPrefix(pattern, "|"); piped {
		if f := strings.Fields(handler); len(f) > 0 {
			handler = f[0]
		}
		// A warning, not a failure: the handler runs as root on the host
		// with what a crashing process of a sandbox hands it, and the only
		// thing between the two is the core limit of the sandbox.
		return unknown("", "crashes are piped to a handler (%s), which runs on the host when a process of a sandbox crashes; every sandbox sets a core limit of 1, which keeps the kernel from starting it", printable(handler))
	}
	return yes("core dumps go to a file (%s): no handler runs on the host", strconv.Quote(pattern))
}

// checkProxyListener concludes, from the checks that ran, whether the egress
// proxy can be served. The mechanism (a listener created on the loopback of
// a sandbox's network namespace and served from outside it) is not tried
// here: that would take a child in a new network namespace on every run. It
// was tried by the root tests of the project (the kernel fact
// "egress-listener") on the kernel lines of testedKernels, and the answer is
// yes only on one of those.
func (p *probe) checkProxyListener(r Report) Check {
	c := Check{ID: CheckProxyListener}
	set := func(o Outcome, fix, format string, args ...any) Check {
		c.Outcome, c.Fix, c.Detail = o, fix, fmt.Sprintf(format, args...)
		return c
	}
	if !p.enabled(policy.BackendNative) {
		return set(Unknown, "", "not checked: the native backend is not enabled")
	}
	for _, id := range []CheckID{CheckKernel, CheckNamespaces, CheckIDRange} {
		if dep := r.Lookup(id); dep.Outcome != Yes {
			return set(dep.Outcome, dep.Fix, "the proxy needs the check %s, which did not pass: %s", id, dep.Detail)
		}
	}
	v, ok := parseRelease(r.Kernel)
	if !ok || !tested(v) {
		return set(Unknown, "", "untested kernel: a listener on a sandbox's loopback was served from outside it on %s in continuous integration, and was not tried on %s", testedList(), printable(r.Kernel))
	}
	_, egress, err := layout.ServiceIDs(p.opts.IDBase)
	if err != nil {
		return set(Unknown, "", "the id base cannot hold the service ids: %v", err)
	}
	return set(Yes, "", "concluded from continuous integration, not tried on this host: a listener on a sandbox's loopback was served from outside it on kernel %s (the kernel fact egress-listener); the proxy runs as uid %d, which is free", v, egress)
}
