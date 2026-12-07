package hostprobe

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"strconv"
	"strings"
)

// The checks about the cgroup hierarchy. They only read: whether a group
// can really be created is found out by the service when it creates one.

// cgroupRoot is where the unified hierarchy is mounted, as the file-system
// seam names it.
const cgroupRoot = "sys/fs/cgroup"

const (
	fixUnified  = "boot the host with the unified cgroup hierarchy (systemd.unified_cgroup_hierarchy=1 on the kernel command line)"
	fixParent   = "give the cgroup parent as a path below /sys/fs/cgroup, written without a leading or trailing slash, an empty element, \".\" or \"..\" (for example system.slice/sandmeterd.service), or leave it empty to use the cgroup of the service"
	fixDelegate = "run the service under the packaged unit, which sets Delegate=yes; elsewhere, enable the controller in cgroup.subtree_control of every group above the service's"
)

// cgroupView is what the checks about cgroups share: the hierarchy as it
// was read once.
type cgroupView struct {
	// unified is true when the root of a cgroup v2 hierarchy was found, and
	// err says why its controllers could not be read otherwise.
	unified bool
	err     error
	// root holds the controllers of the root group.
	root map[string]bool
	// parent is the group the service creates its groups under, as a path
	// below the root ("" for the root itself), and parentErr why it could
	// not be worked out.
	parent    string
	parentErr error
	// parentInvalid is true when parentErr is a fact about the value given
	// (it is not a path below the root), not a failure to read.
	parentInvalid bool
	// base is the nearest group at or above parent that exists, and
	// controllers what is available to it: the controllers its own parent
	// passes down.
	base        string
	controllers map[string]bool
	// own is the cgroup of the probing process, and ownErr why it is not
	// known.
	own    string
	ownErr error
}

// cgroupDir returns the name of a group for the file-system seam.
func cgroupDir(rel string) string { return path.Join(cgroupRoot, rel) }

// showGroup returns the name of a group for a person.
func showGroup(rel string) string {
	if rel == "" {
		return "the root group"
	}
	return printable("/" + cgroupDir(rel))
}

func (p *probe) controllersOf(rel string) (map[string]bool, error) {
	s, err := p.read(path.Join(cgroupDir(rel), "cgroup.controllers"))
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, c := range strings.Fields(s) {
		set[c] = true
	}
	return set, nil
}

// ownCgroup reads the cgroup of the probing process in the unified
// hierarchy: the line "0::/path" of /proc/self/cgroup.
func (p *probe) ownCgroup() (string, error) {
	s, err := p.read("proc/self/cgroup")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(s, "\n") {
		if rel, found := strings.CutPrefix(line, "0::"); found {
			rel = strings.Trim(path.Clean("/"+rel), "/")
			if rel != "" && !fs.ValidPath(rel) {
				break
			}
			return rel, nil
		}
	}
	return "", errors.New("no line of the unified hierarchy in /proc/self/cgroup")
}

func (p *probe) readCgroups() cgroupView {
	var v cgroupView
	v.root, v.err = p.controllersOf("")
	v.unified = v.err == nil
	v.own, v.ownErr = p.ownCgroup()
	if !v.unified {
		return v
	}

	switch parent := p.opts.CgroupParent; {
	case parent == "":
		v.parent, v.parentErr = v.own, v.ownErr
	case !fs.ValidPath(parent) || parent == ".":
		v.parentErr = errors.New("the cgroup parent " + strconv.Quote(parent) + " is not a path below the cgroup root")
		v.parentInvalid = true
	default:
		v.parent = parent
	}
	if v.parentErr != nil {
		return v
	}
	// Walk up to the nearest group that exists. The root always does.
	for v.base = v.parent; ; v.base = path.Dir(v.base) {
		if v.base == "." {
			v.base = ""
		}
		set, err := p.controllersOf(v.base)
		if err == nil {
			v.controllers = set
			return v
		}
		if v.base == "" {
			v.parentErr = err
			return v
		}
	}
}

func (p *probe) checkCgroupV2(context.Context) Check {
	v := p.cgroups()
	switch {
	case errors.Is(v.err, fs.ErrNotExist):
		return no(fixUnified, "no cgroup v2 hierarchy at /%s: cgroup.controllers is missing there", cgroupRoot)
	case v.err != nil:
		return unknown("", "/%s/cgroup.controllers could not be read (%s)", cgroupRoot, why(v.err))
	case v.parentInvalid:
		return no(fixParent, "%s", v.parentErr)
	case v.parentErr != nil:
		return unknown("", "the cgroup of the service is not known: %s", why(v.parentErr))
	}
	if st, err := p.host.Statfs("/" + cgroupRoot); err == nil && st.ReadOnly {
		return no("run sandmeter where the cgroup hierarchy is writable: on the host itself, or in a container that was given a writable one",
			"/%s is mounted read-only: no group can be created for a sandbox", cgroupRoot)
	}
	if v.base != "" {
		// Only a group of type "domain" holds a subtree with the memory
		// controller; the root has no such file and is always one.
		if kind, err := p.readLine(path.Join(cgroupDir(v.base), "cgroup.type")); err == nil && kind != "domain" {
			return no("give the service a cgroup of its own, as the packaged unit does",
				"%s is a cgroup of type %q: it cannot hold the groups of sandboxes, which need the memory controller", showGroup(v.base), kind)
		}
		// Commands are stopped through cgroup.kill, which every group but
		// the root has on the kernels sandmeter accepts.
		if ok, err := p.exists(path.Join(cgroupDir(v.base), "cgroup.kill")); err == nil && !ok {
			return no("run sandmeter on a host with Linux "+kernelFloor.String()+" or later",
				"%s has no cgroup.kill: the processes of a command could not be stopped as one", showGroup(v.base))
		}
	}
	if v.base == v.parent {
		return yes("unified hierarchy; the groups of sandboxes go under %s", showGroup(v.parent))
	}
	return yes("unified hierarchy; the groups of sandboxes go under %s, which does not exist yet and is created under %s", showGroup(v.parent), showGroup(v.base))
}

// checkController returns the check of one controller: it must be offered
// by the kernel to the unified hierarchy, and passed down to the group the
// service works in.
func (p *probe) checkController(name string) func(context.Context) Check {
	return func(context.Context) Check {
		v := p.cgroups()
		switch {
		case errors.Is(v.err, fs.ErrNotExist):
			return no(fixUnified, "no cgroup v2 hierarchy at /%s: the %s controller cannot be used", cgroupRoot, name)
		case v.err != nil:
			return unknown("", "/%s/cgroup.controllers could not be read (%s)", cgroupRoot, why(v.err))
		case !v.root[name]:
			return no("boot without cgroup_disable="+name+" and with the unified hierarchy, so that no cgroup v1 hierarchy holds the controller",
				"the %s controller is not in /%s/cgroup.controllers: the kernel has it off, or a cgroup v1 hierarchy holds it", name, cgroupRoot)
		case v.parentInvalid:
			return no(fixParent, "the %s controller cannot be looked for: %s", name, v.parentErr)
		case v.parentErr != nil:
			return unknown("", "the cgroup of the service is not known: %s", why(v.parentErr))
		case !v.controllers[name]:
			return no(fixDelegate, "the %s controller is not passed down to %s: it is missing from its cgroup.controllers", name, showGroup(v.base))
		}
		return yes("the %s controller is available to %s", name, showGroup(v.base))
	}
}

// groupWith returns a group, other than the root, in which the files of a
// controller can be looked for: the group the service works in, or else the
// one of the probing process. The root group has none of these files. ok is
// false when neither group has the controller.
func (v cgroupView) groupWith(controller string, p *probe) (rel string, ok bool) {
	if v.parentErr == nil && v.base != "" && v.controllers[controller] {
		return v.base, true
	}
	if v.ownErr == nil && v.own != "" {
		if set, err := p.controllersOf(v.own); err == nil && set[controller] {
			return v.own, true
		}
	}
	return "", false
}

// hasSwap reports whether the host has swap space in use, from /proc/swaps:
// a header line, then one line per area.
func (p *probe) hasSwap() (bool, error) {
	s, err := p.read("proc/swaps")
	if err != nil {
		return false, err
	}
	areas := 0
	for i, line := range strings.Split(s, "\n") {
		if i > 0 && strings.TrimSpace(line) != "" {
			areas++
		}
	}
	return areas > 0, nil
}

func (p *probe) checkSwap(context.Context) Check {
	v := p.cgroups()
	switch {
	case errors.Is(v.err, fs.ErrNotExist):
		return no(fixUnified, "swap use is not limited: no cgroup v2 hierarchy at /%s", cgroupRoot)
	case v.err != nil:
		return unknown("", "/%s/cgroup.controllers could not be read (%s)", cgroupRoot, why(v.err))
	}
	group, found := v.groupWith("memory", p)
	if !found {
		return unknown(fixDelegate, "no group with the memory controller is in sight to look for memory.swap.max in: whether swap can be refused to a sandbox is not known")
	}
	file := path.Join(cgroupDir(group), "memory.swap.max")
	switch ok, err := p.exists(file); {
	case err != nil:
		return unknown("", "/%s could not be examined (%s)", file, why(err))
	case ok:
		return yes("memory.swap.max is there (%s): swap can be refused to a sandbox", showGroup(group))
	}
	// Without the file the kernel does not account swap per group. That
	// leaves a memory limit whole only on a host that has no swap at all.
	const fix = "turn swap off (swapoff -a), or boot a kernel that accounts swap per cgroup"
	switch swap, err := p.hasSwap(); {
	case err != nil:
		return unknown(fix, "swap use is not limited: memory.swap.max is missing in %s, and /proc/swaps could not be read (%s) to see whether the host has swap", showGroup(group), why(err))
	case swap:
		return no(fix, "swap use is not limited: memory.swap.max is missing in %s and the host has swap, so a memory limit does not bound what a sandbox pushes out to it", showGroup(group))
	}
	return yes("memory.swap.max is missing in %s, and the host has no swap: there is nothing to refuse", showGroup(group))
}

func (p *probe) checkCounters(context.Context) Check {
	v := p.cgroups()
	switch {
	case errors.Is(v.err, fs.ErrNotExist):
		return no(fixUnified, "no cgroup v2 hierarchy at /%s: receipts carry no peak counters", cgroupRoot)
	case v.err != nil:
		return unknown("", "/%s/cgroup.controllers could not be read (%s)", cgroupRoot, why(v.err))
	}
	var missing, unseen []string
	for _, c := range []struct{ controller, file string }{{"memory", "memory.peak"}, {"pids", "pids.peak"}} {
		group, found := v.groupWith(c.controller, p)
		if !found {
			unseen = append(unseen, c.file)
			continue
		}
		if ok, err := p.exists(path.Join(cgroupDir(group), c.file)); err != nil {
			unseen = append(unseen, c.file)
		} else if !ok {
			missing = append(missing, c.file)
		}
	}
	switch {
	case len(missing) > 0:
		return no("run sandmeter on a host with Linux "+kernelFloor.String()+" or later",
			"the kernel does not provide %s: receipts carry no value for it, never a zero", strings.Join(missing, " and "))
	case len(unseen) > 0:
		return unknown("", "no group with the controller is in sight to look for %s in", strings.Join(unseen, " and "))
	}
	return yes("the kernel provides memory.peak and pids.peak")
}
