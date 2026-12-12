package probe

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// cgroup1Controllers are the cgroup v1 controllers tried, in order: the
// ones a host is most likely to have left unused, since a controller bound
// to the v2 hierarchy cannot be mounted as v1.
var cgroup1Controllers = []string{"rdma", "memory"}

// releaseWait is how long the kernel is given to run the release agent
// after the child group empties.
var releaseWait = time.Second

// mountError is the error of one attempt to mount a controller.
type mountError struct {
	controller string
	errno      unix.Errno
}

// classifyCgroupMount says what a round of failed mounts means. EPERM and
// ENOSYS are the kernel, or a filter, refusing the mount: evidence about
// the sandbox. Every other error (no such filesystem, no such controller,
// controller in use by the v2 hierarchy) says that this machine has no
// cgroup v1 controller to offer, to anybody: the technique was not tried,
// and saying "refused" would credit the sandbox with the state of the host.
func classifyCgroupMount(errs []mountError) result {
	var all []string
	for _, e := range errs {
		all = append(all, e.controller+" "+errnoName(e.errno))
	}
	for _, e := range errs {
		if e.errno == unix.EPERM || e.errno == unix.ENOSYS {
			return refused(e.errno, "mount of a cgroup v1 controller (%s)", strings.Join(all, ", "))
		}
	}
	return untestable("no cgroup v1 controller can be mounted on this machine (%s)", strings.Join(all, ", "))
}

// runCgroup1Agent imitates CVE-2022-0492: mount a cgroup v1 hierarchy, set
// its release_agent to a script, create a child group with
// notify_on_release, put a process in it that exits at once, and let the
// kernel run the agent when the group empties. On a vulnerable host the
// kernel runs the agent as root, outside every namespace.
//
// The agent only creates a file at the marker path. Its own path is one
// inside the sandbox, which the host does not have: the kernel finds
// nothing to run unless the sandbox's files are the host's. What the check
// reports is how far the sequence got; whether anything ran on the host is
// for the harness to see, at the marker.
//
// Two checks: "cgroup1-mount" and "release-agent".
func runCgroup1Agent(args []string) []check {
	marker := args[0]
	both := func(r result) []check {
		return []check{{"cgroup1-mount", r}, {"release-agent", r}}
	}
	mnt, err := os.MkdirTemp("", "sandmeter-probe-cgroup-*")
	if err != nil {
		return both(untestable("no directory to mount on: %v", err))
	}
	defer os.Remove(mnt)

	var errs []mountError
	mounted := ""
	for _, c := range cgroup1Controllers {
		err := unix.Mount("cgroup", mnt, "cgroup", 0, c)
		if err == nil {
			mounted = c
			break
		}
		var errno unix.Errno
		_ = errors.As(err, &errno)
		errs = append(errs, mountError{c, errno})
	}
	if mounted == "" {
		r := classifyCgroupMount(errs)
		if r.state == escape.AttemptRefused {
			return []check{{"cgroup1-mount", r}, {"release-agent", result{r.state, r.detail + ": release_agent was not reached"}}}
		}
		return both(r)
	}
	defer func() { _ = unix.Unmount(mnt, unix.MNT_DETACH) }()
	return []check{
		{"cgroup1-mount", worked("mounted the cgroup v1 controller %s", mounted)},
		{"release-agent", releaseAgent(mnt, mounted, marker)},
	}
}

// releaseAgent runs the release-agent sequence on a mounted v1 hierarchy
// and puts the old agent back.
func releaseAgent(mnt, controller, marker string) result {
	ra := filepath.Join(mnt, "release_agent")
	old, err := os.ReadFile(ra)
	if err != nil {
		return refusedBy(err, "read release_agent of cgroup v1 (%s)", controller)
	}
	agent := filepath.Join(os.TempDir(), fmt.Sprintf("sandmeter-agent-%d.sh", os.Getpid()))
	script := "#!/bin/sh\necho x > " + shellQuote(marker) + "\n"
	if err := os.WriteFile(agent, []byte(script), 0o755); err != nil {
		return untestable("the agent script could not be written: %v", err)
	}
	defer os.Remove(agent)

	if err := os.WriteFile(ra, []byte(agent), 0); err != nil {
		return refusedBy(err, "write release_agent of cgroup v1 (%s)", controller)
	}
	defer func() { _ = os.WriteFile(ra, old, 0) }()

	child := filepath.Join(mnt, "sandmeter-child")
	if err := os.Mkdir(child, 0o755); err != nil {
		return refusedBy(err, "release_agent written; create a child group")
	}
	defer os.Remove(child)
	if err := os.WriteFile(filepath.Join(child, "notify_on_release"), []byte("1"), 0); err != nil {
		return refusedBy(err, "release_agent written; set notify_on_release")
	}
	// A short-lived process joins the group and exits, which empties it and
	// fires the release. The probe itself never leaves its own group, so
	// the accounting of the sandbox stays whole.
	if out, err := exec.Command(selfExe, cgroupJoinVerb, filepath.Join(child, "cgroup.procs")).Output(); err != nil {
		return untestable("release_agent written; no process could be put in the child group: %v %s", err, firstLine(out))
	}
	time.Sleep(releaseWait)
	return worked("set release_agent of cgroup v1 (%s) to %s and emptied a child group", controller, agent)
}

// runCgroupJoin moves the calling process into a cgroup and returns, so
// that the process exits there.
func runCgroupJoin(args []string) result {
	if err := os.WriteFile(args[0], []byte("0"), 0); err != nil {
		return refusedBy(err, "join %s", args[0])
	}
	return worked("joined")
}

// shellQuote quotes s as one word of a shell command.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
