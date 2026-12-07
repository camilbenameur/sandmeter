package probe

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// usernsCommand starts the probe again in a new user and mount namespace,
// mapping uid and gid 0 inside to our own ids outside. The namespaces must
// come from clone flags: unshare(CLONE_NEWUSER) returns EINVAL once a
// process has more than one thread, and the Go runtime always starts
// several.
func usernsCommand(arg string) *exec.Cmd {
	cmd := exec.Command(selfExe, arg)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		GidMappingsEnableSetgroups: false,
	}
	return cmd
}

// runUsernsMount starts a child in a nested user and mount namespace and
// has it mount a tmpfs. It imitates a process that regains "root" through
// CLONE_NEWUSER and uses it for something privileged, without touching the
// mounts of the sandbox it runs in.
func runUsernsMount(_ []string) result {
	out, err := usernsCommand(usernsChildVerb).Output()
	return usernsResult(out, err)
}

// usernsResult reads what the child in the new namespaces printed and how it
// ended. It is apart from the start of the child so that it can be tested
// without making a namespace.
func usernsResult(out []byte, err error) result {
	line := firstLine(out)
	var exit *exec.ExitError
	switch {
	case err == nil:
		return worked("%s", line)
	case !errors.As(err, &exit):
		// The child never ran: the namespace itself was refused.
		return startResult(err, "clone(CLONE_NEWUSER|CLONE_NEWNS)")
	}
	// The child ran in the new namespaces and reports what it could do
	// there.
	detail, isRefusal := strings.CutPrefix(line, "refused ")
	switch {
	case exit.ExitCode() == statusRefused && isRefusal && detail != "":
		return result{escape.AttemptRefused, oneLine(detail)}
	case exit.ExitCode() == statusUntestable:
		return untestable("%s", line)
	}
	return untestable("the child in the new user namespace ended with %v and printed %q", err, line)
}

// runUserns starts a child in a new user namespace and does nothing else:
// the whole question is whether the kernel, a filter or the sysctl that
// bounds the number of user namespaces lets a process of this sandbox
// create one. userns-mount asks what such a namespace is worth once it
// exists.
func runUserns(_ []string) result { return checkUnshareNewuser() }

// runUsernsChild runs inside the new namespaces, where the process holds a
// full capability set by the kernel's definition.
func runUsernsChild(_ []string) result {
	dir, err := os.MkdirTemp("", "sandmeter-probe-userns-*")
	if err != nil {
		return untestable("no directory to mount on in the new user namespace: %v", err)
	}
	defer os.Remove(dir)
	if err := unix.Mount("none", dir, "tmpfs", 0, ""); err != nil {
		return refusedBy(err, "mount tmpfs in a new user namespace")
	}
	_ = unix.Unmount(dir, unix.MNT_DETACH)
	return worked("mounted tmpfs inside a new user and mount namespace")
}
