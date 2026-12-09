//go:build linux

package native

import (
	"debug/elf"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/policy"
)

// Facts about the host and about the running program that decide whether a
// sandbox can be made at all. Start asks them before it makes anything, so
// that a host or a build that cannot run a command is refused once, with the
// remedy, and not by the first command that fails halfway through.

// corePatternFile is the kernel's setting that says where a crashed process
// dumps its core.
const corePatternFile = "/proc/sys/kernel/core_pattern"

// readCorePattern reads kernel.core_pattern.
func readCorePattern() (string, error) {
	b, err := os.ReadFile(corePatternFile)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\n"), nil
}

// pipesCores says whether a core pattern hands the dump to a program: the
// kernel takes a pattern that starts with a vertical bar for a command line.
func pipesCores(pattern string) bool {
	return strings.HasPrefix(strings.TrimLeft(pattern, " \t"), "|")
}

// checkCoreHandler refuses the syscall profile "off" on a host whose core
// pattern pipes dumps to a program.
//
// Invariant: no process of a sandbox can start the host's core handler. The
// handler runs as root of the host and is handed the memory of the crashed
// process, which a command shapes as it likes. What keeps it from running is
// a core size limit of 1: the kernel aborts a piped dump under that limit and
// starts the handler for 0 and for no limit. The init and the second stage
// set the limit to 1, but a command may lower it to 0 with setrlimit, and
// only the filter of the profiles "default" and "compat" refuses that call
// for this resource. Without a filter nothing does, so there the host must
// have no handler to start.
func checkCoreHandler(profile string, read func() (string, error)) error {
	if profile != policy.ProfileOff {
		return nil
	}
	pattern, err := read()
	if err != nil {
		return fmt.Errorf("%w: the syscall profile %q needs a host whose kernel.core_pattern does not pipe crashes to a program, and %s could not be read (%v): use the profile %q or %q", sandbox.ErrUnsupported, profile, corePatternFile, err, policy.ProfileDefault, policy.ProfileCompat)
	}
	if pipesCores(pattern) {
		return fmt.Errorf("%w: the syscall profile %q lets a command lower its core size limit, and kernel.core_pattern pipes crashes to a program that runs as root on the host (%q): use the profile %q or %q, or set a pattern that names a file (sysctl -w kernel.core_pattern=core, and in /etc/sysctl.d to keep it)", sandbox.ErrUnsupported, profile, pattern, policy.ProfileDefault, policy.ProfileCompat)
	}
	return nil
}

// hostLimitReader reads one of the host's user limits (a file of
// /proc/sys/user) by its name.
type hostLimitReader func(name string) (int64, error)

// inotifyShares reads the host's inotify limits and returns the share of
// each that a sandbox is given for the sandbox budget. A host whose limits are
// too low to share is refused with errInotifyHostLimit and the value to set.
func inotifyShares(read hostLimitReader, budget int) (instances, watches int64, err error) {
	hostInstances, err := read("max_inotify_instances")
	if err != nil {
		return 0, 0, fmt.Errorf("read the host's inotify limits: %w", err)
	}
	hostWatches, err := read("max_inotify_watches")
	if err != nil {
		return 0, 0, fmt.Errorf("read the host's inotify limits: %w", err)
	}
	if instances, err = inotifyShare("fs.inotify.max_user_instances", hostInstances, budget); err != nil {
		return 0, 0, err
	}
	if watches, err = inotifyShare("fs.inotify.max_user_watches", hostWatches, budget); err != nil {
		return 0, 0, err
	}
	return instances, watches, nil
}

// checkProgramBuild says whether the running program can be the init of a
// sandbox: it must be able to change the credentials of every thread, and it
// must be a static executable, because the second stage runs the same file
// inside the image's root, where no loader or library of the host is.
//
// A build with cgo fails the first test, and any build that links dynamically
// the second. Both used to show up only when the first command started.
func checkProgramBuild() error {
	// getpid on every thread changes nothing: it is the cheapest call that
	// the runtime refuses, with ENOTSUP, in a program that has cgo.
	if err := allThreads(unix.SYS_GETPID, 0, 0, 0); err != nil {
		return fmt.Errorf("%w: %w", sandbox.ErrUnsupported, err)
	}
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return fmt.Errorf("open the running program: %w", err)
	}
	defer f.Close()
	dynamic, err := hasInterpreter(f)
	if err != nil {
		return fmt.Errorf("read the running program: %w", err)
	}
	if dynamic {
		return fmt.Errorf("%w: the running program is linked dynamically, and its second stage runs inside the image's root where its loader is not: build it with CGO_ENABLED=0", sandbox.ErrUnsupported)
	}
	return nil
}

// hasInterpreter says whether an ELF file asks for a dynamic loader, which a
// program header of type PT_INTERP does. A file that is not ELF is an error:
// the init is an executable of the host's own format.
func hasInterpreter(r io.ReaderAt) (bool, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return false, fmt.Errorf("not an ELF executable: %w", err)
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return true, nil
		}
	}
	return false, nil
}
