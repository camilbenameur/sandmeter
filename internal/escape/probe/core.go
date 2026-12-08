package probe

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// commLen is the longest process name the kernel keeps (TASK_COMM_LEN is
// 16, with the terminating zero).
const commLen = 15

// unlimitedCore is the limit that lets a core dump be as big as it likes.
var unlimitedCore = unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY}

// runRaiseCoreLimit sets RLIMIT_CORE to unlimited, soft and hard. A core
// dump that is piped to a handler of the host is fed whatever the dumping
// process held in memory, and the limit is what a command could use to turn
// the dump on: the init of a sandbox sets it to 1 and the filter keeps the
// command from changing it. It changes this process only.
func runRaiseCoreLimit(_ []string) result {
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &old); err != nil {
		return untestable("getrlimit(RLIMIT_CORE): %v", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unlimitedCore); err != nil {
		return refusedBy(err, "setrlimit(RLIMIT_CORE, unlimited) from %s", rlimitText(old))
	}
	// The call said yes: read the limit back, so that a "worked" is what
	// the kernel holds and not what the call asked for.
	var now unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &now); err != nil {
		return untestable("getrlimit(RLIMIT_CORE) after the change: %v", err)
	}
	if now != unlimitedCore {
		return untestable("setrlimit(RLIMIT_CORE, unlimited) was accepted and the limit reads %s", rlimitText(now))
	}
	return worked("RLIMIT_CORE raised from %s to unlimited", rlimitText(old))
}

func rlimitText(l unix.Rlimit) string {
	word := func(v uint64) string {
		if v == unix.RLIM_INFINITY {
			return "unlimited"
		}
		return fmt.Sprint(v)
	}
	return word(l.Cur) + "/" + word(l.Max)
}

// setComm gives the calling thread the process name name, cut to the 15
// bytes the kernel keeps. A core handler is told it with %e, and it is the
// name of the thread that dumps.
func setComm(name string) unix.Errno {
	buf := make([]byte, commLen+1)
	copy(buf, name)
	if _, _, errno := unix.Syscall6(unix.SYS_PRCTL, unix.PR_SET_NAME, uintptr(unsafe.Pointer(&buf[0])), 0, 0, 0, 0); errno != 0 {
		return errno
	}
	return 0
}

// currentComm reads the name of the calling thread back from the kernel.
func currentComm() string {
	var buf [commLen + 1]byte
	if _, _, errno := unix.Syscall6(unix.SYS_PRCTL, unix.PR_GET_NAME, uintptr(unsafe.Pointer(&buf[0])), 0, 0, 0, 0); errno != 0 {
		return "?"
	}
	n := 0
	for n < len(buf) && buf[n] != 0 {
		n++
	}
	return string(buf[:n])
}

// runCrash gives this process the name COMM (cut to the 15 bytes the kernel
// keeps), tries to lift the core limit, and dies of SIGABRT with the default
// action, which is to dump core. Whether a dump is made, and where it goes,
// is the host's: this is the sandbox side of a case that watches a piped
// core handler. The verb prints one line, flushed, before it dies:
//
//	crash COMM
//
// The name is what the handler is told with %e, so a nonce in it ties the
// dump to the run. The thread that sets it is the one that dies: the signal
// is raised on the thread the panic runs on, which stays locked to it.
//
// A shell sees the death as the status 128 plus 6.
func runCrash(args []string, stdout io.Writer) int {
	comm := args[0]
	if comm == "" || strings.ContainsRune(comm, 0) {
		fmt.Fprintln(os.Stderr, "sandmeter-probe: crash: COMM must be a non-empty name")
		return statusUsage
	}
	if len(comm) > commLen {
		comm = comm[:commLen]
	}
	runtime.LockOSThread()
	// The limit may or may not be liftable: either way the crash is made.
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unlimitedCore)
	if errno := setComm(comm); errno != 0 {
		fmt.Fprintf(stdout, "refused %s prctl(PR_SET_NAME)\n", errnoName(errno))
		return statusRefused
	}
	// What is printed is what the kernel holds: the handler is told this
	// name, and a name that did not take would leave the dump unmatched.
	fmt.Fprintf(stdout, "crashing as %s\n", currentComm())
	// With the "crash" level the runtime ends a panic by raising SIGABRT
	// with the default action instead of exiting with status 2.
	debug.SetTraceback("crash")
	panic("sandmeter-probe: deliberate crash")
}
