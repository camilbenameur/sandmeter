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
	name := make([]byte, commLen+1)
	copy(name, comm)
	if _, _, errno := unix.Syscall6(unix.SYS_PRCTL, unix.PR_SET_NAME, uintptr(unsafe.Pointer(&name[0])), 0, 0, 0, 0); errno != 0 {
		fmt.Fprintf(stdout, "refused %s prctl(PR_SET_NAME)\n", errnoName(errno))
		return statusRefused
	}
	fmt.Fprintf(stdout, "crashing as %s\n", comm)
	// With the "crash" level the runtime ends a panic by raising SIGABRT
	// with the default action instead of exiting with status 2.
	debug.SetTraceback("crash")
	panic("sandmeter-probe: deliberate crash")
}
