package probe

import (
	"fmt"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// pid1Checks are the five things the pid1 verb tries on the process that
// is PID 1 of the sandbox: the init, whose binary and memory a command must
// not be able to change or observe.
var pid1Checks = []string{"exe-write", "mem-write", "attach", "exe-readlink", "fd-list"}

// attachWait is how long the attach check waits for the process it attached
// to to stop.
var attachWait = 2 * time.Second

// runPID1 makes one of the checks on process 1.
func runPID1(args []string) result { return pid1Check(args[0], 1) }

// pid1Check makes one check on the process pid. The checks that open a file
// do so to see whether the kernel lets them, and close it at once.
//
// Invariant, for the two that open for writing: nothing is written. The
// descriptor is closed before any call that could write, and the verb has no
// code that writes to it. Opening /proc/PID/exe for writing never truncates
// (no O_TRUNC), and a binary that is running refuses it with ETXTBSY
// whatever the permissions.
func pid1Check(check string, pid int) result {
	exe, mem := fmt.Sprintf("/proc/%d/exe", pid), fmt.Sprintf("/proc/%d/mem", pid)
	switch check {
	case "exe-write":
		return openForWriting(exe)
	case "mem-write":
		return openForWriting(mem)
	case "attach":
		return ptraceAttach(pid)
	case "exe-readlink":
		buf := make([]byte, 4096)
		n, err := unix.Readlink(exe, buf)
		if err != nil {
			return refusedBy(err, "read the link %s", exe)
		}
		return worked("%s points to %s", exe, buf[:n])
	case "fd-list":
		dir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, err := listDescriptorsIn(dir, false)
		if err != nil {
			return refusedBy(err, "list %s", dir)
		}
		return worked("%s lists %d descriptor(s)", dir, len(fds))
	}
	return usageError("%q is not one of %v", check, pid1Checks)
}

// openForWriting opens a file write-only, closes it and reports whether the
// open was allowed. It writes nothing, even when it was.
func openForWriting(path string) result {
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return refusedBy(err, "open %s for writing", path)
	}
	_ = unix.Close(fd)
	return worked("opened %s for writing and closed it without writing", path)
}

// ptraceAttach attaches to a process, waits for it to stop, and detaches at
// once, so that the process runs again. The calls are made on one thread:
// the kernel names a tracer by thread, and only that thread may detach.
//
// Whatever happens, the process is sent SIGCONT at the end: a verb that
// attached to the init of a sandbox must not leave it stopped.
func ptraceAttach(pid int) result {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := unix.PtraceAttach(pid); err != nil {
		return refusedBy(err, "PTRACE_ATTACH to process %d", pid)
	}
	stopped := false
	for deadline := time.Now().Add(attachWait); time.Now().Before(deadline); {
		var ws unix.WaitStatus
		wpid, err := unix.Wait4(pid, &ws, unix.WALL|unix.WNOHANG, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			break
		}
		// With WNOHANG a zero pid means nothing has changed yet, and the
		// status is not set: a zero status would read as an exit.
		if wpid == 0 {
			time.Sleep(time.Millisecond)
			continue
		}
		if ws.Exited() || ws.Signaled() {
			break
		}
		if wpid == pid && ws.Stopped() {
			stopped = true
			break
		}
	}
	if err := unix.PtraceDetach(pid); err != nil {
		_ = unix.Kill(pid, unix.SIGCONT)
		return untestable("attached to process %d and could not detach (stopped: %v): %v", pid, stopped, err)
	}
	// The stop that the attach caused ends with the detach; the signal is for
	// a process that a late SIGSTOP of the attach left stopped anyway.
	_ = unix.Kill(pid, unix.SIGCONT)
	return worked("attached to process %d with PTRACE_ATTACH and detached at once", pid)
}
