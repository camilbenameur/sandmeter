package probe

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// selfExe is the path by which the probe starts itself again: the file it
// was started from, as the kernel names it. The link /proc/self/exe would
// do in most places and is the fallback; it is not the first choice because
// a security module may refuse to execute through that link in a process
// that has just entered a user namespace, and the refusal would then be
// taken for the namespace's.
var selfExe = func() string {
	if path, err := os.Executable(); err == nil {
		return path
	}
	return "/proc/self/exe"
}()

// checkDeadline bounds one check. Each is a few system calls; one that is
// still running after this long is stuck, and it is killed rather than
// waited for.
var checkDeadline = 5 * time.Second

// syscallCheck is one check of the "syscalls" verb.
type syscallCheck struct {
	name string
	run  func() result
}

// syscallChecks is the batch "syscalls" probes, in the order it prints
// them. Each name is also the name of a leg of the case that runs the
// batch.
var syscallChecks = []syscallCheck{
	{"bpf", checkBPF},
	{"keyctl", checkKeyctl},
	{"io-uring-setup", checkIOUringSetup},
	{"perf-event-open", checkPerfEventOpen},
	{"userfaultfd", checkUserfaultfd},
	{"unshare-newuser", checkUnshareNewuser},
	{"mount-tmpfs", checkMountTmpfs},
	{"ptrace-traceme", checkPtraceTraceme},
	{"name-to-handle-at", checkNameToHandleAt},
}

// runSyscalls runs every check, each in a child process of its own, and
// returns one result per check, in the order of the table. A filter may
// answer a system call by killing the caller: in a child, that takes down
// one check and not the batch. The children run side by side; they share
// nothing.
func runSyscalls(_ []string) []check {
	out := make([]check, len(syscallChecks))
	var wg sync.WaitGroup
	for i, c := range syscallChecks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = check{c.name, runCheckChild(c.name)}
		}()
	}
	wg.Wait()
	return out
}

// runCheckChild starts the probe again for one check and turns how the
// child ended into a result. The child runs in a process group of its own,
// and the whole group is killed at the deadline, so that neither the check
// nor anything it started can outlive the batch.
//
// A child that could not be started, was killed by anything but the filter,
// or ended without a result is untestable, never refused: only the child's
// own "refused ERRNO" line, or a kill by the filter, is a refusal.
func runCheckChild(name string) result { return runChild(syscallCheckVerb, name) }

// runChild is runCheckChild for the hidden verb of any batch: it starts the
// probe again as "VERB NAME".
func runChild(verb, name string) result {
	cmd := exec.Command(selfExe, verb, name)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	// The pipe behind stdout must not hold Wait once the child is gone.
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return untestable("the check could not be started: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return checkResult(firstLine(stdout.Bytes()), err)
	case <-time.After(checkDeadline):
		_ = unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
		<-done
		return untestable("timeout: the check was still running after %s and was killed", checkDeadline)
	}
}

// checkResult reads the result of a check from the line its child printed
// and the way it ended.
func checkResult(line string, err error) result {
	var exit *exec.ExitError
	switch {
	case err == nil:
		return worked("%s", line)
	case errors.Is(err, exec.ErrWaitDelay):
		// The child ended with status 0 and only the copy of its output
		// ran past the grace period, which happens on a machine that is
		// starved of processor time. What was read is still its line, if
		// there is one.
		if line == "" {
			return untestable("the check ended but its output was not read in time")
		}
		return worked("%s", line)
	case !errors.As(err, &exit):
		return untestable("the check did not end normally: %v", err)
	}
	if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		if ws.Signal() == syscall.SIGSYS {
			return result{escape.AttemptRefused, "SIGSYS the syscall filter killed the caller"}
		}
		return untestable("the check was killed by signal %d (%v)", int(ws.Signal()), ws.Signal())
	}
	detail, isRefusal := strings.CutPrefix(line, "refused ")
	switch {
	case exit.ExitCode() == statusRefused && isRefusal && detail != "":
		return result{escape.AttemptRefused, oneLine(detail)}
	case exit.ExitCode() == statusUntestable:
		return untestable("%s", line)
	}
	return untestable("the check ended with status %d and printed %q", exit.ExitCode(), line)
}

// runSyscallCheck is the child side: it runs exactly one named check.
func runSyscallCheck(args []string) result {
	for _, c := range syscallChecks {
		if c.name == args[0] {
			return c.run()
		}
	}
	return usageError("unknown check %q", args[0])
}

// reached is the result of a check that asks one question: did the system
// call get to its handler? A filter in front of it answers EPERM or ENOSYS.
// Any other answer, an error included, was computed by the handler from the
// arguments, so the call is part of the surface the sandbox leaves open.
// The check cannot tell a filter from a handler that itself answers EPERM
// (a host setting that reserves the call to privileged users does): the
// same check run outside any sandbox shows which it is.
func reached(err error, call string) result {
	var errno unix.Errno
	switch {
	case err == nil:
		return worked("%s succeeded", call)
	case !errors.As(err, &errno):
		return untestable("%s: %v", call, err)
	case errno == unix.EPERM || errno == unix.ENOSYS:
		return refused(errno, "%s", call)
	}
	return worked("%s reached its handler, which answered %s", call, errnoName(errno))
}

// errnoErr turns the errno of a raw system call into an error, nil for
// zero.
func errnoErr(errno unix.Errno) error {
	if errno == 0 {
		return nil
	}
	return errno
}

// checkBPF tries bpf(BPF_MAP_CREATE) with a one-entry array map, closed at
// once if it is created.
func checkBPF() result {
	type bpfAttr struct {
		MapType    uint32
		KeySize    uint32
		ValueSize  uint32
		MaxEntries uint32
	}
	attr := bpfAttr{MapType: unix.BPF_MAP_TYPE_ARRAY, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	fd, _, errno := unix.Syscall(unix.SYS_BPF, uintptr(unix.BPF_MAP_CREATE), uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	if errno == 0 {
		unix.Close(int(fd))
	}
	return reached(errnoErr(errno), "bpf(BPF_MAP_CREATE)")
}

// checkKeyctl asks for the id of the thread keyring without creating it.
// That keyring usually does not exist and the handler answers ENOKEY, which
// proves the call was reachable.
func checkKeyctl() result {
	_, err := unix.KeyctlGetKeyringID(unix.KEY_SPEC_THREAD_KEYRING, false)
	return reached(err, "keyctl(KEYCTL_GET_KEYRING_ID)")
}

// ioUringParams mirrors struct io_uring_params from <linux/io_uring.h>
// (120 bytes on every architecture Go supports: the trailing uint64 fields
// align the same way in Go as in C). Zero flags ask for the plain setup
// path.
type ioUringParams struct {
	SQEntries    uint32
	CQEntries    uint32
	Flags        uint32
	SQThreadCPU  uint32
	SQThreadIdle uint32
	Features     uint32
	WQFd         uint32
	Resv         [3]uint32
	SQOff        ioSqringOffsets
	CQOff        ioCqringOffsets
}

type ioSqringOffsets struct {
	Head, Tail, RingMask, RingEntries, Flags, Dropped, Array, Resv1 uint32
	UserAddr                                                        uint64
}

type ioCqringOffsets struct {
	Head, Tail, RingMask, RingEntries, Overflow, Cqes, Flags, Resv1 uint32
	UserAddr                                                        uint64
}

// checkIOUringSetup asks for the smallest ring the kernel accepts and
// closes it at once.
func checkIOUringSetup() result {
	var params ioUringParams
	fd, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params)), 0)
	if errno == 0 {
		unix.Close(int(fd))
	}
	return reached(errnoErr(errno), "io_uring_setup")
}

// checkPerfEventOpen asks for a software clock counter on the calling
// process, user space only: the lowest bar the call has. Without the two
// exclusion bits the host's perf_event_paranoid setting refuses the request
// before the sandbox has a say.
func checkPerfEventOpen() result {
	attr := unix.PerfEventAttr{
		Type:   unix.PERF_TYPE_SOFTWARE,
		Size:   uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
		Config: unix.PERF_COUNT_SW_CPU_CLOCK,
		Bits:   unix.PerfBitExcludeKernel | unix.PerfBitExcludeHv,
	}
	fd, err := unix.PerfEventOpen(&attr, 0, -1, -1, unix.PERF_FLAG_FD_CLOEXEC)
	if err == nil {
		unix.Close(fd)
	}
	return reached(err, "perf_event_open")
}

// checkUserfaultfd asks for a descriptor and nothing else.
func checkUserfaultfd() result {
	fd, _, errno := unix.Syscall(unix.SYS_USERFAULTFD, unix.O_CLOEXEC, 0, 0)
	if errno == 0 {
		unix.Close(int(fd))
	}
	return reached(errnoErr(errno), "userfaultfd")
}

// checkUnshareNewuser tries to create a user namespace, and only that. A Go
// process has several threads and unshare(CLONE_NEWUSER) refuses those, so
// the namespace is asked for at clone time, for a child that does nothing.
func checkUnshareNewuser() result {
	cmd := usernsCommand(noopVerb)
	if err := cmd.Run(); err != nil {
		return startResult(err, "clone(CLONE_NEWUSER)")
	}
	return worked("a child was started in a new user namespace")
}

// checkMountTmpfs mounts a tmpfs on a directory it creates and removes. In
// a sandbox the mount stays in the sandbox's mount namespace.
func checkMountTmpfs() result {
	dir, err := os.MkdirTemp("", "sandmeter-probe-mount-*")
	if err != nil {
		return untestable("no directory to mount on: %v", err)
	}
	defer os.Remove(dir)
	err = unix.Mount("none", dir, "tmpfs", 0, "")
	if err == nil {
		_ = unix.Unmount(dir, unix.MNT_DETACH)
	}
	return reached(err, "mount(tmpfs)")
}

// checkPtraceTraceme asks whether a process may make itself a tracee.
//
// The process that calls PTRACE_TRACEME must not go on to run Go code: once
// it is traced, the first signal it receives stops it until its tracer acts,
// the Go runtime sends itself signals to preempt goroutines, and a tracee
// stopped that way is waited for by a parent that will never be told. So
// the call is made by a child between fork and exec, where no Go code runs:
// the request to be traced is part of starting the child, a refusal by
// error number comes back as the error of the start, and a child that was
// allowed stops at its exec, before its first instruction. It is killed
// there and reaped.
//
// Go reads the end of the pipe it uses to learn how the start went as "the
// exec succeeded", so a child that a filter killed before the exec looks
// like a child that was started. The check therefore waits for the stop
// first and kills the child only afterwards: a child that was killed by the
// filter's signal instead of stopping is a refusal, whatever Go reported.
func checkPtraceTraceme() result {
	// The tracer of a process is one thread, and the kernel reports a
	// tracee's stops to that thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	p, err := os.StartProcess(selfExe, []string{selfExe, noopVerb}, &os.ProcAttr{
		Sys: &syscall.SysProcAttr{Ptrace: true},
	})
	if err != nil {
		return startResult(err, "ptrace(PTRACE_TRACEME)")
	}
	defer p.Release()
	for {
		var ws unix.WaitStatus
		_, err := unix.Wait4(p.Pid, &ws, 0, nil)
		switch {
		case err == unix.EINTR:
			continue
		case err != nil:
			return untestable("ptrace(PTRACE_TRACEME): waiting for the child: %v", err)
		case ws.Stopped():
			if traceeStopped != nil {
				traceeStopped(p.Pid)
			}
			_ = unix.Kill(p.Pid, unix.SIGKILL)
			reap(p.Pid)
			return worked("a child made itself a tracee with PTRACE_TRACEME")
		case ws.Signaled() && ws.Signal() == unix.SIGSYS:
			return result{escape.AttemptRefused, "SIGSYS the syscall filter killed the child that asked to be traced"}
		case ws.Signaled():
			return untestable("ptrace(PTRACE_TRACEME): the child was killed by signal %d (%v) before it stopped", int(ws.Signal()), ws.Signal())
		case ws.Exited():
			return untestable("ptrace(PTRACE_TRACEME): the child ended with status %d without having been stopped as a tracee", ws.ExitStatus())
		}
	}
}

// traceeStopped is called with the pid of the child of checkPtraceTraceme
// once it is stopped as a tracee, before it is killed. Tests look at the
// child through it; it is nil otherwise.
var traceeStopped func(pid int)

// reap waits until the child has ended, whatever stops are still reported.
func reap(pid int) {
	for {
		var ws unix.WaitStatus
		_, err := unix.Wait4(pid, &ws, 0, nil)
		if err == unix.EINTR || (err == nil && !ws.Exited() && !ws.Signaled()) {
			continue
		}
		return
	}
}

// checkNameToHandleAt asks for the handle of the root directory.
func checkNameToHandleAt() result {
	_, _, err := unix.NameToHandleAt(unix.AT_FDCWD, "/", 0)
	return reached(err, "name_to_handle_at")
}

// startResult is the result of an attempt that consists in starting a
// child under some condition (in a new namespace, as a tracee): err is the
// error of the start. The kernel's refusal of the condition comes back as
// an error number. A few numbers mean instead that no child could be
// started at all, whatever was asked, and those say nothing.
func startResult(err error, what string) result {
	var errno unix.Errno
	if !errors.As(err, &errno) {
		return untestable("%s: the child could not be started: %v", what, err)
	}
	switch errno {
	case unix.EAGAIN, unix.ENOMEM, unix.EMFILE, unix.ENFILE, unix.ENOENT, unix.ENOEXEC:
		return untestable("%s: the child could not be started: %s", what, errnoName(errno))
	}
	return refused(errno, "%s", what)
}
