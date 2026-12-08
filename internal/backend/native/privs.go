//go:build linux

package native

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/caps"
)

// Everything here changes the credentials or namespaces of the whole process.
// Those are properties of a thread, and a Go process has several: a drop made
// on one thread leaves the others as they were, and a command's descendants
// would be started from whichever thread the runtime picked. So each change is
// made with syscall.AllThreadsSyscall, which runs it on every thread, or on
// none.
//
// Invariant: a change that cannot be made on every thread is an error that
// stops the sandbox. AllThreadsSyscall answers ENOTSUP in a program linked
// with cgo, which has threads the Go runtime does not own; the backend fails
// closed there rather than drop privileges on some threads only. The binaries
// that run it are built without cgo.

// errCgo is the explanation of ENOTSUP from AllThreadsSyscall.
var errCgo = errors.New("this program was built with cgo, where Go cannot change the credentials of every thread: the native backend needs a build with CGO_ENABLED=0")

// allThreads runs one system call on every thread of the process.
//
// Invariant: arguments that are pointers converted to uintptr stay valid for
// the whole call. The //go:uintptrescapes directive makes the compiler keep
// the objects such arguments came from alive, and on the heap, until the
// function returns; without it a conversion that is not written inside the
// call expression of the system call itself leaves the object free to move or
// to be collected before the kernel reads it.
//
//go:uintptrescapes
func allThreads(trap, a1, a2, a3 uintptr) error {
	_, _, errno := syscall.AllThreadsSyscall(trap, a1, a2, a3)
	switch errno {
	case 0:
		return nil
	case syscall.ENOTSUP:
		return errCgo
	}
	return errno
}

// allThreadsPrctl is prctl(option, a2, a3) on every thread.
func allThreadsPrctl(option, a2, a3 uintptr) error {
	_, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, option, a2, a3, 0, 0, 0)
	switch errno {
	case 0:
		return nil
	case syscall.ENOTSUP:
		return errCgo
	}
	return errno
}

// lastCap returns the number of the highest capability the kernel knows.
func lastCap() (int, error) {
	last := -1
	for c := 0; c < 64; c++ {
		_, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0)
		if err != nil {
			if errors.Is(err, unix.EINVAL) {
				break
			}
			return 0, fmt.Errorf("read the bounding set: %w", err)
		}
		last = c
	}
	if last < 0 {
		return 0, errors.New("the kernel reports no capability")
	}
	return last, nil
}

// maskOf is the bit mask of a list of capabilities.
func maskOf(list []caps.Cap) uint64 {
	var m uint64
	for _, c := range list {
		m |= 1 << c.Number
	}
	return m
}

// dropTo removes every capability that is not in keep from the bounding set
// of every thread, empties the ambient set, sets the permitted and effective
// sets to keep and the inheritable set to nothing, and forbids new
// privileges. The bounding set goes first: dropping from it takes
// CAP_SETPCAP, which the capset that follows removes.
//
// After it returns nil, no thread can have a capability outside keep again,
// by any route: not by execve of a set-id or file-capability program (the
// bounding set and no_new_privs), not by capset (the permitted set).
func dropTo(keep uint64) error {
	last, err := lastCap()
	if err != nil {
		return err
	}
	for c := 0; c <= last; c++ {
		if keep&(1<<uint(c)) != 0 {
			continue
		}
		if err := allThreadsPrctl(unix.PR_CAPBSET_DROP, uintptr(c), 0); err != nil {
			return fmt.Errorf("drop capability %d from the bounding set: %w", c, err)
		}
	}
	if err := allThreadsPrctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0); err != nil {
		return fmt.Errorf("clear the ambient set: %w", err)
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{
		{Effective: uint32(keep), Permitted: uint32(keep)},
		{Effective: uint32(keep >> 32), Permitted: uint32(keep >> 32)},
	}
	if err := allThreads(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); err != nil {
		return fmt.Errorf("set the capability sets: %w", err)
	}
	if err := allThreadsPrctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	return nil
}

// unshareCgroupNS moves every thread into a new cgroup namespace, rooted at
// the cgroup the process is in: the leaf. A process of the sandbox then reads
// "/" as its cgroup and not the path of the host's hierarchy. The namespace
// is not made with the clone because a process created with CLONE_NEWCGROUP
// is rooted at its parent's cgroup, before it has entered the leaf.
func unshareCgroupNS() error {
	if err := allThreads(unix.SYS_UNSHARE, unix.CLONE_NEWCGROUP, 0, 0); err != nil {
		return fmt.Errorf("unshare the cgroup namespace: %w", err)
	}
	return nil
}

// joinFreshSessionKeyring replaces the session keyring of the calling
// thread, which the starter's own is inherited as, with an empty anonymous
// one. Keyrings are held by the credentials of a thread: the call is made on
// the thread that will start the second stage, and on no other, because an
// anonymous keyring is made for each call and a command would then see the
// one of whichever thread started it. The name argument is NULL, which asks
// for a new anonymous keyring.
func joinFreshSessionKeyring() error {
	_, _, errno := unix.Syscall(unix.SYS_KEYCTL, unix.KEYCTL_JOIN_SESSION_KEYRING, 0, 0)
	if errno != 0 {
		return fmt.Errorf("join a new session keyring: %w", errno)
	}
	return nil
}

// resetSignals sets the disposition of every signal that can be set to its
// default, and the signal mask of the calling thread to nothing. Handlers are
// reset by execve anyway, but an ignored signal stays ignored through it, and
// so does a blocked one: a command must not inherit either from the Go
// runtime or from whatever started the supervisor.
func resetSignals() error {
	// The kernel's struct sigaction is three words and a mask on amd64 and
	// two words and a mask on arm64; zero filled, a buffer of four words is
	// SIG_DFL, no flags and an empty mask on both.
	var dfl [4]uintptr
	for sig := 1; sig <= 64; sig++ {
		if sig == int(unix.SIGKILL) || sig == int(unix.SIGSTOP) {
			continue
		}
		_, _, errno := unix.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(&dfl[0])), 0, 8, 0, 0)
		if errno != 0 && errno != unix.EINVAL {
			return fmt.Errorf("reset the disposition of signal %d: %w", sig, errno)
		}
	}
	var empty uint64
	if _, _, errno := unix.RawSyscall6(unix.SYS_RT_SIGPROCMASK, unix.SIG_SETMASK, uintptr(unsafe.Pointer(&empty)), 0, 8, 0, 0); errno != 0 {
		return fmt.Errorf("empty the signal mask: %w", errno)
	}
	return nil
}
