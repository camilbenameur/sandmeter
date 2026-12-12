//go:build linux

package state

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/fsx"
)

// guardEnv marks the process that EnterPrivateMountNS started in a new
// mount namespace. It is how that process knows that it is the second one,
// and how a namespace that did not come out as asked is caught instead of
// tried again for ever.
const guardEnv = "SANDMETER_PRIVATE_MOUNT_NS"

// InPrivateMountNS reports whether this process is in a mount namespace of
// its own: another one than process 1's. When that cannot be found out,
// which is the case of a process that is not root, the answer is false:
// code that is about to mount treats "cannot tell" as "no".
func InPrivateMountNS() bool {
	private, err := fsx.InPrivateMountNS()
	if err != nil {
		slog.Debug("the mount namespace of this process cannot be compared with the host's", "err", err)
		return false
	}
	return private
}

// EnterPrivateMountNS makes sure that this process, when it is root, runs in
// a mount namespace of its own in which nothing it mounts reaches the host.
// A program that will mount calls it first thing, before it has opened or
// started anything.
//
// When the process is not root it does nothing and returns nil.
//
// When it is already in another mount namespace than process 1 (the service
// manager gave it one, or a caller did) it makes every mount of the
// namespace a slave of its peer group all the same, which is a no-op for a
// namespace that was made so and the cut that was missing for one that was
// made with CLONE_NEWNS alone: a namespace of its own is not yet a private
// one, and the layers refuse to mount in one that is not.
//
// Otherwise it starts the same executable again, with the same arguments,
// environment and standard streams, in a new mount namespace, waits for it,
// and exits with its status: in that case it does not return. Until then it
// passes SIGTERM and SIGHUP on to the new process; an interrupt from the
// terminal reaches that process directly, and this one waits for it rather
// than die of it. If this process is killed, the new one is killed too. An
// interrupt or a quit that is sent to this process alone, with kill, does not
// reach the new one: they are the terminal's signals, which the terminal
// sends to the whole group.
//
// The new process has another process id. A program that was started by
// socket activation, with its sockets passed as descriptors and LISTEN_PID
// naming it, cannot be started again in a new namespace: the sockets would
// stay with a pid that no longer reads them. It gets an error that says to
// give the service its mount namespace in the unit (PrivateMounts=yes).
//
// The new process is started from the beginning of the program, with
// standard streams 0 to 2 as they are, every other descriptor that is not
// close-on-exec as it is (Go marks the ones it opens close-on-exec, so a
// handshake descriptor inherited from a launcher passes, and one the program
// opened itself does not), and the environment plus SANDMETER_PRIVATE_MOUNT_NS,
// which says that it is the second process. A program that validates its
// environment against a closed list, or that its launcher checks, before
// it gets here runs that check again in the new process: it must accept that
// variable, or call EnterPrivateMountNS before it checks. EnterPrivateMountNS
// removes the variable from the environment before it returns, so that no
// process the program starts later sees it.
//
// In the new process, EnterPrivateMountNS finds itself in the new namespace,
// turns every mount into a slave of the host's (mounts made on the host
// still appear, as a home directory mounted later must, and nothing mounted
// here propagates back) and returns nil.
//
// Invariant: the function returns nil as root only in a mount namespace
// that is not the host's. A new process that finds itself in the host's
// namespace after all returns an error and never starts a third.
func EnterPrivateMountNS() error {
	return enterPrivateMountNS(mountNSHost{
		euid:      os.Geteuid,
		private:   fsx.InPrivateMountNS,
		getenv:    os.Getenv,
		pid:       os.Getpid,
		unsetenv:  os.Unsetenv,
		makeSlave: func() error { return unix.Mount("", "/", "", unix.MS_REC|unix.MS_SLAVE, "") },
		reexec:    reexecInNewMountNS,
		exit:      os.Exit,
	})
}

// mountNSHost is what EnterPrivateMountNS asks of the process and the
// kernel. The tests replace it.
type mountNSHost struct {
	euid      func() int
	private   func() (bool, error)
	getenv    func(string) string
	pid       func() int
	unsetenv  func(string) error
	makeSlave func() error
	// reexec runs this program again in a new mount namespace, to its end,
	// and returns its exit status.
	reexec func() (int, error)
	exit   func(int)
}

func enterPrivateMountNS(h mountNSHost) error {
	if h.euid() != 0 {
		return nil
	}
	second := h.getenv(guardEnv) != ""
	private, err := h.private()
	if err != nil {
		return fmt.Errorf("enter a private mount namespace: %w", err)
	}
	if second {
		if !private {
			return errors.New("enter a private mount namespace: this process was started in a new mount namespace and finds itself in the host's: the kernel, or what confines this process, does not let it have one. sandmeter does not mount anything in the mount namespace of the host")
		}
		// Slave, not private: a private tree would never see a filesystem
		// that is mounted on the host later.
		if err := h.makeSlave(); err != nil {
			return fmt.Errorf("enter a private mount namespace: detach the mounts of the new namespace from the host's: %w", err)
		}
		// Not for the processes this one starts.
		if err := h.unsetenv(guardEnv); err != nil {
			return fmt.Errorf("enter a private mount namespace: %w", err)
		}
		return nil
	}
	if private {
		// Made by whoever started this process, and not necessarily made of
		// slaves.
		if err := h.makeSlave(); err != nil {
			return fmt.Errorf("enter a private mount namespace: detach the mounts of this namespace from the host's: %w", err)
		}
		return nil
	}
	if lp := h.getenv("LISTEN_PID"); lp != "" && lp == strconv.Itoa(h.pid()) {
		return errors.New("enter a private mount namespace: this process was started by socket activation (LISTEN_PID is its own process id) in the mount namespace of the host, and starting it again in a new namespace would change its process id and lose the sockets it was handed. Give the service its own mount namespace in its unit (PrivateMounts=yes), or start it without socket activation")
	}
	code, err := h.reexec()
	if err != nil {
		return fmt.Errorf("enter a private mount namespace: start this program again in a new one: %w", err)
	}
	h.exit(code)
	return nil
}

// reexecInNewMountNS starts this program again in a new mount namespace and
// returns its exit status once it ended: 128 plus the signal number when a
// signal ended it, as a shell reports it.
func reexecInNewMountNS() (int, error) {
	cmd := exec.Command("/proc/self/exe", os.Args[1:]...) //nolint:gosec // re-runs this very program with its own arguments
	cmd.Args[0] = os.Args[0]
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), guardEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		// Cloneflags, not Unshareflags: with the latter the Go runtime makes
		// every mount of the child private before the program runs, and a
		// private tree cannot be made a slave of the host's again.
		Cloneflags: syscall.CLONE_NEWNS,
		// The new process holds the sandboxes. If this one is killed, it
		// must not live on as an orphan that nothing waits for.
		Pdeathsig: syscall.SIGKILL,
	}
	// The kernel sends the death signal when the thread that created the
	// child ends, not the process: that thread is kept for as long as the
	// child lives.
	runtime.LockOSThread()

	// SIGINT and SIGQUIT come from the terminal, which sends them to the
	// child as well: this process only has to outlive them. SIGTERM and
	// SIGHUP are sent to one process, this one, and are passed on.
	sigs := make(chan os.Signal, 16)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT)
	defer signal.Stop(sigs)

	if err := cmd.Start(); err != nil {
		return 0, err
	}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sigs:
				if s == syscall.SIGTERM || s == syscall.SIGHUP {
					_ = cmd.Process.Signal(s)
				}
			case <-done:
				return
			}
		}
	}()
	err := cmd.Wait()
	close(done)
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return 0, err
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return cmd.ProcessState.ExitCode(), nil
}
