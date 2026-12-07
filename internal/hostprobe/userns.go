package hostprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/policy"
)

// The trial behind CheckUsernsLimit: can a sandbox be kept from creating
// user namespaces of its own, the way the native backend does it?
//
// The trial needs a process that is alone in new namespaces, and a Go
// program cannot make one of itself: the kernel refuses to move a process
// with several threads into a new user namespace. So the probe starts the
// running program again as a child, in a user, a mount and a pid namespace
// of its own, and the child runs UsernsTrialMain. How a program is started
// again is its own business (the root side has a table of entry points for
// it), which is why that step is a function the caller provides:
// Options.UsernsTrial.

// usernsLimit is the setting the trial is about, below the root of a
// procfs.
const usernsLimit = "sys/user/max_user_namespaces"

// TrialResult is what the child of the trial found, as it writes it to its
// standard output: one line of JSON.
type TrialResult struct {
	// Refused says why the child did nothing at all: it was not started
	// where the trial belongs.
	Refused string `json:"refused,omitempty"`
	// Failed names the step that could not be carried out, with its error,
	// when the trial stopped before its end.
	Failed string `json:"failed,omitempty"`
	// Before is the limit as the namespace was born, Write the result of
	// writing 0 to it and After the limit read back. Results are "ok" or the
	// name of an errno.
	Before string `json:"before"`
	Write  string `json:"write"`
	After  string `json:"after"`
	// Create is the result of creating a user namespace with every
	// capability of the namespace: "created", or the name of the errno that
	// refused it. Only the limit answers ENOSPC.
	Create string `json:"create"`
	// Raise is the result of writing the first value back without the two
	// capabilities a sandboxed process never has (CAP_SYS_RESOURCE and
	// CAP_SYS_ADMIN), and AfterRaise the limit read once more.
	Raise      string `json:"raise"`
	AfterRaise string `json:"after_raise"`
	// CreateBare is the result of creating a user namespace with no
	// capability at all.
	CreateBare string `json:"create_bare"`
}

// usernsTrialAttr returns the attributes of the child: new user, mount and
// pid namespaces, with the ids of a sandbox mapped the way the native
// backend maps them, and the child as root of its namespace. The child
// waits for nothing and ends by itself within milliseconds; whoever starts
// it stops it when the deadline of the check passes.
func usernsTrialAttr(hostID, count int) *syscall.SysProcAttr {
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: hostID, Size: count}}
	return &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID,
		UidMappings: ids,
		GidMappings: ids,
		// The map leaves the id of the parent out: without these the child
		// would be nobody in its namespace and lose every capability when
		// it executes.
		GidMappingsEnableSetgroups: true,
		Credential:                 &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{}},
	}
}

const fixUserns = "run the native backend on the host itself, with a kernel that honours user.max_user_namespaces; a container that hides parts of /proc keeps a new namespace from mounting its own"

// fixNoTrialRunner says what to do about a program that has no trial runner:
// nothing in an operator file or on the host changes it.
const fixNoTrialRunner = "none on this host: the program that embeds the probe must start the trial child (hostprobe.Options.UsernsTrial), and the native backend does not start until it does"

func (p *probe) checkUsernsLimit(ctx context.Context) Check {
	if !p.enabled(policy.BackendNative) {
		return unknown("", "not checked: the native backend is not enabled")
	}
	if ok, reason := p.mayTry(); !ok {
		return unknown("", "%s", reason)
	}
	if p.opts.UsernsTrial == nil {
		return unknown(fixNoTrialRunner, "no trial runner is wired: the program that runs the probe gave it no way to start the child that tries this (Options.UsernsTrial is not set), so nothing here could be tried")
	}
	out, err := p.opts.UsernsTrial(ctx, usernsTrialAttr(int(p.opts.IDBase), layout.IDCount))
	return judgeUsernsTrial(out, err, ctx.Err())
}

// judgeUsernsTrial reads the answer of the child. The check passes only if
// every step did what the native backend counts on: the limit was written
// and read back as 0, creating a user namespace then failed for lack of
// room (ENOSPC, the errno of the limit and of nothing else) with and
// without capabilities, and the limit could not be raised again.
func judgeUsernsTrial(out []byte, runErr, ctxErr error) Check {
	if ctxErr != nil {
		return unknown("", "the child that tries it did not answer in time")
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	var r TrialResult
	if err := json.Unmarshal([]byte(line), &r); err != nil || line == "" {
		if runErr != nil {
			return no(fixUserns, "a child in a new user namespace could not be started: %s", errnoName(runErr))
		}
		return unknown("", "the child that tries it gave no answer that can be read")
	}
	refused := func(errno string) bool { return errno == "EACCES" || errno == "EPERM" }
	switch {
	case r.Refused != "":
		return unknown("", "the child that tries it refused to run: %s", r.Refused)
	case r.Failed != "":
		return no(fixUserns, "the trial stopped early: %s", r.Failed)
	case r.Write != "ok" || r.After != "0":
		return no(fixUserns, "writing 0 to user.max_user_namespaces in a new user namespace answered %s and the value then read %s", r.Write, r.After)
	case r.Create != "ENOSPC" || r.CreateBare != "ENOSPC":
		return no(fixUserns, "with user.max_user_namespaces at 0, creating a user namespace answered %s with every capability and %s with none: only ENOSPC shows that the limit refused it", r.Create, r.CreateBare)
	case !refused(r.Raise) || r.AfterRaise != "0":
		return no(fixUserns, "a process without CAP_SYS_RESOURCE and CAP_SYS_ADMIN wrote user.max_user_namespaces back to %s (%s), and the value then read %s", r.Before, r.Raise, r.AfterRaise)
	}
	return yes("in a new user namespace the limit was written to 0 (it was %s), creating a user namespace then failed with ENOSPC with and without capabilities, and writing the limit back was refused (%s)", r.Before, r.Raise)
}

// UsernsTrialMain is the body of the child of the trial. A program that can
// be started again calls it from the entry point it gives the probe, and
// exits with the status returned. It writes one line, a TrialResult, to
// stdout.
//
// It runs as process 1 of the namespaces the probe created for it, mounts a
// procfs of its own, and tries the mechanism there. It touches nothing of
// the host: see the invariant in usernsTrial.
func UsernsTrialMain(stdout io.Writer) int {
	// The capabilities dropped below are those of a thread, and the
	// processes forked afterwards must come from that thread.
	runtime.LockOSThread()
	r := usernsTrial()
	b, err := json.Marshal(r)
	if err != nil {
		return 1
	}
	if _, err := stdout.Write(append(b, '\n')); err != nil {
		return 1
	}
	if r.Refused != "" {
		return 2
	}
	return 0
}

// ownNamespaces reports whether this process is where the trial belongs:
// process 1 of a pid namespace, in a user namespace that is not the host's,
// with a mount namespace that belongs to that user namespace.
func ownNamespaces() error {
	if pid := os.Getpid(); pid != 1 {
		return fmt.Errorf("it is process %d, not process 1 of a pid namespace of its own", pid)
	}
	// The initial user namespace maps every id onto itself.
	idmap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return fmt.Errorf("its user namespace cannot be told from the host's: %v", err)
	}
	if f := strings.Fields(string(idmap)); len(f) == 3 && f[0] == "0" && f[1] == "0" && f[2] == "4294967295" {
		return errors.New("it runs in the user namespace of the host")
	}
	// The kernel hands out the user namespace that owns a mount namespace
	// only to a process inside that user namespace or below it.
	mnt, err := unix.Open("/proc/self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("its mount namespace cannot be examined: %v", err)
	}
	defer unix.Close(mnt)
	owner, err := unix.IoctlRetInt(mnt, unix.NS_GET_USERNS)
	if err != nil {
		return fmt.Errorf("its mount namespace does not belong to its user namespace (%s)", errnoName(err))
	}
	defer unix.Close(owner)
	var owning, own unix.Stat_t
	if err := unix.Fstat(owner, &owning); err != nil {
		return fmt.Errorf("its mount namespace cannot be examined: %v", err)
	}
	if err := unix.Stat("/proc/self/ns/user", &own); err != nil {
		return fmt.Errorf("its user namespace cannot be examined: %v", err)
	}
	if owning.Dev != own.Dev || owning.Ino != own.Ino {
		return errors.New("its mount namespace belongs to another user namespace than its own")
	}
	return nil
}

// usernsTrial is the trial itself.
//
// Invariant: the trial changes nothing outside the namespaces of this
// process. It makes one mount and one write, and before either it checks
// that it is process 1 of its own pid namespace, in a user namespace other
// than the host's, and that its mount namespace belongs to that user
// namespace. A mount namespace created together with a user namespace holds
// only copies that receive mounts from the host and pass none back, so the
// procfs mounted here is seen by this process alone; and the limit written
// is the one of this process's user namespace, which the kernel keeps per
// namespace. Both are gone when the process exits.
func usernsTrial() (r TrialResult) {
	if err := ownNamespaces(); err != nil {
		r.Refused = err.Error()
		return r
	}
	if err := unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		r.Failed = "mounting a procfs in the new namespaces: " + errnoName(err)
		return r
	}
	proc, err := openProcfs("/proc")
	if err != nil {
		r.Failed = err.Error()
		return r
	}
	defer unix.Close(proc)

	r.Before = readAt(proc, usernsLimit)
	r.Write = writeAt(proc, usernsLimit, "0")
	r.After = readAt(proc, usernsLimit)
	r.Create = createUserns()

	// What a sandboxed process is: without CAP_SYS_RESOURCE, which is what
	// lets a process write the limits of its user namespace, and without
	// CAP_SYS_ADMIN.
	caps, err := effectiveCaps()
	if err == nil {
		err = setCaps(caps &^ (1<<unix.CAP_SYS_RESOURCE | 1<<unix.CAP_SYS_ADMIN))
	}
	if err != nil {
		r.Failed = "dropping CAP_SYS_RESOURCE and CAP_SYS_ADMIN: " + err.Error()
		return r
	}
	raise := r.Before
	if n, err := strconv.ParseUint(raise, 10, 64); err != nil || n == 0 {
		raise = "1"
	}
	r.Raise = writeAt(proc, usernsLimit, raise)
	r.AfterRaise = readAt(proc, usernsLimit)

	if err := setCaps(0); err != nil {
		r.Failed = "dropping every capability: " + err.Error()
		return r
	}
	r.CreateBare = createUserns()
	return r
}

// openProcfs opens a directory and accepts it only if the kernel says it is
// the root of a procfs, and of the procfs of this process's pid namespace:
// there, this process is number 1.
func openProcfs(path string) (int, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("opening %s: %s", path, errnoName(err))
	}
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("examining %s: %s", path, errnoName(err))
	}
	if st.Type != unix.PROC_SUPER_MAGIC {
		unix.Close(fd)
		return -1, fmt.Errorf("%s is not a procfs (filesystem type %#x)", path, st.Type)
	}
	buf := make([]byte, 32)
	n, err := unix.Readlinkat(fd, "self", buf)
	if err != nil || string(buf[:n]) != "1" {
		unix.Close(fd)
		return -1, fmt.Errorf("%s is not the procfs of the new pid namespace", path)
	}
	return fd, nil
}

// readAt returns the content of a file below a directory descriptor, or the
// name of the errno.
func readAt(dir int, name string) string {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return errnoName(err)
	}
	defer unix.Close(fd)
	buf := make([]byte, 64)
	n, err := unix.Read(fd, buf)
	if err != nil {
		return errnoName(err)
	}
	return strings.TrimSpace(string(buf[:n]))
}

// writeAt writes a value to a file below a directory descriptor and returns
// "ok" or the name of the errno. The file is opened for each write, so that
// the kernel judges the write by the capabilities of the moment.
func writeAt(dir int, name, value string) string {
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return errnoName(err)
	}
	defer unix.Close(fd)
	if _, err := unix.Write(fd, []byte(value)); err != nil {
		return errnoName(err)
	}
	return "ok"
}

// unrunnable is a path that no process can execute: it goes through a
// regular file of the procfs, and the kernel answers ENOTDIR.
const unrunnable = "/proc/version/none"

// createUserns makes a fresh child try to create a user namespace, and
// returns "created" or the name of the errno that refused it.
//
// The child is forked from the calling thread and calls
// unshare(CLONE_NEWUSER) between fork and execve, where it is alone. When
// the call fails, its errno comes back as the error of ForkExec. When it
// succeeds, the child goes on to execute a path that cannot be executed and
// the error is ENOTDIR, which unshare never returns: nothing is ever run in
// the namespace that should not have been created.
func createUserns() string {
	pid, err := syscall.ForkExec(unrunnable, []string{"none"}, &syscall.ProcAttr{
		Sys: &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWUSER},
	})
	if err == nil {
		// Not reachable: the path cannot be executed. Reap what started.
		var ws syscall.WaitStatus
		_, _ = syscall.Wait4(pid, &ws, 0, nil)
		return "created"
	}
	if errors.Is(err, syscall.ENOTDIR) {
		return "created"
	}
	return errnoName(err)
}

// effectiveCaps returns the effective capability set of the calling thread.
func effectiveCaps() (uint64, error) {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return 0, fmt.Errorf("capget: %s", errnoName(err))
	}
	return uint64(data[0].Effective) | uint64(data[1].Effective)<<32, nil
}

// setCaps makes mask the effective and permitted sets of the calling thread
// and empties its inheritable set.
func setCaps(mask uint64) error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{
		{Effective: uint32(mask), Permitted: uint32(mask)},
		{Effective: uint32(mask >> 32), Permitted: uint32(mask >> 32)},
	}
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capset %#x: %s", mask, errnoName(err))
	}
	return nil
}
