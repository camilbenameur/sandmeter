//go:build linux

package native

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/hidden/entry"
	"github.com/camilbenameur/sandmeter/internal/hostprobe"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// The trial behind hostprobe.CheckUsernsLimit: can a sandbox be kept from
// creating user namespaces of its own, the way this backend does it?
//
// A Go program cannot make itself alone in new namespaces (the kernel refuses
// to move a process with several threads into a new user namespace), so the
// trial starts the running program again, through the entry point of the first
// stage of the init, in a user, a mount and a pid namespace with the ids
// mapped as a sandbox's are. It sends that child one message, "trial", where a
// sandbox gets its configuration, and the child answers with what it found.
// What is tried is therefore what runs: the same entry point, the same id
// map, the same shared helper that writes a kernel setting through a
// descriptor of the procfs.
//
// The probe's other native check, the listener of the egress proxy, is not
// supplied: this backend does not offer the proxy network yet, and a check
// without a trial reads Unknown.

// usernsLimitFile is the setting the trial is about, below the root of a
// procfs.
const usernsLimitFile = "sys/user/max_user_namespaces"

// trialResult is what the child of the trial found.
type trialResult struct {
	// Refused says why the child did nothing at all: it was not started where
	// the trial belongs.
	Refused string `json:"refused,omitempty"`
	// Failed names the step that could not be carried out, with its error,
	// when the trial stopped before its end.
	Failed string `json:"failed,omitempty"`
	// Before is the limit as the namespace was born, Write the result of
	// writing 0 to it and After the limit read back. Results are "ok" or the
	// name of an errno.
	Before string `json:"before,omitempty"`
	Write  string `json:"write,omitempty"`
	After  string `json:"after,omitempty"`
	// Create is the result of creating a user namespace with every capability
	// of the namespace: "created", or the name of the errno that refused it.
	// Only the limit answers ENOSPC.
	Create string `json:"create,omitempty"`
	// Raise is the result of writing the first value back without the two
	// capabilities a sandboxed process never has (CAP_SYS_RESOURCE and
	// CAP_SYS_ADMIN), and AfterRaise the limit read once more.
	Raise      string `json:"raise,omitempty"`
	AfterRaise string `json:"after_raise,omitempty"`
	// CreateBare is the result of creating a user namespace with no
	// capability at all.
	CreateBare string `json:"create_bare,omitempty"`
}

// trialPatience bounds the whole trial: the child ends by itself within
// milliseconds.
const trialPatience = 10 * time.Second

const fixUsernsTrial = "run the native backend on the host itself, with a kernel that honours user.max_user_namespaces; a container that hides parts of /proc keeps a new namespace from mounting its own"

// Trials returns the trials this backend supplies to the host probe: the
// answers to the checks that can only be given by building the backend's own
// mechanism in a throwaway child (see hostprobe.Trial). idBase is the host id
// the sandbox's root is mapped to, the same one the sessions will use.
//
// Whoever runs the probe puts what this returns into the Trials field of the
// probe's options; in the product that is the worker, once per connection.
// The trial must run in a process that was started through the program's
// hidden entry points, as root.
//
// A trial must never be replaced by a function that answers Yes without
// trying.
func Trials(idBase uint32) hostprobe.Trials {
	return hostprobe.Trials{
		hostprobe.CheckUsernsLimit: func(ctx context.Context) hostprobe.Check {
			return usernsTrial(ctx, idBase)
		},
	}
}

func trialUnknown(format string, args ...any) hostprobe.Check {
	return hostprobe.Check{ID: hostprobe.CheckUsernsLimit, Outcome: hostprobe.Unknown, Detail: fmt.Sprintf(format, args...)}
}

// usernsTrial starts the child, collects its answer and judges it.
func usernsTrial(ctx context.Context, idBase uint32) hostprobe.Check {
	if os.Geteuid() != 0 {
		return trialUnknown("the trial needs to start a child with mapped ids and the process that probes is not root")
	}
	ctx, cancel := context.WithTimeout(ctx, trialPatience)
	defer cancel()

	// Pdeathsig fires when the thread that started the child ends.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return trialUnknown("make the control channel of the trial: %v", err)
	}
	parent, child := os.NewFile(uintptr(fds[0]), "trial-parent"), os.NewFile(uintptr(fds[1]), "trial-child")
	defer parent.Close()

	cmd := exec.CommandContext(ctx, "/proc/self/exe", entry.Init)
	cmd.Env = append(entry.Environ(os.Environ()), "GOMAXPROCS=1")
	cmd.ExtraFiles = []*os.File{child}
	cmd.WaitDelay = time.Second
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(idBase), Size: sandbox.IDCount}}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID,
		UidMappings: ids,
		GidMappings: ids,
		// The map leaves the id of the parent out: without these the child
		// would be nobody in its namespace and lose every capability when it
		// executes.
		GidMappingsEnableSetgroups: true,
		Credential:                 &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{}},
		Pdeathsig:                  syscall.SIGKILL,
	}
	err = cmd.Start()
	child.Close()
	if err != nil {
		return trialUnknown("a child in new user, mount and pid namespaces could not be started: %v", err)
	}
	done := make(chan struct{})
	var res *message
	var readErr error
	go func() {
		defer close(done)
		if err := entry.Offer(parent, entry.Init); err != nil {
			readErr = err
			return
		}
		if err := writeFrame(parent, &message{Type: msgTrial}, maxFrame); err != nil {
			readErr = err
			return
		}
		res, readErr = readFrame(parent, maxFrame)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		parent.Close()
		<-done
	}
	_ = cmd.Wait()
	if ctx.Err() != nil {
		return trialUnknown("the child that tries it did not answer in time")
	}
	if readErr != nil || res == nil || res.Type != msgTrialResult {
		return trialUnknown("the child that tries it gave no answer that can be read (%v)", readErr)
	}
	return judgeUsernsTrial(*res.TrialResult)
}

// judgeUsernsTrial reads the answer of the child. The check passes only if
// every step did what the backend counts on: the limit was written and read
// back as 0, creating a user namespace then failed for lack of room (ENOSPC,
// the errno of the limit and of nothing else) with and without capabilities,
// and the limit could not be raised again.
func judgeUsernsTrial(r trialResult) hostprobe.Check {
	no := func(format string, args ...any) hostprobe.Check {
		return hostprobe.Check{ID: hostprobe.CheckUsernsLimit, Outcome: hostprobe.No, Detail: fmt.Sprintf(format, args...), Fix: fixUsernsTrial}
	}
	refused := func(errno string) bool { return errno == "EACCES" || errno == "EPERM" }
	switch {
	case r.Refused != "":
		return trialUnknown("the child that tries it refused to run: %s", r.Refused)
	case r.Failed != "":
		return no("the trial stopped early: %s", r.Failed)
	case r.Write != "ok" || r.After != "0":
		return no("writing 0 to user.max_user_namespaces in a new user namespace answered %s and the value then read %s", r.Write, r.After)
	case r.Create != "ENOSPC" || r.CreateBare != "ENOSPC":
		return no("with user.max_user_namespaces at 0, creating a user namespace answered %s with every capability and %s with none: only ENOSPC shows that the limit refused it", r.Create, r.CreateBare)
	case !refused(r.Raise) || r.AfterRaise != "0":
		return no("a process without CAP_SYS_RESOURCE and CAP_SYS_ADMIN wrote user.max_user_namespaces back to %s (%s), and the value then read %s", r.Before, r.Raise, r.AfterRaise)
	}
	return hostprobe.Check{
		ID: hostprobe.CheckUsernsLimit, Outcome: hostprobe.Yes,
		Detail: fmt.Sprintf("in a new user namespace the limit was written to 0 (it was %s), creating a user namespace then failed with ENOSPC with and without capabilities, and writing the limit back was refused (%s)", r.Before, r.Raise),
	}
}

// runUsernsTrial is the child's side. It is the entry point's answer to a
// "trial" message instead of a configuration, and does what the first stage
// does for the limit, in a sandbox of no use: it mounts a procfs of its own,
// writes the limit through a descriptor of it and tries to defeat it.
func runUsernsTrial(ctl *control) int {
	r := runTrial()
	if err := ctl.send(&message{Type: msgTrialResult, TrialResult: &r}); err != nil {
		return exitInitFailed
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
	// The kernel hands out the user namespace that owns a mount namespace only
	// to a process inside that user namespace or below it.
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

// runTrial is the trial itself.
//
// Invariant: it changes nothing outside the namespaces of this process. It
// makes one mount and writes one setting, and before either it checks that it
// is process 1 of its own pid namespace, in a user namespace other than the
// host's, whose mount namespace it owns. Both effects are gone when the
// process exits.
func runTrial() (r trialResult) {
	if err := ownNamespaces(); err != nil {
		r.Refused = err.Error()
		return r
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		r.Failed = "making the mounts private: " + errnoName(err)
		return r
	}
	if err := unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		r.Failed = "mounting a procfs in the new namespaces: " + errnoName(err)
		return r
	}
	proc, err := openProcfsOfThisNamespace("/proc")
	if err != nil {
		r.Failed = err.Error()
		return r
	}
	defer unix.Close(proc)

	r.Before = readAt(proc, usernsLimitFile)
	r.Write = writeAt(proc, usernsLimitFile, "0")
	r.After = readAt(proc, usernsLimitFile)
	r.Create = createUserns()

	// What a sandboxed process is: without CAP_SYS_RESOURCE, which is what
	// lets a process write the limits of its user namespace, and without
	// CAP_SYS_ADMIN.
	have, err := effectiveCaps()
	if err == nil {
		err = setCaps(have &^ (1<<unix.CAP_SYS_RESOURCE | 1<<unix.CAP_SYS_ADMIN))
	}
	if err != nil {
		r.Failed = "dropping CAP_SYS_RESOURCE and CAP_SYS_ADMIN: " + err.Error()
		return r
	}
	raise := r.Before
	if n, err := strconv.ParseUint(raise, 10, 64); err != nil || n == 0 {
		raise = "1"
	}
	r.Raise = writeAt(proc, usernsLimitFile, raise)
	r.AfterRaise = readAt(proc, usernsLimitFile)

	if err := setCaps(0); err != nil {
		r.Failed = "dropping every capability: " + err.Error()
		return r
	}
	r.CreateBare = createUserns()
	return r
}

// openProcfsOfThisNamespace opens a directory and accepts it only if the
// kernel says it is the root of a procfs, and of the procfs of this
// process's pid namespace: there, this process is number 1.
func openProcfsOfThisNamespace(path string) (int, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("opening %s: %s", path, errnoName(err))
	}
	if err := checkProcfs(fd); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("%s: %v", path, err)
	}
	buf := make([]byte, 32)
	n, err := unix.Readlinkat(fd, "self", buf)
	if err != nil || string(buf[:n]) != "1" {
		unix.Close(fd)
		return -1, fmt.Errorf("%s is not the procfs of the new pid namespace", path)
	}
	return fd, nil
}

// errnoName names an error by its errno, or by its text when it has none.
func errnoName(err error) string {
	var e syscall.Errno
	if errors.As(err, &e) {
		if name := unix.ErrnoName(e); name != "" {
			return name
		}
		return "errno " + strconv.Itoa(int(e))
	}
	return err.Error()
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

// unrunnable is a path that no process can execute: it goes through a regular
// file of the procfs, and the kernel answers ENOTDIR.
const unrunnable = "/proc/version/none"

// createUserns makes a fresh child try to create a user namespace, and returns
// "created" or the name of the errno that refused it.
//
// The child is forked from the calling thread and calls unshare(CLONE_NEWUSER)
// between fork and execve, where it is alone. When the call fails, its errno
// comes back as the error of ForkExec. When it succeeds, the child goes on to
// execute a path that cannot be executed and the error is ENOTDIR, which
// unshare never returns: nothing is ever run in the namespace that should not
// have been created.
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
