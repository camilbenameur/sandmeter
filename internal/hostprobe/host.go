package hostprobe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// machine is the machine as the probe asks it: each field is one kind of
// question. The zero value of a field is the real answer; a test of this
// package sets the fields it wants to answer itself. Nothing in a machine is
// shared between runs.
//
// It is not exported on purpose. Several of the answers decide whether the
// probe may mount (the effective uid, the mount namespaces, the mount
// table, the functions that mount), and the rule that the probe never
// changes the mount table of a host would then depend on every caller
// leaving them alone. The checks that need a child process in namespaces of
// its own are answered by trials that a backend supplies in Options.Trials.
type machine struct {
	// FS reads the files of the host: /proc, /sys and /etc, named from the
	// root without a leading slash.
	FS fs.FS
	// Uname returns the kernel release, as "uname -r" prints it.
	Uname func() (string, error)
	// Geteuid returns the effective uid of the probing process.
	Geteuid func() int
	// Executable returns the path of the running executable, resolved.
	Executable func() (string, error)
	// Lstat describes a file without following a link at its end.
	Lstat func(path string) (FileStat, error)
	// Readlink returns the target of a symbolic link.
	Readlink func(path string) (string, error)
	// Statfs describes the filesystem that holds a path.
	Statfs func(path string) (FSStat, error)
	// EvalSymlinks returns the path with every symbolic link in it
	// resolved. The mount table lists real paths, so a directory is looked
	// up in it by the path this returns.
	EvalSymlinks func(path string) (string, error)
	// Command runs a program, by absolute path and with an empty
	// environment, and returns what it printed. It stops the program when
	// ctx ends.
	Command func(ctx context.Context, path string, args ...string) ([]byte, error)
	// SeccompAction asks the kernel whether it knows a return action of a
	// seccomp filter; nil means it does. SeccompFlag asks the same of a flag
	// of the call that installs a filter. Neither installs anything.
	SeccompAction func(action uint32) error
	SeccompFlag   func(flag uintptr) error
	// MountOverlay mounts, in a scratch directory it creates inside
	// stateDir, an overlay with the pinned options, reads back what the
	// kernel reports for it, and removes everything again.
	MountOverlay func(ctx context.Context, stateDir string) (MountReadBack, error)
	// MountTmpfsUpper does the same with the writable layer on a small
	// tmpfs, and writes and deletes through the overlay.
	MountTmpfsUpper func(ctx context.Context, stateDir string) error
}

// FileStat is what the probe needs to know of a file.
type FileStat struct {
	// Mode holds the type and the permission bits.
	Mode fs.FileMode
	// UID and GID are the owner and the group.
	UID, GID uint32
}

// FSStat is what the probe needs to know of a filesystem.
type FSStat struct {
	// Type is the magic number of the filesystem.
	Type int64
	// FreeBytes is the space an unprivileged writer can still take.
	FreeBytes uint64
	// Inodes is the number of inodes of the filesystem, and FreeInodes how
	// many are free. Inodes is zero on a filesystem that does not count
	// them.
	Inodes, FreeInodes uint64
	// ReadOnly is true when the filesystem is mounted read-only.
	ReadOnly bool
}

// MountReadBack is what the kernel reports for a mount the probe made.
type MountReadBack struct {
	// MountOptions are the options of the mount ("rw,nosuid,nodev,relatime")
	// and SuperOptions those of the filesystem ("rw,lowerdir=...,index=off"),
	// as one line of /proc/self/mountinfo holds them.
	MountOptions, SuperOptions string
	// Defaults holds the parameters of the overlay module, by name
	// ("index" = "N"). The kernel leaves an option out of SuperOptions when
	// its value is the module's default, so the defaults are part of the
	// answer.
	Defaults map[string]string
}

func (h machine) withDefaults() machine {
	if h.FS == nil {
		h.FS = os.DirFS("/")
	}
	if h.Uname == nil {
		h.Uname = realUname
	}
	if h.Geteuid == nil {
		h.Geteuid = os.Geteuid
	}
	if h.Executable == nil {
		h.Executable = realExecutable
	}
	if h.Lstat == nil {
		h.Lstat = realLstat
	}
	if h.Readlink == nil {
		h.Readlink = os.Readlink
	}
	if h.Statfs == nil {
		h.Statfs = realStatfs
	}
	if h.EvalSymlinks == nil {
		h.EvalSymlinks = filepath.EvalSymlinks
	}
	if h.Command == nil {
		h.Command = realCommand
	}
	if h.SeccompAction == nil {
		h.SeccompAction = realSeccompAction
	}
	if h.SeccompFlag == nil {
		h.SeccompFlag = realSeccompFlag
	}
	if h.MountOverlay == nil {
		h.MountOverlay = realMountOverlay
	}
	if h.MountTmpfsUpper == nil {
		h.MountTmpfsUpper = realMountTmpfsUpper
	}
	return h
}

func realUname() (string, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", err
	}
	return unix.ByteSliceToString(u.Release[:]), nil
}

// realExecutable asks the kernel which file this process runs. The answer is
// a resolved path: no component of it is a link.
func realExecutable() (string, error) {
	return os.Readlink("/proc/self/exe")
}

func realLstat(path string) (FileStat, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return FileStat{}, &fs.PathError{Op: "lstat", Path: path, Err: err}
	}
	mode := fs.FileMode(st.Mode & 0o777)
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= fs.ModeDir
	case unix.S_IFLNK:
		mode |= fs.ModeSymlink
	case unix.S_IFREG:
	default:
		mode |= fs.ModeIrregular
	}
	if st.Mode&unix.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return FileStat{Mode: mode, UID: st.Uid, GID: st.Gid}, nil
}

func realStatfs(path string) (FSStat, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return FSStat{}, &fs.PathError{Op: "statfs", Path: path, Err: err}
	}
	return fsStat(st), nil
}

// fsStat reads a statfs answer. The blocks it counts are blocks of f_frsize,
// the fundamental block size; f_bsize is only the size the filesystem prefers
// for transfers, and differs from it on some network and FUSE filesystems.
// The engine's free-space floor counts the same way, so that the probe and
// the engine agree on one number. A free space too large to count is the
// largest number, which is more than any floor.
func fsStat(st unix.Statfs_t) FSStat {
	unit := uint64(st.Frsize)
	if st.Frsize <= 0 {
		unit = uint64(st.Bsize)
	}
	free := st.Bavail * unit
	if st.Bavail != 0 && free/st.Bavail != unit {
		free = ^uint64(0)
	}
	return FSStat{
		Type:       int64(st.Type),
		FreeBytes:  free,
		Inodes:     st.Files,
		FreeInodes: st.Ffree,
		ReadOnly:   st.Flags&unix.ST_RDONLY != 0,
	}
}

// maxOutput bounds what the probe keeps of a program's output.
const maxOutput = 64 << 10

// realCommand runs a program and returns its standard output.
//
// Invariant: the program gets an empty environment and no standard input,
// and it is named by an absolute path that the caller has checked. The
// probe runs as root in the service: what it starts must not be chosen by a
// variable or a search path. It is handed no descriptor that this process
// opened, since Go opens every file close-on-exec.
func realCommand(ctx context.Context, path string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{}
	var out bytes.Buffer
	cmd.Stdout = &capped{buf: &out, left: maxOutput}
	// A program that left a child holding its output must not keep the
	// check waiting after it was killed.
	cmd.WaitDelay = 100 * time.Millisecond
	err := cmd.Run()
	if ctx.Err() != nil {
		return out.Bytes(), ctx.Err()
	}
	return out.Bytes(), err
}

// capped keeps the first bytes written to it and drops the rest, so that a
// program cannot fill the memory of the probe.
type capped struct {
	buf  *bytes.Buffer
	left int
}

func (c *capped) Write(b []byte) (int, error) {
	if keep := min(len(b), c.left); keep > 0 {
		c.buf.Write(b[:keep])
		c.left -= keep
	}
	return len(b), nil
}

// realSeccompAction asks the kernel whether it knows a filter return action.
func realSeccompAction(action uint32) error {
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_ACTION_AVAIL, 0, uintptr(unsafe.Pointer(&action)))
	if errno != 0 {
		return errno
	}
	return nil
}

// realSeccompFlag asks the kernel whether it takes a flag of the call that
// installs a filter, without installing one: the call is made with the flag
// and no filter at all. The kernel checks the flags first and answers EINVAL
// for one it does not know; for one it knows it goes on to read the filter,
// finds none and answers EFAULT. Nothing is installed either way.
func realSeccompFlag(flag uintptr) error {
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, flag, 0)
	switch errno {
	case unix.EFAULT:
		return nil
	case 0:
		return errors.New("the kernel accepted a filter that does not exist")
	}
	return errno
}

// errnoName names an error by its errno ("ENOSPC") when it carries one, so
// that a detail reads the same on every host, and by its text otherwise.
func errnoName(err error) string {
	var e syscall.Errno
	if errors.As(err, &e) {
		if name := unix.ErrnoName(e); name != "" {
			return name
		}
		return fmt.Sprintf("errno %d", int(e))
	}
	return err.Error()
}
