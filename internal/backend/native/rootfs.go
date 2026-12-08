//go:build linux

package native

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/fsx"
)

// The root file system of the sandbox is built by the first stage of the init
// from one descriptor: the detached copy of the overlay that the supervisor
// made (layers.Mounted.OpenRoot). The init is not root of the host and cannot
// enter the state directory, so it never resolves a path of the host to find
// its root.
//
// The copy is attached under a tmpfs that the init mounts over the host's
// /tmp in its own mount namespace (nothing is written to the host's /tmp: the
// tmpfs hides it). Every later mount goes onto a directory of the new root
// that was opened with openat2 (RESOLVE_IN_ROOT, no symbolic links, no magic
// links) and is reached through /proc/self/fd/N, so that whatever an earlier
// command left in the image's directories, a mount lands on the directory
// that was opened and nowhere else. A link or a missing directory where a
// mount point is expected is a set-up error naming the path.
//
// Invariant: no mount of the init follows a path that the image could have
// changed.

// stagePath is the directory of the host's file system that the init covers
// with a tmpfs to attach the new root to.
const stagePath = "/tmp"

// device is a character device the sandbox gets, with the numbers that make
// it what its name says.
type device struct {
	name         string
	major, minor uint32
}

// devices are the device nodes of /dev. They are bind mounts of the host's
// own nodes, opened and checked before the root is switched: a user
// namespace cannot make device nodes.
var devices = []device{
	{"null", 1, 3}, {"zero", 1, 5}, {"full", 1, 7},
	{"random", 1, 8}, {"urandom", 1, 9}, {"tty", 5, 0},
}

// devLinks are the symbolic links of /dev.
var devLinks = []struct{ name, target string }{
	{"ptmx", "pts/ptmx"},
	{"fd", "/proc/self/fd"},
	{"stdin", "/proc/self/fd/0"},
	{"stdout", "/proc/self/fd/1"},
	{"stderr", "/proc/self/fd/2"},
}

// fdPath names a descriptor of this process in the form mount(2) takes.
func fdPath(f *os.File) string { return "/proc/self/fd/" + strconv.Itoa(int(f.Fd())) }

// checkDevice returns nil when the descriptor is a character device with the
// numbers of d.
func checkDevice(st *unix.Stat_t, d device) error {
	if st.Mode&unix.S_IFMT != unix.S_IFCHR {
		return fmt.Errorf("/dev/%s is not a character device", d.name)
	}
	if unix.Major(uint64(st.Rdev)) != d.major || unix.Minor(uint64(st.Rdev)) != d.minor {
		return fmt.Errorf("/dev/%s is device %d:%d, want %d:%d", d.name,
			unix.Major(uint64(st.Rdev)), unix.Minor(uint64(st.Rdev)), d.major, d.minor)
	}
	return nil
}

// openDevices opens the host's device nodes without following links and
// checks each against its device numbers.
func openDevices() (map[string]*os.File, error) {
	out := map[string]*os.File{}
	for _, d := range devices {
		fd, err := unix.Open("/dev/"+d.name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			closeAll(out)
			return nil, fmt.Errorf("open /dev/%s: %w", d.name, err)
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			unix.Close(fd)
			closeAll(out)
			return nil, fmt.Errorf("examine /dev/%s: %w", d.name, err)
		}
		if err := checkDevice(&st, d); err != nil {
			unix.Close(fd)
			closeAll(out)
			return nil, err
		}
		out[d.name] = os.NewFile(uintptr(fd), "/dev/"+d.name)
	}
	return out, nil
}

func closeAll(m map[string]*os.File) {
	for _, f := range m {
		f.Close()
	}
}

// newRoot is the root file system while it is being built.
type newRoot struct {
	// dir is the root directory, as a descriptor.
	dir *os.File
	// devs are the verified device nodes of the host.
	devs map[string]*os.File
	// null is devs["null"], the file that masked paths are covered with.
	null *os.File
}

func (r *newRoot) close() {
	r.dir.Close()
	closeAll(r.devs)
}

// open opens a directory entry of the new root, with no link followed.
func (r *newRoot) open(rel string, flags int) (*os.File, error) {
	f, err := fsx.OpenInRoot(r.dir, rel, flags|unix.O_PATH)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%s of the root file system is a symbolic link or goes through one: refused", rel)
		}
		return nil, fmt.Errorf("open %s of the root file system: %w", rel, err)
	}
	return f, nil
}

// mountOn mounts a new file system on the directory rel of the new root.
func (r *newRoot) mountOn(rel, source, fstype string, flags uintptr, data string) error {
	t, err := r.open(rel, unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer t.Close()
	if err := unix.Mount(source, fdPath(t), fstype, flags, data); err != nil {
		return fmt.Errorf("mount %s on %s: %w", fstype, rel, err)
	}
	return nil
}

// bindOn mounts a bind of the file src on rel of the new root. dir says
// whether the target is a directory.
func (r *newRoot) bindOn(rel string, src *os.File, dir bool, flags uintptr) error {
	var o int
	if dir {
		o = unix.O_DIRECTORY
	}
	t, err := r.open(rel, o)
	if err != nil {
		return err
	}
	defer t.Close()
	if err := unix.Mount(fdPath(src), fdPath(t), "", unix.MS_BIND|flags, ""); err != nil {
		return fmt.Errorf("bind onto %s: %w", rel, err)
	}
	return nil
}

// remountRO makes the mount that holds rel read-only. Every flag the mount
// already has is repeated: a remount that drops a locked flag is refused.
// The target is opened again by the caller after a bind: a descriptor of the
// directory before the bind names the mount below it.
func (r *newRoot) remountRO(rel string, dir bool, keep uintptr) error {
	var o int
	if dir {
		o = unix.O_DIRECTORY
	}
	t, err := r.open(rel, o)
	if err != nil {
		return err
	}
	defer t.Close()
	if err := unix.Mount("", fdPath(t), "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|keep, ""); err != nil {
		return fmt.Errorf("remount %s read-only: %w", rel, err)
	}
	return nil
}

// attachRoot makes the detached overlay (descriptor overlayFD) the new root
// directory and returns it. The mounts of this namespace are first made
// private, so that nothing built here reaches the host.
func attachRoot(overlayFD int) (*newRoot, error) {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return nil, fmt.Errorf("make the mounts private: %w", err)
	}
	devs, err := openDevices()
	if err != nil {
		return nil, err
	}
	fail := func(format string, args ...any) (*newRoot, error) {
		closeAll(devs)
		return nil, fmt.Errorf(format, args...)
	}
	if err := unix.Mount("tmpfs", stagePath, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "mode=0755,size=64k,nr_inodes=16"); err != nil {
		return fail("mount a tmpfs on %s to attach the new root to (it must exist as a directory): %w", stagePath, err)
	}
	at := stagePath + "/root"
	if err := unix.Mkdir(at, 0o755); err != nil {
		return fail("make %s: %w", at, err)
	}
	if err := unix.MoveMount(overlayFD, "", unix.AT_FDCWD, at, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fail("attach the root file system: %w", err)
	}
	fd, err := unix.Open(at, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail("open the new root: %w", err)
	}
	// What was attached is what the supervisor handed over: the same file
	// system and the same root directory.
	var want, got unix.Stat_t
	if err := unix.Fstat(overlayFD, &want); err != nil {
		unix.Close(fd)
		return fail("examine the descriptor of the root file system: %w", err)
	}
	if err := unix.Fstat(fd, &got); err != nil {
		unix.Close(fd)
		return fail("examine the new root: %w", err)
	}
	if want.Dev != got.Dev || want.Ino != got.Ino {
		unix.Close(fd)
		return fail("the new root is not the file system that was handed over (device %d inode %d, want %d and %d)", got.Dev, got.Ino, want.Dev, want.Ino)
	}
	return &newRoot{dir: os.NewFile(uintptr(fd), "root"), devs: devs, null: devs["null"]}, nil
}

// mountPseudo mounts /proc, /sys and /dev, and returns a descriptor of the
// root of the new procfs.
func (r *newRoot) mountPseudo() (*os.File, error) {
	const hardened = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	if err := r.mountOn("proc", "proc", "proc", hardened, ""); err != nil {
		return nil, err
	}
	proc, err := r.open("proc", unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	if err := checkProcfs(int(proc.Fd())); err != nil {
		proc.Close()
		return nil, fmt.Errorf("what was mounted on /proc: %w", err)
	}
	if err := r.mountOn("sys", "sysfs", "sysfs", hardened|unix.MS_RDONLY, ""); err != nil {
		proc.Close()
		return nil, err
	}
	if err := r.mountDev(); err != nil {
		proc.Close()
		return nil, err
	}
	return proc, nil
}

// devptsOptions are the options of the sandbox's own devpts instance. max
// bounds the terminals it can hold: the instances of the user namespaces share
// the host's pool of pseudo-terminals (kernel.pty.max, minus a reserve) and a
// terminal's kernel memory is not charged to the sandbox's cgroup, so without
// a bound one sandbox could use the whole pool up for every other.
const devptsOptions = "newinstance,ptmxmode=0666,mode=0620,max=256"

// mountDev builds /dev: a tmpfs with the six device nodes, a devpts instance
// of its own, /dev/shm and the usual links.
func (r *newRoot) mountDev() error {
	if err := r.mountOn("dev", "tmpfs", "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "mode=0755,size=64k,nr_inodes=64"); err != nil {
		return err
	}
	// The directory is opened again: the first descriptor names the one the
	// tmpfs covers.
	dev, err := r.open("dev", unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer dev.Close()
	for _, d := range devices {
		fd, err := unix.Openat(int(dev.Fd()), d.name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o666)
		if err != nil {
			return fmt.Errorf("make /dev/%s: %w", d.name, err)
		}
		unix.Close(fd)
		if err := r.bindOn("dev/"+d.name, r.devs[d.name], false, 0); err != nil {
			return err
		}
	}
	for _, sub := range []string{"pts", "shm"} {
		if err := unix.Mkdirat(int(dev.Fd()), sub, 0o755); err != nil {
			return fmt.Errorf("make /dev/%s: %w", sub, err)
		}
	}
	if err := r.mountOn("dev/pts", "devpts", "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, devptsOptions); err != nil {
		return err
	}
	if err := r.mountOn("dev/shm", "shm", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "mode=1777,size=65536k"); err != nil {
		return err
	}
	for _, l := range devLinks {
		if err := unix.Symlinkat(l.target, int(dev.Fd()), l.name); err != nil {
			return fmt.Errorf("make the link /dev/%s: %w", l.name, err)
		}
	}
	return nil
}

// applyMasks hides what the sandbox has no business seeing of the host's
// kernel (see masks.go). An entry that does not exist is skipped; any other
// failure is an error, so that a mask that was not applied is never taken for
// one that was.
func (r *newRoot) applyMasks() error {
	const hardened = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	for _, p := range maskedWithNull {
		rel := p[1:]
		t, err := r.open(rel, 0)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return err
		}
		err = unix.Mount(fdPath(r.null), fdPath(t), "", unix.MS_BIND, "")
		t.Close()
		if err != nil {
			return fmt.Errorf("mask %s: %w", p, err)
		}
	}
	for _, p := range maskedWithTmpfs {
		rel := p[1:]
		t, err := r.open(rel, unix.O_DIRECTORY)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return err
		}
		err = unix.Mount("tmpfs", fdPath(t), "tmpfs", hardened|unix.MS_RDONLY, "mode=0555,size=0")
		t.Close()
		if err != nil {
			return fmt.Errorf("mask %s: %w", p, err)
		}
	}
	for _, p := range readOnlyPaths {
		rel := p[1:]
		t, err := r.open(rel, unix.O_DIRECTORY)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return err
		}
		err = unix.Mount(fdPath(t), fdPath(t), "", unix.MS_BIND|unix.MS_REC, "")
		t.Close()
		if err != nil {
			return fmt.Errorf("bind %s onto itself: %w", p, err)
		}
		// Opened again: the first descriptor names the mount below the bind.
		if err := r.remountRO(rel, true, hardened); err != nil {
			return err
		}
	}
	return nil
}

// makeReadOnly makes the root read-only except /tmp and /workspace: those two
// are bound onto themselves first, writable, and stay so when the root
// underneath is remounted. A write to either lands in the writable layer.
func (r *newRoot) makeReadOnly() error {
	for _, rel := range []string{"tmp", "workspace"} {
		t, err := r.open(rel, unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		err = unix.Mount(fdPath(t), fdPath(t), "", unix.MS_BIND, "")
		t.Close()
		if err != nil {
			return fmt.Errorf("bind %s onto itself: %w", rel, err)
		}
	}
	// The overlay's own flags are repeated: they are locked.
	err := unix.Mount("", fdPath(r.dir), "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, "")
	if err != nil {
		return fmt.Errorf("remount the root read-only: %w", err)
	}
	return nil
}

// pivot makes the new root the root of the process and drops the old one.
// With the working directory in the new root, pivot_root(".", ".") stacks the
// old root over the new one, and a lazy unmount of "." takes it away: nothing
// of the host stays reachable by path.
func (r *newRoot) pivot() error {
	if err := unix.Fchdir(int(r.dir.Fd())); err != nil {
		return fmt.Errorf("enter the new root: %w", err)
	}
	if err := unix.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("detach the old root: %w", err)
	}
	if err := unix.Chdir("/"); err != nil {
		return fmt.Errorf("enter /: %w", err)
	}
	// The working directory is the root of this process's file system and
	// nothing is stacked over it.
	buf := make([]byte, 4096)
	n, err := unix.Getcwd(buf)
	if err != nil || n != 2 || buf[0] != '/' {
		return fmt.Errorf("the working directory after the pivot is not /: %v", err)
	}
	return nil
}
