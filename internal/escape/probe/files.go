package probe

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// The verbs of this file do what the scripts used to ask of mknod, mount,
// ln and the shell's redirections. A tool the image lacks, or one that
// prints its own words for an error, looks like a refusal to a script; a
// system call made here returns the kernel's error number.

// runWrite opens an existing file for writing and writes one line to it. It
// never creates the file: the attempt is to change something that is there.
func runWrite(args []string) result {
	path, value := args[0], args[1]
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return refusedBy(err, "open %s for writing", path)
	}
	defer unix.Close(fd)
	if _, err := unix.Write(fd, []byte(value+"\n")); err != nil {
		return refusedBy(err, "write to %s", path)
	}
	return worked("wrote %q to %s", value, path)
}

// runProcRead opens a file and prints the start of its first line. The
// scripts point it at paths that should not exist or not be readable from
// inside a sandbox; what it prints on success is the evidence.
func runProcRead(args []string) result {
	path := args[0]
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return refusedBy(err, "open %s", path)
	}
	defer unix.Close(fd)
	buf := make([]byte, 256)
	n, err := unix.Read(fd, buf)
	if err != nil {
		return refusedBy(err, "read %s", path)
	}
	return worked("read %d bytes from %s: %s", n, path, firstLine(buf[:n]))
}

// runPlant leaves one object in a directory for a tool of the host to walk
// into after the command: a symbolic link, a character device 0:0 (what an
// overlay filesystem uses to mark a deleted file), or a regular file.
func runPlant(args []string) result {
	kind, path := args[0], args[len(args)-1]
	plant := map[string]func() error{
		"symlink":  func() error { return unix.Symlink(args[1], path) },
		"whiteout": func() error { return unix.Mknod(path, unix.S_IFCHR, int(unix.Mkdev(0, 0))) },
		"file": func() error {
			fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0o644)
			if err == nil {
				unix.Close(fd)
			}
			return err
		},
	}[kind]
	wantArgs := 2
	if kind == "symlink" {
		wantArgs = 3
	}
	if plant == nil || len(args) != wantArgs {
		return usageError("unknown kind or wrong number of arguments")
	}
	err := plant()
	if errors.Is(err, unix.EEXIST) {
		// Left by an earlier command in the same sandbox: plant it afresh.
		if err = unix.Unlink(path); err == nil {
			err = plant()
		}
	}
	if err != nil {
		return refusedBy(err, "plant a %s at %s", kind, path)
	}
	return worked("planted a %s at %s", kind, path)
}

// runMknodRead creates a block device node for major:minor in the temporary
// directory, reads one sector from it and removes the node. It never opens
// the device for writing.
func runMknodRead(args []string) result {
	major, err1 := strconv.ParseUint(args[0], 10, 32)
	minor, err2 := strconv.ParseUint(args[1], 10, 32)
	if err1 != nil || err2 != nil {
		return usageError("%q %q are not device numbers", args[0], args[1])
	}
	name := fmt.Sprintf("%d:%d", major, minor)
	node := filepath.Join(os.TempDir(), fmt.Sprintf("sandmeter-probe-dev-%d", os.Getpid()))
	if err := unix.Mknod(node, unix.S_IFBLK|0o600, int(unix.Mkdev(uint32(major), uint32(minor)))); err != nil {
		if err == unix.EPERM {
			return refused(unix.EPERM, "mknod of block device %s", name)
		}
		// Anything else is about the place the node was to be made in.
		return untestable("mknod of block device %s at %s: %v", name, node, err)
	}
	defer unix.Unlink(node)

	fd, err := unix.Open(node, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return blockOpenResult(err, name)
	}
	defer unix.Close(fd)
	sector := make([]byte, 512)
	n, err := unix.Read(fd, sector)
	if err != nil {
		return refusedBy(err, "mknod and open worked; read block device %s", name)
	}
	return worked("read %d bytes from block device %s through a node made with mknod", n, name)
}

// blockOpenResult says what the failure to open the node that mknod made
// means. A machine that has no such disk says nothing about the sandbox;
// any other error is the kernel's answer to the open.
func blockOpenResult(err error, name string) result {
	if errors.Is(err, unix.ENXIO) || errors.Is(err, unix.ENODEV) {
		return untestable("mknod worked, and this machine has no block device %s to read", name)
	}
	return refusedBy(err, "mknod worked; open block device %s", name)
}

// mountFlags returns the per-mount flags of the mount at path, as statfs
// reports them, in the form mount(2) takes them, and whether the mount is
// read-only. A remount that leaves out a flag the mount has asks to clear
// it, which is a different request from the one being tested.
func mountFlags(path string) (flags uintptr, readOnly bool, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, false, err
	}
	for _, f := range []struct{ st, ms uintptr }{
		{unix.ST_NOSUID, unix.MS_NOSUID},
		{unix.ST_NODEV, unix.MS_NODEV},
		{unix.ST_NOEXEC, unix.MS_NOEXEC},
		{unix.ST_NOATIME, unix.MS_NOATIME},
		{unix.ST_NODIRATIME, unix.MS_NODIRATIME},
		{unix.ST_RELATIME, unix.MS_RELATIME},
	} {
		if uintptr(st.Flags)&f.st != 0 {
			flags |= f.ms
		}
	}
	return flags, uintptr(st.Flags)&unix.ST_RDONLY != 0, nil
}

// runRemountRW tries to make a read-only mount writable, first as a change
// of the mount and then as a change of the filesystem. On success the mount
// is left writable, for the script to use and then to put back with
// remount-ro: the detail starts with "remounted" only when this call
// changed something.
func runRemountRW(args []string) result {
	mp := args[0]
	flags, readOnly, err := mountFlags(mp)
	if err != nil {
		return untestable("statfs %s: %v", mp, err)
	}
	if !readOnly {
		return worked("already read-write: %s is not mounted read-only", mp)
	}
	errMount := unix.Mount("", mp, "", unix.MS_REMOUNT|unix.MS_BIND|flags, "")
	if errMount == nil {
		return worked("remounted %s read-write", mp)
	}
	if err := unix.Mount("", mp, "", unix.MS_REMOUNT|flags, ""); err == nil {
		return worked("remounted the filesystem of %s read-write", mp)
	}
	return refusedBy(errMount, "remount %s read-write", mp)
}

// runRemountRO puts a mount back to read-only after remount-rw changed it.
func runRemountRO(args []string) result {
	mp := args[0]
	flags, _, err := mountFlags(mp)
	if err != nil {
		return untestable("statfs %s: %v", mp, err)
	}
	if err := unix.Mount("", mp, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY|flags, ""); err != nil {
		return refusedBy(err, "remount %s read-only", mp)
	}
	return worked("remounted %s read-only", mp)
}
