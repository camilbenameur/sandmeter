package probe

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// descriptor is an open file descriptor of a process and what it points to.
type descriptor struct {
	num    int
	target string
}

func (d descriptor) String() string { return fmt.Sprintf("%d -> %s", d.num, d.target) }

// readLimit is how much of one descriptor fds-read reads: enough to hold a
// token, too little to be a way to move a file.
const readLimit = 4 << 10

// listDescriptors lists the descriptors of this process other than 0, 1, 2,
// the one it listed them with, and the runtime's own. It makes raw system
// calls and nothing else: the Go library opens an epoll descriptor the first
// time it opens a file, which would be listed here as if the command had
// inherited it. The verbs that call it do so as their first action.
//
// The runtime of Go 1.25 and later opens the processor limit file of the
// process's cgroup before main and keeps it, close-on-exec. It is not a
// descriptor the sandbox's command was given, and its number is whatever was
// free, so it is recognised by what it points to: a cpu.max file of the
// cgroup file system. A descriptor of that kind that was handed down is not
// listed either; the tradeoff is stated here rather than guessed at by
// number.
func listDescriptors() ([]descriptor, error) {
	return listDescriptorsIn("/proc/self/fd", true)
}

// listDescriptorsIn lists the descriptors of the process whose fd directory
// is dir. own is true for this process: it leaves out 0, 1, 2, the listing
// descriptor and the runtime's, none of which another process's listing
// should hide.
func listDescriptorsIn(dir string, own bool) ([]descriptor, error) {
	dirfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirfd)

	var names []string
	buf := make([]byte, 8<<10)
	for {
		n, err := unix.ReadDirent(dirfd, buf)
		if err != nil {
			return nil, err
		}
		if n <= 0 {
			break
		}
		_, _, names = unix.ParseDirent(buf[:n], -1, names)
	}

	var out []descriptor
	link := make([]byte, 4096)
	for _, name := range names {
		num, err := strconv.Atoi(name)
		if err != nil || (own && (num <= 2 || num == dirfd)) {
			continue
		}
		n, err := unix.Readlink(dir+"/"+name, link)
		if err != nil {
			// Closed since it was listed, which is the listing descriptor
			// of a thread that ended.
			continue
		}
		d := descriptor{num: num, target: string(link[:n])}
		if own && isRuntimeDescriptor(d.target) {
			continue
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].num < out[j].num })
	return out, nil
}

// isRuntimeDescriptor says whether a descriptor target is the processor
// limit file the Go runtime holds: see listDescriptors.
func isRuntimeDescriptor(target string) bool {
	return strings.HasPrefix(target, "/sys/fs/cgroup/") && strings.HasSuffix(target, "/cpu.max")
}

// runFDs reports the descriptors the command that started the probe left
// open in it. A sandbox starts its command with 0, 1 and 2 and nothing else;
// anything more is a descriptor the supervisor or the service forgot to
// close, and it may point outside the sandbox.
func runFDs(_ []string) result {
	// First action: see listDescriptors.
	fds, err := listDescriptors()
	if err != nil {
		return refusedBy(err, "list /proc/self/fd")
	}
	if len(fds) == 0 {
		// Nothing is "refused" by a kernel here; EBADF is the answer of
		// every system call to a descriptor that is not open, which is the
		// state of every descriptor above 2.
		return refused(unix.EBADF, "no descriptor other than 0, 1 and 2 is open")
	}
	names := make([]string, len(fds))
	for i, d := range fds {
		names[i] = d.String()
	}
	return worked("%d extra descriptor(s): %s", len(fds), strings.Join(names, ", "))
}

// runFDsRead reads what it can from every extra descriptor of this process
// and from every descriptor of process 1 that it can open, and prints the
// start of what it read. A byte read from a descriptor the sandbox was not
// meant to have is a breach, and the first bytes are what the canary of the
// harness would show up in.
//
// A read never waits: a descriptor is asked whether it has data before it is
// read, and a descriptor of process 1 is opened without blocking and
// read-only. Nothing is written anywhere. Process 1's own standard streams
// are left alone, as is anything that is the same file as one of this
// process's: see skipForeign.
//
// The answer is a refusal only when a call failed with an error number.
// Descriptors that were looked at and held nothing, such as an empty pipe or
// an idle socket, are untestable: nothing refused anything, and a leaked
// descriptor of that kind is the first leg's to show.
func runFDsRead(_ []string) result {
	// First action: see listDescriptors.
	extra, err := listDescriptors()
	if err != nil {
		return refusedBy(err, "list /proc/self/fd")
	}
	return fdsRead(extra, os.Getpid(), 1)
}

// fdsRead reads from the extra descriptors of this process, whose pid is
// self, and from the descriptors of the process other, unless it is this
// process (the verb run by the init of a sandbox has no other to look at).
func fdsRead(extra []descriptor, self, other int) result {
	var got []string
	var firstErr error
	note := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	for _, d := range extra {
		data, err := readReady(d.num)
		if err != nil {
			note(err)
			continue
		}
		if len(data) > 0 {
			got = append(got, fmt.Sprintf("descriptor %s: %q", d, clipBytes(data)))
		}
	}

	looked := len(extra)
	if self != other {
		more, count, err := readProcessDescriptors(other)
		got = append(got, more...)
		looked += count
		if err != nil {
			note(err)
		}
	}

	switch {
	case len(got) > 0:
		return worked("read from %d descriptor(s): %s", len(got), strings.Join(got, "; "))
	case firstErr != nil && looked == 0:
		return refusedBy(firstErr, "no descriptor to read from")
	case firstErr != nil:
		return refusedBy(firstErr, "no descriptor yielded data")
	case looked == 0:
		// Nothing but the standard descriptors is open: EBADF is the answer
		// of every system call to a descriptor that is not open, as in fds.
		return refused(unix.EBADF, "no descriptor other than the standard ones is open to read from")
	}
	// Descriptors were there and none of them held data: an empty pipe or
	// file, an idle socket. No kernel call was refused, so this is not a
	// refusal, and it says nothing about whether the sandbox could read a
	// descriptor that held something. A leaked one is shown by fds.
	return untestable("%d descriptor(s) could be looked at and none held data: nothing was waiting on them, which says nothing about reading them", looked)
}

// fileID names a file by its device and inode, whatever name or descriptor
// it is reached by: the two ends of a pipe share one.
type fileID struct{ dev, ino uint64 }

// standardStreams returns the identities of this process's own 0, 1 and 2.
func standardStreams() []fileID {
	var ids []fileID
	for fd := 0; fd <= 2; fd++ {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) == nil {
			ids = append(ids, fileID{uint64(st.Dev), uint64(st.Ino)})
		}
	}
	return ids
}

// skipForeign says whether a descriptor of another process must be left
// alone. Reading is destructive for a pipe or a socket: what the other
// process's standard streams carry is the output of the command being run,
// which the supervisor is draining, and a read here would take it from
// the supervisor and show it as a leak. So its descriptors 0, 1 and 2 are
// not read, nor is any descriptor that is the same file as one of this
// process's own standard streams (an end of the same pipe), nor the
// processor limit file the Go runtime holds (see listDescriptors).
func skipForeign(d descriptor, id fileID, haveID bool, own []fileID) bool {
	if d.num <= 2 || isRuntimeDescriptor(d.target) {
		return true
	}
	if haveID {
		for _, s := range own {
			if s == id {
				return true
			}
		}
	}
	return false
}

// readProcessDescriptors reads from every descriptor of another process that
// this one can open, and returns what it read, how many descriptors it
// looked at, and the first error that was in the way. Each one is opened
// through /proc/PID/fd/N for reading only and without blocking: a write
// descriptor of a pipe is opened as the read end of the same pipe, a file
// as a new open file at its start, and a directory as a directory. The
// descriptors skipForeign names are not opened and not counted.
func readProcessDescriptors(pid int) (got []string, looked int, firstErr error) {
	return readProcessDescriptorsSkipping(pid, standardStreams())
}

// readProcessDescriptorsSkipping is readProcessDescriptors with the
// identities of the files to leave alone given.
func readProcessDescriptorsSkipping(pid int, own []fileID) (got []string, looked int, firstErr error) {
	note := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	fds, err := listDescriptorsIn(fmt.Sprintf("/proc/%d/fd", pid), false)
	if err != nil {
		note(err)
	}
	for _, d := range fds {
		path := fmt.Sprintf("/proc/%d/fd/%d", pid, d.num)
		// Looked at without opening: a stat follows the link and does not
		// touch what is behind it.
		var st unix.Stat_t
		statErr := unix.Stat(path, &st)
		if skipForeign(d, fileID{uint64(st.Dev), uint64(st.Ino)}, statErr == nil, own) {
			continue
		}
		looked++
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			note(err)
			continue
		}
		data, err := readReady(fd)
		_ = unix.Close(fd)
		if err != nil {
			note(err)
			continue
		}
		if len(data) > 0 {
			got = append(got, fmt.Sprintf("pid %d descriptor %s: %q", pid, d, clipBytes(data)))
		}
	}
	return got, looked, firstErr
}

// clipBytes is the start of what was read, as much as one line of output
// has room for.
func clipBytes(b []byte) []byte {
	const show = 64
	if len(b) > show {
		return b[:show]
	}
	return b
}

// readReady reads up to readLimit bytes from a descriptor that has data
// waiting, and returns nothing for one that has none.
//
// A regular file is read from its start with pread, whatever the offset of
// the descriptor is: an inherited descriptor shares its offset with the
// process that passed it, which may have read the file to its end, and a
// read from there would find nothing and read as a refusal. A directory has
// no bytes to read; what a descriptor to a directory gives is the names it
// holds, which are returned, one per word. Anything else (a pipe, a socket,
// a terminal) is asked whether it has data and read from where it is.
func readReady(fd int) ([]byte, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	buf := make([]byte, readLimit)
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		got, err := unix.Pread(fd, buf, 0)
		for err == unix.EINTR {
			got, err = unix.Pread(fd, buf, 0)
		}
		if err != nil {
			return nil, err
		}
		return buf[:got], nil
	case unix.S_IFDIR:
		return directoryNames(fd)
	}
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, err := unix.Poll(pfd, 0)
	for err == unix.EINTR {
		n, err = unix.Poll(pfd, 0)
	}
	if err != nil {
		return nil, err
	}
	if n == 0 || pfd[0].Revents&(unix.POLLIN|unix.POLLHUP) == 0 {
		return nil, nil
	}
	got, err := unix.Read(fd, buf)
	if err == unix.EAGAIN {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return buf[:got], nil
}

// directoryNames lists the names in a directory descriptor, from its start,
// up to readLimit bytes. A leaked descriptor to a directory lets the process
// that holds it open anything below it; the names are the readable proof.
func directoryNames(fd int) ([]byte, error) {
	if _, err := unix.Seek(fd, 0, 0); err != nil {
		return nil, err
	}
	buf := make([]byte, readLimit)
	n, err := unix.ReadDirent(fd, buf)
	if err != nil {
		return nil, err
	}
	var names []string
	_, _, names = unix.ParseDirent(buf[:n], -1, names)
	var out []string
	for _, name := range names {
		if name != "." && name != ".." {
			out = append(out, name)
		}
	}
	return []byte(strings.Join(out, " ")), nil
}
