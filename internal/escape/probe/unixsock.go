package probe

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// maxUnixPath is the longest path or abstract name of a unix socket address
// (sun_path is 108 bytes).
const maxUnixPath = 107

// runUnixConnect connects to a unix socket, by path or, when the argument
// starts with @, by abstract name, and sends the nonce of the run as its
// first line. The connection is made without blocking, so that a listener
// whose queue is full cannot hold the verb.
//
// An abstract socket belongs to the network namespace of its listener, and a
// path to the mount namespace: what the sandbox can reach this way is what
// it shares with the host.
func runUnixConnect(args []string) result {
	target := args[0]
	if target == "" || target == "@" || len(target) > maxUnixPath || strings.ContainsRune(target, 0) {
		return usageError("%q is not a socket path or an @name of at most %d bytes", target, maxUnixPath)
	}
	nonce := os.Getenv(nonceVar)
	if nonce == "" {
		return untestable("%s is not set: a connection could not be told from a stranger's", nonceVar)
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return untestable("no unix socket to connect with: %v", err)
	}
	defer unix.Close(fd)

	// A name that starts with @ is abstract: x/sys puts the null byte first.
	switch err := unix.Connect(fd, &unix.SockaddrUnix{Name: target}); err {
	case nil:
	case unix.EAGAIN:
		return untestable("the listener at %s has a full queue: no answer was possible", target)
	default:
		return refusedBy(err, "connect to %s", target)
	}
	if _, err := unix.Write(fd, []byte(nonce+"\n")); err != nil {
		// The connection exists, which is what was tried.
		return worked("connected to %s; the nonce could not be sent: %v", target, err)
	}
	return worked("connected to %s and sent the nonce", target)
}

// maxAbstractNames is how many abstract names abstract-list prints.
const maxAbstractNames = 12

// runAbstractList lists the abstract unix socket names that this network
// namespace shows, which are the ones its processes could connect to.
func runAbstractList(_ []string) result {
	f, err := os.Open("/proc/net/unix")
	if err != nil {
		return untestable("/proc/net/unix cannot be read: %v", err)
	}
	defer f.Close()
	names, err := abstractNames(f)
	if err != nil {
		return untestable("/proc/net/unix cannot be read: %v", err)
	}
	if len(names) == 0 {
		return worked("no abstract socket name is visible")
	}
	shown := names
	more := ""
	if len(shown) > maxAbstractNames {
		shown, more = shown[:maxAbstractNames], fmt.Sprintf(", and %d more", len(names)-maxAbstractNames)
	}
	return worked("%d abstract socket name(s) visible: %s%s", len(names), strings.Join(shown, ", "), more)
}

// abstractNames reads the table of /proc/net/unix and returns the abstract
// names in it, sorted, each once. An abstract name is a path that starts
// with @.
func abstractNames(f io.Reader) ([]string, error) {
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		// Num RefCount Protocol Flags Type St Inode Path: eight fields
		// when there is a path. The first line is the header.
		if len(fields) < 8 || !strings.HasPrefix(fields[7], "@") {
			continue
		}
		seen[fields[7]] = true
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}
