//go:build linux

package gvisor

import (
	"errors"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// defaultPath is the search path of a command whose environment has none.
const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// execFailure is a command that cannot be started, found before any runsc
// runs: the program is missing (127) or is not an executable file (126).
type execFailure struct {
	Code int
	Msg  string
}

// resolveCommand looks argv0 up in the mounted root, the way a shell would
// from workdir with the PATH of env, and says why it cannot be run when it
// cannot. Every lookup is one openat2 that treats the root as "/": a link in
// the tree that a sandboxed program wrote, absolute or with "..", leads
// somewhere inside the root and never to the host, and no component of the
// path is opened for reading, so that a device or a pipe in the tree is only
// looked at. The root is a tree the sandbox wrote: nothing it holds is
// executed, read or trusted here.
//
// The error is not nil when the look-up itself could not be made, which is a
// set-up failure, not the command's.
func resolveCommand(root, argv0, workdir string, env []string) (*execFailure, error) {
	rootFD, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open the root %s: %w", strconv.Quote(root), err)
	}
	defer unix.Close(rootFD)

	if fd, err := openInRoot(rootFD, workdir); err != nil {
		switch {
		case errors.Is(err, unix.ENOENT):
			return &execFailure{sandbox.ExitNotFound, fmt.Sprintf("the working directory %s does not exist", strconv.Quote(workdir))}, nil
		case errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP), errors.Is(err, unix.EACCES):
			return &execFailure{sandbox.ExitNotExecutable, fmt.Sprintf("the working directory %s cannot be entered: %v", strconv.Quote(workdir), err)}, nil
		}
		return nil, fmt.Errorf("look up the working directory %s: %w", strconv.Quote(workdir), err)
	} else {
		var st unix.Stat_t
		err := unix.Fstat(fd, &st)
		unix.Close(fd)
		if err != nil {
			return nil, fmt.Errorf("look up the working directory %s: %w", strconv.Quote(workdir), err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return &execFailure{sandbox.ExitNotExecutable, fmt.Sprintf("the working directory %s is not a directory", strconv.Quote(workdir))}, nil
		}
	}

	var candidates []string
	if strings.Contains(argv0, "/") {
		candidates = []string{absolute(workdir, argv0)}
	} else {
		for _, dir := range strings.Split(searchPath(env), ":") {
			if dir == "" {
				dir = "."
			}
			candidates = append(candidates, absolute(workdir, path.Join(dir, argv0)))
		}
	}

	var denied *execFailure
	for _, c := range candidates {
		fd, err := openInRoot(rootFD, c)
		if err != nil {
			switch {
			case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP):
				continue
			case errors.Is(err, unix.EACCES):
				if denied == nil {
					denied = &execFailure{sandbox.ExitNotExecutable, fmt.Sprintf("%s: permission denied", strconv.Quote(c))}
				}
				continue
			}
			return nil, fmt.Errorf("look up %s: %w", strconv.Quote(c), err)
		}
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		unix.Close(fd)
		if err != nil {
			return nil, fmt.Errorf("look up %s: %w", strconv.Quote(c), err)
		}
		switch {
		case st.Mode&unix.S_IFMT == unix.S_IFDIR:
			if denied == nil {
				denied = &execFailure{sandbox.ExitNotExecutable, fmt.Sprintf("%s is a directory", strconv.Quote(c))}
			}
		case st.Mode&unix.S_IFMT != unix.S_IFREG:
			if denied == nil {
				denied = &execFailure{sandbox.ExitNotExecutable, fmt.Sprintf("%s is not a regular file", strconv.Quote(c))}
			}
		case st.Mode&0o111 == 0:
			if denied == nil {
				denied = &execFailure{sandbox.ExitNotExecutable, fmt.Sprintf("%s is not executable (mode %04o)", strconv.Quote(c), st.Mode&0o7777)}
			}
		default:
			return nil, nil
		}
	}
	if denied != nil {
		return denied, nil
	}
	return &execFailure{sandbox.ExitNotFound, fmt.Sprintf("%s: command not found", strconv.Quote(argv0))}, nil
}

// absolute makes p absolute against dir, which is.
func absolute(dir, p string) string {
	if !path.IsAbs(p) {
		p = path.Join(dir, p)
	}
	return path.Clean(p)
}

// searchPath returns the value of PATH in env, the last one winning, or the
// default when env has none. An empty entry stands for the working directory,
// as it does for a shell.
func searchPath(env []string) string {
	value, found := "", false
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "PATH="); ok {
			value, found = v, true
		}
	}
	if !found {
		return defaultPath
	}
	return value
}

// openInRoot opens p, an absolute path inside the sandbox, as a descriptor
// that can be examined and nothing else (O_PATH), resolving it with the
// root as "/" and following the links on the way, the last one included.
func openInRoot(rootFD int, p string) (int, error) {
	rel := strings.TrimPrefix(path.Clean(p), "/")
	if rel == "" {
		rel = "."
	}
	how := unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT}
	var err error
	for try := 0; try < 32; try++ {
		var fd int
		fd, err = unix.Openat2(rootFD, rel, &how)
		if err == nil {
			return fd, nil
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if errors.Is(err, unix.ENOSYS) {
		return -1, fmt.Errorf("the kernel has no openat2: %w", err)
	}
	return -1, &os.PathError{Op: "openat2", Path: p, Err: err}
}
