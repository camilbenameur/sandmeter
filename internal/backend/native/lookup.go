//go:build linux

package native

import (
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// defaultPath is the search path of a command whose environment sets none:
// the one of the container runtimes, which images are built for.
const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// statFunc is what findProgram asks of the file system.
type statFunc func(path string) (fs.FileInfo, error)

// pathOf returns the PATH of an environment, or the default when it sets
// none. The last entry of a name wins, as everywhere else.
func pathOf(env []string) string {
	path := defaultPath
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			path = v
		}
	}
	return path
}

// findProgram finds the program a command name stands for, the way a shell does
// and before anything of the command runs. A name with a slash in it is used
// as it is, relative to the working directory. Otherwise each directory of
// path is tried in turn, an empty one standing for the working directory.
//
// The error is syscall.ENOENT when nothing of that name exists (a shell's
// 127), and syscall.EACCES when something does and cannot be run: not a
// regular file, or without an execute bit for anybody (a shell's 126).
// A file that is found but not executable does not hide an executable
// further along the path.
func findProgram(name, path string, stat statFunc) (string, error) {
	if strings.Contains(name, "/") {
		return name, checkRunnable(name, stat)
	}
	found := error(syscall.ENOENT)
	for _, dir := range strings.Split(path, ":") {
		if dir == "" {
			dir = "."
		}
		candidate := dir + "/" + name
		err := checkRunnable(candidate, stat)
		if err == nil {
			return candidate, nil
		}
		if err != syscall.ENOENT && err != syscall.ENOTDIR {
			found = err
		}
	}
	return "", found
}

// checkRunnable reports whether path names a regular file that somebody may
// execute. It does not decide for the caller's own ids: the exec that follows
// does, and its error is reported the same way.
func checkRunnable(path string, stat statFunc) error {
	info, err := stat(path)
	if err != nil {
		if e, ok := err.(*fs.PathError); ok {
			err = e.Err
		}
		if errno, ok := err.(syscall.Errno); ok {
			return errno
		}
		return syscall.ENOENT
	}
	if info.IsDir() || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return syscall.EACCES
	}
	return nil
}

// osStat is the statFunc of the running sandbox.
func osStat(path string) (fs.FileInfo, error) { return os.Stat(path) }
