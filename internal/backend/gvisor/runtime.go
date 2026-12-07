//go:build linux

package gvisor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/camilbenameur/sandmeter/internal/iox"
)

// Time limits of the calls to runsc that are not the command itself.
const (
	// versionTimeout bounds "runsc --version".
	versionTimeout = 5 * time.Second
	// helperTimeout bounds every other call to runsc made on behalf of a
	// command: kill, delete.
	helperTimeout = 10 * time.Second
	// helperWaitDelay is how long a helper that was killed is waited for
	// after its pipes should have closed.
	helperWaitDelay = 2 * time.Second
	// helperOutput is how much of a helper's output is kept.
	helperOutput = 4096
)

// helperEnv is the whole environment of every call to runsc that is not the
// command: nothing from the service's own environment reaches the runtime.
var helperEnv = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}

// release is a release of runsc: the day it was cut and its number on that
// day, as in "release-20261012.0".
type release struct{ day, n uint64 }

func (r release) less(o release) bool { return r.day < o.day || (r.day == o.day && r.n < o.n) }

func (r release) String() string { return fmt.Sprintf("release-%d.%d", r.day, r.n) }

// parseRelease reads "release-20261012.0" or "20261012.0". A build cut from a
// branch carries more after the number ("20261012.0-12-gabcdef"), which is
// accepted when allowSuffix is set and ignored: such a build is at least the
// release it was cut after. Anything else is refused, a development build
// ("HEAD-abcdef") included: it says nothing about which fixes it has.
func parseRelease(s string, allowSuffix bool) (release, error) {
	text := strings.TrimPrefix(s, "release-")
	day, n, found := strings.Cut(text, ".")
	if !found || len(day) != 8 {
		return release{}, fmt.Errorf("%s is not a release: want release-YYYYMMDD.N", strconv.Quote(s))
	}
	end := 0
	for end < len(n) && n[end] >= '0' && n[end] <= '9' {
		end++
	}
	d, err1 := strconv.ParseUint(day, 10, 32)
	m, err2 := strconv.ParseUint(n[:end], 10, 32)
	if err1 != nil || err2 != nil || end == 0 {
		return release{}, fmt.Errorf("%s is not a release: want release-YYYYMMDD.N", strconv.Quote(s))
	}
	if rest := n[end:]; rest != "" && !(allowSuffix && rest[0] == '-') {
		return release{}, fmt.Errorf("%s is not a release: %s follows the number", strconv.Quote(s), strconv.Quote(rest))
	}
	return release{d, m}, nil
}

// parseVersionOutput finds the release in the output of "runsc --version",
// whose first line reads "runsc version release-20261012.0".
func parseVersionOutput(out string) (release, string, error) {
	line, _, _ := strings.Cut(out, "\n")
	line = strings.TrimSpace(line)
	text, found := strings.CutPrefix(line, "runsc version ")
	if !found {
		return release{}, line, fmt.Errorf("runsc --version printed %s, which is not a runsc version line", strconv.Quote(line))
	}
	r, err := parseRelease(strings.TrimSpace(text), true)
	return r, text, err
}

// Runtime is what the backend found out about runsc when it was built:
// which file, which release, and why it cannot be used when it cannot.
type Runtime struct {
	// Path is the absolute path of the runsc binary.
	Path string
	// Release is the release runsc printed, as "release-20261012.0"; empty
	// when it could not be read.
	Release string
	// Problem says why runsc cannot be used, and is empty when it can.
	Problem string
	// Fix says what to do about Problem.
	Fix string
}

// Usable reports whether runsc can be run.
func (r Runtime) Usable() bool { return r.Problem == "" }

// fileMeta is what the trust check reads about one file.
type fileMeta struct {
	Mode     fs.FileMode
	UID, GID uint32
}

// fileSystem is the part of the file system the trust check reads. The tests
// replace it, because the check needs files that only root can make.
type fileSystem interface {
	Lstat(path string) (fileMeta, error)
	EvalSymlinks(path string) (string, error)
}

type osFS struct{}

func (osFS) Lstat(path string) (fileMeta, error) {
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		return fileMeta{}, &fs.PathError{Op: "lstat", Path: path, Err: err}
	}
	mode := fs.FileMode(st.Mode & 0o777)
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFDIR:
		mode |= fs.ModeDir
	case syscall.S_IFLNK:
		mode |= fs.ModeSymlink
	case syscall.S_IFREG:
	default:
		mode |= fs.ModeIrregular
	}
	return fileMeta{Mode: mode, UID: st.Uid, GID: st.Gid}, nil
}

func (osFS) EvalSymlinks(path string) (string, error) { return filepath.EvalSymlinks(path) }

// trustRunsc reports why path cannot be run as runsc: it is not an absolute
// clean path, it is not a regular executable file, or it or a directory above
// it belongs to somebody but root or can be written by group or others. The
// error names the offending path.
//
// The walk covers the path as given and the path it leads to when a directory
// on the way is a link: a link is followed, but the link itself and the
// directory that holds it are held to the same rule, since whoever can
// replace either decides what runs.
func trustRunsc(fsys fileSystem, path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("the runsc path %s is not an absolute, clean path: runsc is never looked up along PATH", strconv.Quote(path))
	}
	real, err := fsys.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("runsc at %s cannot be examined: %w", path, err)
	}
	meta, err := fsys.Lstat(real)
	if err != nil {
		return fmt.Errorf("runsc at %s cannot be examined: %w", path, err)
	}
	switch {
	case !meta.Mode.IsRegular():
		return fmt.Errorf("%s is not a regular file", real)
	case meta.Mode.Perm()&0o111 == 0:
		return fmt.Errorf("%s is not executable (mode %04o)", real, meta.Mode.Perm())
	}
	// The path as given may reach the file through links: each of its
	// components is held to the rule, then each of the real path's.
	for _, p := range []string{path, real} {
		for _, step := range prefixes(p) {
			m, err := fsys.Lstat(step)
			if err != nil {
				return fmt.Errorf("runsc at %s cannot be examined: %w", path, err)
			}
			if m.UID != 0 {
				return fmt.Errorf("%s belongs to uid %d, not to root: whoever owns it can replace runsc", step, m.UID)
			}
			// A link has no mode of its own worth reading: it is always 0777.
			if m.Mode&fs.ModeSymlink == 0 && m.Mode.Perm()&0o022 != 0 {
				return fmt.Errorf("%s is writable by its group or by others (mode %04o): whoever can write it can replace runsc", step, m.Mode.Perm())
			}
		}
	}
	return nil
}

// prefixes lists "/", then each longer prefix of the clean absolute path p,
// ending with p itself.
func prefixes(p string) []string {
	out := []string{"/"}
	if p == "/" {
		return out
	}
	cur := ""
	for _, part := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		cur += "/" + part
		out = append(out, cur)
	}
	return out
}

// command is how the backend runs runsc when the command is not the
// workload: a version, a kill, a delete.
type command func(ctx context.Context, timeout time.Duration, path string, args ...string) ([]byte, error)

// runHelper runs path with args under its own process group, so that a
// Ctrl-C of the group the service runs in does not reach it, with a fixed
// environment, a limit of time and a bounded copy of its output. A helper
// that outlives the limit is killed and its pipes are given WaitDelay to
// close.
func runHelper(ctx context.Context, timeout time.Duration, path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = helperEnv
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = helperWaitDelay
	out := &iox.LimitedBuffer{Limit: helperOutput}
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	if ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		err = fmt.Errorf("%s %s did not end within %s: %w", filepath.Base(path), strings.Join(args, " "), timeout, ctx.Err())
	}
	return out.Bytes(), err
}

// inspect looks at runsc the way NewBackend and Start do: the file must be
// trusted, and its release must be parsed and not older than the minimum.
func inspect(ctx context.Context, fsys fileSystem, run command, path string, minimum release) (Runtime, error) {
	rt := Runtime{Path: path}
	const fix = "install runsc as root, mode 0755, in a directory that root owns down from /, and give its full path"
	fail := func(fixText, format string, args ...any) (Runtime, error) {
		err := fmt.Errorf(format, args...)
		rt.Problem, rt.Fix = err.Error(), fixText
		return rt, err
	}
	if err := trustRunsc(fsys, path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fail(fix, "runsc is not installed at %s", path)
		}
		return fail(fix, "runsc at %s cannot be trusted: %v", path, err)
	}
	out, err := run(ctx, versionTimeout, path, "--version")
	if err != nil {
		return fail(fix, "%s --version failed: %v", path, err)
	}
	found, text, err := parseVersionOutput(string(out))
	if err != nil {
		return fail(fix, "runsc at %s: %v", path, err)
	}
	rt.Release = found.String()
	if found.less(minimum) {
		return fail("install runsc "+minimum.String()+" or a later release",
			"runsc at %s is %s, older than %s, the oldest release the gvisor backend accepts", path, strconv.Quote(text), minimum)
	}
	return rt, nil
}
