package hostprobe

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/camilbenameur/sandmeter/internal/layout"
)

// The check of the installation, and the walk it shares with the check of
// runsc: who can change what a path leads to.

// maxLinks bounds the symbolic links followed while walking one path.
const maxLinks = 40

// errUntrusted is the error of a path that somebody other than root can
// change. Its text says which part and why.
type errUntrusted struct{ reason string }

func (e *errUntrusted) Error() string { return e.reason }

func untrusted(format string, args ...any) error {
	return &errUntrusted{fmt.Sprintf(format, args...)}
}

// rootOnly reports why a file is not root's alone to change: nil when root
// owns it and neither its group nor others can write to it.
func rootOnly(path string, st FileStat) error {
	if st.UID != 0 {
		return untrusted("%s belongs to uid %d, not to root", path, st.UID)
	}
	if st.Mode.Perm()&0o022 != 0 {
		return untrusted("%s can be written by its group or by others (mode %04o)", path, st.Mode.Perm())
	}
	return nil
}

// walk follows path from the root of the filesystem and returns its last
// component: where it really is, and what it is. The last component is not
// followed if it is a link; the caller decides what a link there means.
//
// Invariant: every directory on the way is owned by root and writable by
// root only, and every link on the way is root's. Then nobody but root can
// change which file the path leads to, between this check and any later use
// of the path. A directory that fails the rule ends the walk with an
// errUntrusted; a component that does not exist ends it with an error that
// is fs.ErrNotExist.
func (p *probe) walk(path string) (resolved string, st FileStat, err error) {
	if !filepath.IsAbs(path) {
		return "", FileStat{}, untrusted("%s is not an absolute path", path)
	}
	rest := strings.Split(filepath.Clean(path), "/")[1:]
	cur := "/"
	st, err = p.host.Lstat(cur)
	if err != nil {
		return "", FileStat{}, err
	}
	if err := rootOnly(cur, st); err != nil {
		return "", FileStat{}, err
	}
	links := 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			// Only a link target brings this in. cur is a real directory
			// whose parents were all checked on the way down.
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, name)
		st, err = p.host.Lstat(next)
		if err != nil {
			return "", FileStat{}, err
		}
		last := len(rest) == 0
		switch {
		case st.Mode&fs.ModeSymlink != 0:
			if last {
				return next, st, nil
			}
			if st.UID != 0 {
				return "", FileStat{}, untrusted("the link %s belongs to uid %d, not to root", next, st.UID)
			}
			if links++; links > maxLinks {
				return "", FileStat{}, untrusted("%s goes through more than %d links", path, maxLinks)
			}
			target, err := p.host.Readlink(next)
			if err != nil {
				return "", FileStat{}, err
			}
			// The target is taken apart as it is written, not cleaned first:
			// "a/../b" names b only when a is not itself a link.
			rest = append(strings.Split(target, "/"), rest...)
			if filepath.IsAbs(target) {
				cur = "/"
			}
		case last:
			return next, st, nil
		case !st.Mode.IsDir():
			return "", FileStat{}, untrusted("%s is not a directory", next)
		default:
			if err := rootOnly(next, st); err != nil {
				return "", FileStat{}, err
			}
			cur = next
		}
	}
	// The path was the root directory, or a link led back to a directory
	// that is already checked.
	st, err = p.host.Lstat(cur)
	return cur, st, err
}

// findings collects what the installation check found: what is wrong, and
// what could not be looked at.
type findings struct {
	wrong, unseen []string
}

func (f *findings) add(what string, err error) {
	var u *errUntrusted
	if errors.As(err, &u) {
		f.wrong = append(f.wrong, what+": "+u.reason)
		return
	}
	f.unseen = append(f.unseen, fmt.Sprintf("%s could not be examined (%s)", what, why(err)))
}

// checkProgram examines the running executable: the first process of every
// sandbox is this file, started as root.
func (p *probe) checkProgram(f *findings) {
	exe, err := p.host.Executable()
	if err != nil {
		f.unseen = append(f.unseen, fmt.Sprintf("the running executable could not be named (%v)", err))
		return
	}
	path, st, err := p.walk(exe)
	switch {
	case err != nil:
		f.add("the executable "+printable(exe), err)
	case !st.Mode.IsRegular():
		f.wrong = append(f.wrong, fmt.Sprintf("the executable %s is not a regular file", printable(exe)))
	default:
		if err := rootOnly(path, st); err != nil {
			f.add("the executable", err)
		}
	}
}

// checkStore examines the home or the state directory. One that does not
// exist yet is fine: the service creates it, closed.
func (p *probe) checkStore(f *findings, what, dir string) {
	path, st, err := p.walk(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		f.add("the "+what+" directory "+dir, err)
	case st.Mode&fs.ModeSymlink != 0:
		f.wrong = append(f.wrong, fmt.Sprintf("the %s directory %s is a symbolic link: a store is a directory of its own", what, dir))
	case !st.Mode.IsDir():
		f.wrong = append(f.wrong, fmt.Sprintf("the %s directory %s is not a directory", what, dir))
	case st.UID != 0:
		f.wrong = append(f.wrong, fmt.Sprintf("the %s directory %s belongs to uid %d, not to root", what, path, st.UID))
	case st.Mode.Perm()&^layout.DirMode != 0:
		// The stores hold files owned by the ids of sandboxes, set-user-ID
		// bits included: nobody but root may reach into them.
		f.wrong = append(f.wrong, fmt.Sprintf("the %s directory %s has mode %04o and must give its group and others nothing (%04o)", what, path, st.Mode.Perm(), layout.DirMode))
	}
}

func (p *probe) checkInstall(context.Context) Check {
	const fix = "install sandmeter from its package, or put the binary in a directory that root owns down from / with mode 0755; give the home and state directories to root with mode 0700 (chown root:root, chmod 700)"
	var f findings
	p.checkProgram(&f)
	if p.homeErr != nil {
		f.wrong = append(f.wrong, p.homeErr.Error())
	} else {
		p.checkStore(&f, "home", p.home.Dir)
		p.checkStore(&f, "state", p.home.State())
	}
	switch {
	case len(f.wrong) > 0:
		return no(fix, "%s", strings.Join(append(f.wrong, f.unseen...), "; "))
	case len(f.unseen) > 0:
		return unknown("", "%s", strings.Join(f.unseen, "; "))
	}
	return yes("the executable and the directories above it are root's alone to change; the home and state directories are closed to everybody else or not created yet")
}
