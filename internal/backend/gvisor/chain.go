//go:build linux

package gvisor

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// blocker is the directory that keeps an id from reaching a session.
type blocker struct {
	// Path is the directory, with links resolved.
	Path string
	// Mode, UID and GID are its permission bits and owner.
	Mode     fs.FileMode
	UID, GID uint32
}

// describe says what the directory is and why the id cannot search it.
func (b blocker) describe(id uint32) string {
	return fmt.Sprintf("%s (mode %04o, owner %d:%d) cannot be searched by the sandbox id %d", strconv.Quote(b.Path), b.Mode.Perm(), b.UID, b.GID, id)
}

// firstUnsearchable walks from dir up to "/" and returns the directory
// nearest to "/" that the id uid:gid cannot search, or nil when every
// directory on the way can be searched. It reads the permission bits by the
// class that applies to the id (owner, then group, then others), the way the
// kernel does without access control lists and without capabilities, which is
// how the Sentry and the gofer meet the files under the user namespace
// mapping. It changes nothing: no mode is ever widened to make the answer
// yes.
//
// An error means that the walk could not be made, and that nothing is known.
func firstUnsearchable(dir string, uid, gid uint32) (*blocker, error) {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("examine %s: %w", strconv.Quote(dir), err)
	}
	var found *blocker
	for p := real; ; p = filepath.Dir(p) {
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("examine %s: %w", strconv.Quote(p), err)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, fmt.Errorf("examine %s: the file system gave no owner", strconv.Quote(p))
		}
		var bit fs.FileMode
		switch {
		case st.Uid == uid:
			bit = 0o100
		case st.Gid == gid:
			bit = 0o010
		default:
			bit = 0o001
		}
		if info.Mode().Perm()&bit == 0 {
			// Keep walking up: the answer is the directory nearest to "/",
			// which is the one to open first.
			found = &blocker{Path: p, Mode: info.Mode(), UID: st.Uid, GID: st.Gid}
		}
		if p == "/" {
			return found, nil
		}
	}
}
