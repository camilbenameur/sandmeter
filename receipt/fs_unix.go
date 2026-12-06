//go:build unix

package receipt

import (
	"io/fs"
	"syscall"
)

// privateKeysSupported says whether this system has what a signing key on
// disk needs: an owner and a mode that mean something.
const privateKeysSupported = true

// Flags for opening a file that someone else may have put there: do not
// follow a symbolic link at the last component, and do not wait on a FIFO or
// a device.
const (
	openNoFollow = syscall.O_NOFOLLOW
	openNonblock = syscall.O_NONBLOCK
)

// ownerUID returns the uid that owns a file.
func ownerUID(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
