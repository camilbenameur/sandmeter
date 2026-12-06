package differ

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/receipt"
)

const (
	// overlayPrefix is the prefix of the attributes overlayfs keeps for
	// itself on the layers of a mount made by root.
	overlayPrefix = "trusted.overlay."
	// opaqueMark is the attribute that makes a directory hide the lower
	// layers beneath it.
	opaqueMark = overlayPrefix + "opaque"
	// attrListMax is the largest list of attribute names the kernel
	// returns for one file (XATTR_LIST_MAX).
	attrListMax = 64 << 10
)

// XattrReader reads the extended attributes of an open file. Its two
// methods have the meaning and the errors of fgetxattr(2) and
// flistxattr(2).
type XattrReader interface {
	// Get copies the value of the attribute name into buf and returns its
	// length. A value longer than buf is ERANGE; no such attribute is
	// ENODATA.
	Get(fd int, name string, buf []byte) (int, error)
	// List copies the names of the attributes of the file into buf, each
	// followed by a zero byte, and returns the length of the whole.
	List(fd int, buf []byte) (int, error)
}

// kernelXattrs is the XattrReader of a walk that was given none.
type kernelXattrs struct{}

func (kernelXattrs) Get(fd int, name string, buf []byte) (int, error) {
	return unix.Fgetxattr(fd, name, buf)
}

func (kernelXattrs) List(fd int, buf []byte) (int, error) {
	return unix.Flistxattr(fd, buf)
}

// setXattrs records the names of the attributes of the open file in e:
// sorted as recorded, without overlayfs's own marks, and no more than the
// record format lists. It reports whether e now holds the whole list.
func (w *walker) setXattrs(e *receipt.DiffEntryV2, fd int) (whole bool) {
	if w.attrs == nil {
		w.attrs = make([]byte, attrListMax)
	}
	n, err := w.xattrs.List(fd, w.attrs)
	if err != nil {
		// A filesystem without attributes has none to list. After any
		// other failure the list is unknown, and an unknown list must not
		// read as an empty one.
		if !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.ENODATA) {
			e.XattrsTruncated = true
		}
		return !e.XattrsTruncated
	}
	var names []string
	for _, raw := range bytes.Split(w.attrs[:n], []byte{0}) {
		if len(raw) == 0 || bytes.HasPrefix(raw, []byte(overlayPrefix)) {
			continue
		}
		text, _ := receipt.EscapeXattr(string(raw))
		names = append(names, text)
	}
	if len(names) == 0 {
		return true
	}
	sort.Strings(names)
	if len(names) > receipt.MaxXattrNames {
		names = names[:receipt.MaxXattrNames]
		e.XattrsTruncated = true
	}
	for _, text := range names {
		// A recorded name that begins with a double quote is a quoted one,
		// and no other is: that is the rule of the record format.
		if strings.HasPrefix(text, `"`) {
			e.XattrsEscaped = true
		}
	}
	e.Xattrs = names
	return !e.XattrsTruncated
}

// probeMark is the attribute CheckTrustedXattrs sets. It is in the trusted
// namespace and outside overlayfs's own, so that a probe never reads as one
// of its marks.
const probeMark = "trusted.sandmeter.probe"

// CheckTrustedXattrs proves that this process can read the marks overlayfs
// leaves in the layers, which Diff cannot prove by itself: the kernel hides
// the trusted namespace from a process without CAP_SYS_ADMIN by answering
// that no attribute exists, so a diff taken without it would label every
// opaque directory as an ordinary one, with every file below it a
// modification, and say "complete".
//
// It creates a directory in dir, which must be on the same kind of
// filesystem as the layers (the session's directory is the place), sets a
// trusted attribute on it, reads it back with x (nil for the kernel's own
// calls, as in Input.Xattrs), and removes the directory. An engine runs it
// once at start-up, as the user it walks as, and refuses to sign diffs when
// it fails. The error says what to change.
func CheckTrustedXattrs(dir string, x XattrReader) (err error) {
	if x == nil {
		x = kernelXattrs{}
	}
	scratch, err := os.MkdirTemp(dir, ".xattr-probe-")
	if err != nil {
		return fmt.Errorf("diff: check the trusted attributes: create a scratch directory: %w", err)
	}
	defer func() {
		if rerr := os.Remove(scratch); rerr != nil && err == nil {
			err = fmt.Errorf("diff: check the trusted attributes: remove the scratch directory: %w", rerr)
		}
	}()
	const want = "y"
	if err := unix.Setxattr(scratch, probeMark, []byte(want), 0); err != nil {
		if errors.Is(err, unix.EPERM) {
			return fmt.Errorf("diff: this process cannot set a trusted attribute (%w); the walk of the layers needs CAP_SYS_ADMIN to read overlayfs's marks, so run it as the host's root", err)
		}
		return fmt.Errorf("diff: the filesystem of %s cannot hold a trusted attribute (%w); the layers must live on one that can (ext4, xfs, btrfs, tmpfs)", dir, err)
	}
	fd, err := openRoot(scratch)
	if err != nil {
		return fmt.Errorf("diff: check the trusted attributes: open the scratch directory: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	var got [1]byte
	n, err := x.Get(fd, probeMark, got[:])
	if err != nil {
		return fmt.Errorf("diff: this process set a trusted attribute and cannot read it back (%w); it needs CAP_SYS_ADMIN in the initial user namespace, or every directory reads as having no overlay mark", err)
	}
	if n != len(want) || string(got[:n]) != want {
		return fmt.Errorf("diff: a trusted attribute read back as %q, want %q; the walk cannot be trusted to read overlayfs's marks", got[:n], want)
	}
	return nil
}
