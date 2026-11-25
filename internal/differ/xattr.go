package differ

import (
	"bytes"
	"errors"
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
