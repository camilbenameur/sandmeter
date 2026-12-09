package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/internal/fsx"
	"github.com/camilbenameur/sandmeter/receipt"
)

// opaqueMark is the attribute that makes an overlay directory hide the layers
// beneath it. Only the trusted namespace is read and written, as the differ
// does: overlayfs is never mounted with userxattr, so the sandbox can set
// user.overlay.opaque on any directory it owns and it means nothing.
const opaqueMark = "trusted.overlay.opaque"

// supersedeHashBudget is the number of bytes of dropped files Supersede reads
// to hash them. A file that does not fit is dropped and reported without a
// hash.
const supersedeHashBudget = 1 << 30

// Layer is one directory that may hold the sandbox's copy of the project: the
// upper directory of the session, or a snapshot directory. The project is
// Dir/workspace.
type Layer struct {
	// Name is what the record says for the layer: "upper", or the identifier
	// of a snapshot. Names are distinct.
	Name string
	// Dir is the directory of the layer.
	Dir string
}

// SupersedeResult is what Supersede dropped.
type SupersedeResult struct {
	// Items are the dropped entries, strictly ascending by
	// receipt.SupersededLess, no (path, layer) twice. They are the first
	// receipt.MaxSupersededEntries of the whole account, so a list that is
	// cut again by the engine at its byte bound is the one a record carries.
	Items []receipt.SupersededV2
	// Total is the number of entries dropped, exact, whatever Items holds.
	Total int64
	// Truncated is true when Items holds fewer than Total entries.
	Truncated bool
	// Unhashed is the number of dropped regular files reported without a
	// hash: beyond the hashing budget of the call, or unreadable.
	Unhashed int64
}

// xattrOps are the two extended-attribute operations Supersede needs; the
// tests replace them where the host cannot set a trusted attribute.
type xattrOps interface {
	Get(fd int, name string, buf []byte) (int, error)
	Remove(fd int, name string) error
}

type kernelAttrs struct{}

func (kernelAttrs) Get(fd int, name string, buf []byte) (int, error) {
	return unix.Fgetxattr(fd, name, buf)
}
func (kernelAttrs) Remove(fd int, name string) error { return unix.Fremovexattr(fd, name) }

type supersedeHooks struct {
	attrs     xattrOps
	keep      int
	hashLimit int64
	// privileged reports whether the process may read the trusted attribute.
	// Nil means the kernel's attribute table is in use and the process is
	// asked; a test that supplies its own attribute table need not be root.
	privileged func() error
}

// ErrNotPrivileged is returned by Supersede when the process does not hold
// CAP_SYS_ADMIN. Without it the kernel answers "no such attribute" for every
// trusted attribute, so every opaque directory would go unseen and the host's
// version would stay hidden while the account reported a clean supersede.
var ErrNotPrivileged = errors.New("the process lacks CAP_SYS_ADMIN, which reading the overlay opaque mark needs")

// requireSysAdmin returns ErrNotPrivileged unless the calling thread holds
// CAP_SYS_ADMIN in its effective set.
func requireSysAdmin() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("read the capabilities of the process: %w", err)
	}
	if data[0].Effective&(1<<unix.CAP_SYS_ADMIN) == 0 {
		return ErrNotPrivileged
	}
	return nil
}

// Change is a path the host changed, as ApplyDelta reports it.
type Change struct {
	// Path is the project path, clean, relative and slash separated.
	Path string
	// Type is what the host has at Path now: changeset.TypeFile,
	// changeset.TypeDir or changeset.TypeSymlink.
	Type string
	// Mode is the permission bits of the host's entry. Only a directory's
	// is used.
	Mode uint32
}

// Supersede lets the host win. changed are the paths the host wrote or
// replaced and deleted the paths it removed (Applied.Changes and
// Applied.Deleted); for each of them and in each layer, whatever the sandbox
// holds at that path is dealt with:
//
//   - at a path the host now has as a file or a symbolic link, or at a path
//     the host removed, whatever the sandbox wrote there is removed: a file, a
//     symbolic link, a whiteout, or a directory with everything below it. A
//     directory counts as one item, of type "dir";
//   - at a path the host now has as a directory, a directory of the sandbox is
//     kept, with what it holds: the sandbox's files below it are not the
//     host's to drop, and each of the host's own entries below it is a path
//     of its own. Its opaque mark is cleared, so that the host's entries show
//     through, and its mode is set to the host's, because a directory the
//     sandbox only copied up carries the mode it had then. Anything else of
//     the sandbox at that path (a file, a whiteout) is removed.
//
// What would still hide the host's version of a changed path is removed
// too: on an ancestor of the path, a whiteout or a non-directory is removed,
// and an opaque mark is cleared (the directory and what it holds stay). A
// hiding "workspace" itself is reported at the path ".". A path the host
// removed has no version to hide, so nothing above it is touched, the
// project directory included: the sandbox's deletion of a directory stays
// when the host deletes one file in it, and a call with deleted paths only
// leaves the project directory's whiteout or opaque mark alone.
//
// The engine guarantees that no overlay of the session is mounted and that no
// sandbox process is alive, and that it passes every layer (the upper and
// each snapshot directory), so that restoring a snapshot later cannot bring a
// stale copy back. Every walk is by descriptor and follows no link; a
// subtree goes through fsx.RemoveTree, which holds a bounded number of
// descriptors whatever the depth. The caller needs CAP_SYS_ADMIN to read and
// clear the trusted attribute: without it the kernel answers "no such
// attribute" and a mark would go unseen, so a call with changed paths and
// without the capability returns ErrNotPrivileged and touches nothing. A call
// with deleted paths only reads no mark and needs no privilege of its own.
//
// On an error the result holds what was dropped before it. The errors do not
// carry the paths of the layer directories, so that their text may be shown
// to the client.
func Supersede(ctx context.Context, layers []Layer, changed []Change, deleted []string) (*SupersedeResult, error) {
	return supersede(ctx, layers, changed, deleted, supersedeHooks{})
}

func supersede(ctx context.Context, layers []Layer, changed []Change, deleted []string, hk supersedeHooks) (*SupersedeResult, error) {
	if hk.attrs == nil {
		hk.attrs = kernelAttrs{}
		if hk.privileged == nil {
			hk.privileged = requireSysAdmin
		}
	}
	if hk.keep <= 0 {
		hk.keep = receipt.MaxSupersededEntries
	}
	if hk.hashLimit == 0 {
		hk.hashLimit = supersedeHashBudget
	}
	seen := map[string]bool{}
	for _, l := range layers {
		if l.Name == "" || l.Dir == "" {
			return nil, errors.New("supersede: a layer needs a name and a directory")
		}
		if seen[l.Name] {
			return nil, fmt.Errorf("supersede: the layer %s is listed twice", quoted(l.Name))
		}
		seen[l.Name] = true
	}
	sortedChanged := make([]Change, 0, len(changed))
	for _, c := range changed {
		if err := changeset.CheckPath(c.Path); err != nil {
			return nil, fmt.Errorf("supersede: the path %s: %w", quoted(c.Path), err)
		}
		switch c.Type {
		case changeset.TypeFile, changeset.TypeDir, changeset.TypeSymlink:
		default:
			return nil, fmt.Errorf("supersede: the path %s has the type %s, which a project does not hold", quoted(c.Path), quoted(c.Type))
		}
		sortedChanged = append(sortedChanged, c)
	}
	sort.SliceStable(sortedChanged, func(i, j int) bool { return sortedChanged[i].Path < sortedChanged[j].Path })
	sortedChanged = compactChanges(sortedChanged)
	sortedDeleted := make([]string, 0, len(deleted))
	for _, p := range deleted {
		if err := changeset.CheckPath(p); err != nil {
			return nil, fmt.Errorf("supersede: the path %s: %w", quoted(p), err)
		}
		sortedDeleted = append(sortedDeleted, p)
	}
	sort.Strings(sortedDeleted)
	sortedDeleted = compact(sortedDeleted)

	// Invariant: the opaque mark is read from the trusted namespace, where an
	// unprivileged caller is told "no such attribute" for a mark that is
	// there. Whenever a mark is going to be read (the host wrote something),
	// the privilege is checked first, so that a missing capability is an
	// error and never a supersede that silently left a directory hiding the
	// host's version.
	if hk.privileged != nil && len(sortedChanged) > 0 && len(layers) > 0 {
		if err := hk.privileged(); err != nil {
			return &SupersedeResult{Items: []receipt.SupersededV2{}}, fmt.Errorf("supersede: %w", err)
		}
	}
	s := &superseder{ctx: ctx, hk: hk, res: &SupersedeResult{Items: []receipt.SupersededV2{}}}
	var err error
	if len(sortedChanged) > 0 || len(sortedDeleted) > 0 {
		for _, l := range layers {
			if err = s.layer(l, sortedChanged, sortedDeleted); err != nil {
				err = fmt.Errorf("supersede: layer %s: %w", quoted(l.Name), withoutPath(err, l.Dir))
				break
			}
		}
	}
	s.finish()
	return s.res, err
}

// compactChanges drops a path listed twice, keeping the first.
func compactChanges(sorted []Change) []Change {
	out := sorted[:0]
	for i, c := range sorted {
		if i == 0 || sorted[i-1].Path != c.Path {
			out = append(out, c)
		}
	}
	return out
}

func compact(sorted []string) []string {
	out := sorted[:0]
	for i, p := range sorted {
		if i == 0 || sorted[i-1] != p {
			out = append(out, p)
		}
	}
	return out
}

type superseder struct {
	ctx      context.Context
	hk       supersedeHooks
	res      *SupersedeResult
	name     string // the layer being walked
	hashUsed int64
}

// finish sorts the items and cuts them to the bound.
func (s *superseder) finish() {
	s.sortItems()
	if len(s.res.Items) > s.hk.keep {
		s.res.Items = s.res.Items[:s.hk.keep]
	}
	s.res.Truncated = s.res.Total > int64(len(s.res.Items))
}

func (s *superseder) sortItems() {
	items := s.res.Items
	sort.Slice(items, func(i, j int) bool { return receipt.SupersededLess(items[i], items[j]) })
}

func (s *superseder) add(path, typ, sum string) {
	text, escaped := receipt.EscapeName(path)
	s.res.Items = append(s.res.Items, receipt.SupersededV2{Path: text, PathEscaped: escaped, Type: typ, SHA256: sum, Layer: s.name})
	s.res.Total++
	// Bounded memory: only the smallest items can ever be listed.
	if len(s.res.Items) >= 2*s.hk.keep {
		s.sortItems()
		s.res.Items = s.res.Items[:s.hk.keep]
	}
}

func (s *superseder) layer(l Layer, changed []Change, deleted []string) error {
	s.name = l.Name
	lf, err := os.Open(l.Dir)
	if err != nil {
		return err
	}
	defer lf.Close()
	var st unix.Stat_t
	err = unix.Fstatat(int(lf.Fd()), Dir, &st, unix.AT_SYMLINK_NOFOLLOW)
	switch {
	case errors.Is(err, unix.ENOENT):
		return nil
	case err != nil:
		return err
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		if len(changed) == 0 {
			// A path the host removed has nothing to show, so the sandbox's
			// replacement of the project directory stays when the host only
			// deleted files.
			return nil
		}
		// The sandbox replaced the project directory itself: everything the
		// host has is hidden.
		return s.dropHere(lf, Dir, ".", &st)
	}
	ws, err := fsx.OpenBeneath(lf, Dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW)
	if err != nil {
		return err
	}
	defer ws.Close()
	// Invariant: the project directory's opaque mark hides what the host
	// wrote, never what it removed, so it is cleared only when the host wrote
	// or replaced something. A sandbox that emptied the project directory
	// keeps it empty when the host deletes one unrelated file.
	if len(changed) > 0 {
		if err := s.clearOpaque(ws, "."); err != nil {
			return err
		}
	}
	for _, c := range changed {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		if err := s.one(ws, c); err != nil {
			return fmt.Errorf("%s: %w", quoted(c.Path), err)
		}
	}
	for _, p := range deleted {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		if err := s.oneDeleted(ws, p); err != nil {
			return fmt.Errorf("%s: %w", quoted(p), err)
		}
	}
	return nil
}

// one drops what a layer holds at the changed path c.Path, below the open
// project directory ws, and what hides the host's version above it.
func (s *superseder) one(ws *os.File, c Change) error {
	comps := strings.Split(c.Path, "/")
	dir := ws
	defer func() {
		if dir != ws {
			dir.Close()
		}
	}()
	for i, name := range comps {
		var st unix.Stat_t
		err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if err != nil {
			return err
		}
		prefix := strings.Join(comps[:i+1], "/")
		last := i == len(comps)-1
		isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
		if last && isDir && c.Type == changeset.TypeDir {
			// The host has a directory here and so has the sandbox: both
			// stay, and the host's entries below it are paths of their own.
			return s.keepDir(dir, name, prefix, c.Mode)
		}
		if last || !isDir {
			// The path itself, or something that is not a directory where a
			// directory has to be: either way it goes, and nothing is below.
			return s.dropHere(dir, name, prefix, &st)
		}
		child, err := openDirAt(dir, name)
		if err != nil {
			return err
		}
		if dir != ws {
			dir.Close()
		}
		dir = child
		if err := s.clearOpaque(dir, prefix); err != nil {
			return err
		}
	}
	return nil
}

// oneDeleted drops what a layer holds at the path rel, which the host
// removed. The host has no version of it, so nothing above it can hide
// anything: the walk to it touches no ancestor, and ends at the first one
// that is not a directory, because nothing the sandbox holds is below it.
func (s *superseder) oneDeleted(ws *os.File, rel string) error {
	comps := strings.Split(rel, "/")
	dir := ws
	defer func() {
		if dir != ws {
			dir.Close()
		}
	}()
	for i, name := range comps {
		var st unix.Stat_t
		err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if err != nil {
			return err
		}
		if i == len(comps)-1 {
			return s.dropHere(dir, name, rel, &st)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return nil
		}
		child, err := openDirAt(dir, name)
		if err != nil {
			return err
		}
		if dir != ws {
			dir.Close()
		}
		dir = child
	}
	return nil
}

// openDirAt opens the directory name of d without following a link.
func openDirAt(d *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(d.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// keepDir keeps the sandbox's directory name of d, where the host has a
// directory too: it clears its opaque mark and gives it the host's mode.
// The mode is not an item of the account: a directory the sandbox only copied
// up holds the mode it had at the time, which is out of date, and not
// something the sandbox wrote.
func (s *superseder) keepDir(d *os.File, name, path string, mode uint32) error {
	child, err := openDirAt(d, name)
	if err != nil {
		return err
	}
	defer child.Close()
	if err := s.clearOpaque(child, path); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(child.Fd()), &st); err != nil {
		return err
	}
	if want := mode & 0o777; st.Mode&0o7777 != want {
		if err := unix.Fchmod(int(child.Fd()), want); err != nil {
			return fmt.Errorf("give the directory the host's mode: %w", err)
		}
	}
	return nil
}

// clearOpaque removes the opaque mark of the open directory, if it has one.
func (s *superseder) clearOpaque(d *os.File, path string) error {
	var v [1]byte
	n, err := s.hk.attrs.Get(int(d.Fd()), opaqueMark, v[:])
	switch {
	case err == nil:
		if n != 1 || v[0] != 'y' {
			return nil
		}
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.ERANGE):
		return nil
	default:
		return fmt.Errorf("read the opaque mark: %w", err)
	}
	if err := s.hk.attrs.Remove(int(d.Fd()), opaqueMark); err != nil && !errors.Is(err, unix.ENODATA) {
		return fmt.Errorf("clear the opaque mark: %w", err)
	}
	s.add(path, receipt.TypeOpaque, "")
	return nil
}

// dropHere removes the entry name of the open directory d, whose stat is st,
// and reports it as path.
func (s *superseder) dropHere(d *os.File, name, path string, st *unix.Stat_t) error {
	fd := int(d.Fd())
	typ, sum := receipt.TypeOther, ""
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		if err := fsx.RemoveTree(s.ctx, d, name); err != nil {
			return err
		}
		s.add(path, receipt.TypeDir, "")
		return nil
	case unix.S_IFLNK:
		typ = receipt.TypeSymlink
	case unix.S_IFREG:
		typ = receipt.TypeFile
		sum = s.hash(fd, name, st)
	case unix.S_IFCHR:
		if st.Rdev == 0 {
			typ = receipt.TypeWhiteout
		}
	}
	if err := unix.Unlinkat(fd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	s.add(path, typ, sum)
	return nil
}

// hash returns the SHA-256 of a regular file, or "" within the budget's
// limits. It follows no link and does not block on a special file.
func (s *superseder) hash(dirfd int, name string, st *unix.Stat_t) string {
	if st.Size > s.hk.hashLimit-s.hashUsed {
		s.res.Unhashed++
		return ""
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		s.res.Unhashed++
		return ""
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var now unix.Stat_t
	if unix.Fstat(fd, &now) != nil || now.Mode&unix.S_IFMT != unix.S_IFREG {
		s.res.Unhashed++
		return ""
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, st.Size))
	s.hashUsed += n
	if err != nil || n != st.Size {
		s.res.Unhashed++
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
