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
}

// Supersede lets the host win. paths are the project paths the host changed
// (Applied.Changed and Applied.Deleted); for each of them and in each layer,
// whatever the sandbox wrote at that path is removed: a file, a symbolic link,
// a whiteout (the sandbox deleted what the host now has), or a directory with
// everything below it. A directory counts as one item, of type "dir".
//
// What would still hide the host's version is removed too: on an ancestor of
// the path, a whiteout or a non-directory is removed, and an opaque mark is
// cleared (the directory and what it holds stay). A hiding "workspace" itself
// is reported at the path ".".
//
// The engine guarantees that no overlay of the session is mounted and that no
// sandbox process is alive, and that it passes every layer (the upper and
// each snapshot directory), so that restoring a snapshot later cannot bring a
// stale copy back. Every walk is by descriptor and follows no link; a
// subtree goes through fsx.RemoveTree, which holds a bounded number of
// descriptors whatever the depth. The caller needs CAP_SYS_ADMIN to read and
// clear the trusted attribute: without it the kernel answers "no such
// attribute" and a mark would go unseen.
//
// On an error the result holds what was dropped before it.
func Supersede(ctx context.Context, layers []Layer, paths []string) (*SupersedeResult, error) {
	return supersede(ctx, layers, paths, supersedeHooks{})
}

func supersede(ctx context.Context, layers []Layer, paths []string, hk supersedeHooks) (*SupersedeResult, error) {
	if hk.attrs == nil {
		hk.attrs = kernelAttrs{}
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
	sorted := make([]string, 0, len(paths))
	for _, p := range paths {
		if err := changeset.CheckPath(p); err != nil {
			return nil, fmt.Errorf("supersede: the path %s: %w", quoted(p), err)
		}
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	sorted = compact(sorted)

	s := &superseder{ctx: ctx, hk: hk, res: &SupersedeResult{Items: []receipt.SupersededV2{}}}
	var err error
	if len(sorted) > 0 {
		for _, l := range layers {
			if err = s.layer(l, sorted); err != nil {
				err = fmt.Errorf("supersede: layer %s: %w", quoted(l.Name), err)
				break
			}
		}
	}
	s.finish()
	return s.res, err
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

func (s *superseder) layer(l Layer, paths []string) error {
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
		// The sandbox replaced the project directory itself: everything the
		// host has is hidden.
		return s.dropHere(lf, Dir, ".", &st)
	}
	ws, err := fsx.OpenBeneath(lf, Dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW)
	if err != nil {
		return err
	}
	defer ws.Close()
	if err := s.clearOpaque(ws, "."); err != nil {
		return err
	}
	for _, p := range paths {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		if err := s.one(ws, p); err != nil {
			return fmt.Errorf("%s: %w", quoted(p), err)
		}
	}
	return nil
}

// one drops what a layer holds at rel, below the open project directory ws.
func (s *superseder) one(ws *os.File, rel string) error {
	comps := strings.Split(rel, "/")
	dir := ws
	defer func() {
		if dir != ws {
			dir.Close()
		}
	}()
	for i, c := range comps {
		var st unix.Stat_t
		err := unix.Fstatat(int(dir.Fd()), c, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if err != nil {
			return err
		}
		prefix := strings.Join(comps[:i+1], "/")
		last := i == len(comps)-1
		isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
		if last || !isDir {
			// The path itself, or something that is not a directory where a
			// directory has to be: either way it goes, and nothing is below.
			return s.dropHere(dir, c, prefix, &st)
		}
		fd, err := unix.Openat(int(dir.Fd()), c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		child := os.NewFile(uintptr(fd), c)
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
