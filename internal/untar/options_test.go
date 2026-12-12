package untar

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// projectOptions is how the tree of a project is extracted: nothing of the
// archive's ids, special bits, links between files or whiteouts survives.
func projectOptions() Options {
	return Options{
		IDShift:         1879048192,
		Squash:          true,
		ModeMask:        0o777,
		Whiteouts:       WhiteoutLiteral,
		RefuseHardlinks: true,
		RefuseSparse:    true,
		RefuseSpecial:   true,
	}
}

func TestSquashGivesOneOwnerAndTheMaskNoSpecialBit(t *testing.T) {
	dst, _ := sandboxDirs(t)
	opt, got := collect(projectOptions())
	stats, err := Extract(context.Background(), buildTar(t,
		owned(dirE("src/", 0o2775), 1000, 1000),
		owned(fileE("src/tool", "x", 0o6755), 1000, 50),
		owned(fileE("src/huge-id", "x", 0o4644), 4_000_000_000, 4_000_000_000),
		owned(dirE("tmp/", 0o1777), 0, 0),
		owned(linkE("src/link", "tool"), 501, 20),
		fileE("implied/f", "y", 0o600),
	), dst, opt)
	if err != nil {
		t.Fatal(err)
	}
	if len(*got) != 7 {
		t.Fatalf("%d reports, want 7: %+v", len(*got), *got)
	}
	for _, e := range *got {
		if e.UID != 1879048192 || e.GID != 1879048192 {
			t.Errorf("%s is owned by %d:%d, want the one owner %d", e.Path, e.UID, e.GID, uint32(1879048192))
		}
		if e.Mode&^0o777 != 0 {
			t.Errorf("%s has mode %04o: a bit above 0777 got through the mask", e.Path, e.Mode)
		}
	}
	for p, want := range map[string]uint32{"src": 0o775, "src/tool": 0o755, "src/huge-id": 0o644, "tmp": 0o777, "implied/f": 0o600} {
		if e := last(t, *got, p); e.Mode != want {
			t.Errorf("%s: mode %04o, want %04o", p, e.Mode, want)
		}
		fi, err := os.Lstat(filepath.Join(dst, p))
		if err != nil {
			t.Fatal(err)
		}
		if m := fi.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky); m != os.FileMode(want) {
			t.Errorf("%s has mode %v on disk, want %04o", p, m, want)
		}
	}
	// Nothing is "squashed to nobody" when everything has one owner.
	if stats.Squashed != 0 {
		t.Errorf("Squashed = %d", stats.Squashed)
	}
}

func TestRefusals(t *testing.T) {
	sparse := gnuSparse("holes", 4096, 1024, "hello")
	for name, c := range map[string]struct {
		archive *bytes.Reader
		opt     Options
		what    string
	}{
		"hard link":  {buildTar(t, fileE("a", "x", 0o644), hardE("b", "a")), Options{RefuseHardlinks: true}, "hard link"},
		"fifo":       {buildTar(t, ent{hdr: tar.Header{Typeflag: tar.TypeFifo, Name: "f", Mode: 0o600}}), Options{RefuseSpecial: true}, "device or a FIFO"},
		"device":     {buildTar(t, ent{hdr: tar.Header{Typeflag: tar.TypeBlock, Name: "sda", Devmajor: 8, Mode: 0o600}}), Options{RefuseSpecial: true}, "device or a FIFO"},
		"sparse":     {bytes.NewReader(sparse), Options{RefuseSparse: true}, "sparse"},
		"whiteout":   {buildTar(t, fileE("d/.wh.x", "", 0o644)), Options{Whiteouts: WhiteoutRefuse}, "whiteout"},
		"opaque":     {buildTar(t, fileE("d/.wh..wh..opq", "", 0o644)), Options{Whiteouts: WhiteoutRefuse}, "whiteout"},
		"everything": {buildTar(t, fileE("a", "x", 0o644), hardE("b", "a")), projectOptions(), "hard link"},
	} {
		t.Run(name, func(t *testing.T) {
			dst, _ := sandboxDirs(t)
			if c.opt.Whiteouts == WhiteoutOverlay {
				c.opt.Whiteouts = WhiteoutRecord
			}
			_, err := Extract(context.Background(), c.archive, dst, c.opt)
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.what) {
				t.Fatalf("err = %v, want a refusal of the %s", err, c.what)
			}
		})
	}
	// Without the switches the same entries are extracted, expanded or
	// skipped: the refusals are the caller's choice.
	dst, _ := sandboxDirs(t)
	if _, err := Extract(context.Background(), buildTar(t, fileE("a", "x", 0o644), hardE("b", "a"),
		ent{hdr: tar.Header{Typeflag: tar.TypeFifo, Name: "f", Mode: 0o600}}), dst, Options{Whiteouts: WhiteoutRecord}); err != nil {
		t.Fatal(err)
	}
}

func TestPAXSparseEntryIsRefusedToo(t *testing.T) {
	// The PAX form of a sparse entry carries its map in the body, so a
	// hand-made header is enough to show that the form is recognised.
	hdr := &tar.Header{Typeflag: tar.TypeReg, Name: "f", PAXRecords: map[string]string{"GNU.sparse.major": "1"}}
	if !isSparse(hdr) {
		t.Fatal("a PAX sparse header is not recognised")
	}
	if isSparse(&tar.Header{Typeflag: tar.TypeReg, Name: "f", PAXRecords: map[string]string{"mtime": "1"}}) {
		t.Fatal("an ordinary header is taken for a sparse one")
	}
}

func TestLiteralWhiteoutNamesAreOrdinaryFiles(t *testing.T) {
	dst, _ := sandboxDirs(t)
	opt, got := collect(projectOptions())
	stats, err := Extract(context.Background(), buildTar(t,
		fileE("keep", "k", 0o644),
		fileE(".wh.keep", "not a whiteout", 0o644),
		fileE("d/.wh..wh..opq", "not a marker", 0o644),
		dirE(".wh.dir/", 0o755),
		fileE(".wh.dir/f", "x", 0o644),
		fileE("x/.wh..wh.plnk", "aufs", 0o644),
	), dst, opt)
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{
		"keep":           "k",
		".wh.keep":       "not a whiteout",
		"d/.wh..wh..opq": "not a marker",
		".wh.dir/f":      "x",
		"x/.wh..wh.plnk": "aufs",
	} {
		if got := readFile(t, filepath.Join(dst, p)); got != want {
			t.Errorf("%s = %q, want %q", p, got, want)
		}
	}
	if stats.Whiteouts != 0 || stats.Opaques != 0 || stats.SkippedTotal() != 0 {
		t.Fatalf("stats = %+v: a name was given a meaning", stats)
	}
	for _, e := range *got {
		if e.Type == TypeWhiteout || e.Type == TypeOpaque {
			t.Errorf("reported %+v", e)
		}
	}
}

func TestUnknownOptionsAreRefused(t *testing.T) {
	dst, _ := sandboxDirs(t)
	for name, opt := range map[string]Options{
		"mask":      {ModeMask: 0o17777},
		"whiteouts": {Whiteouts: WhiteoutMode(9)},
	} {
		if _, err := Extract(context.Background(), buildTar(t, fileE("f", "", 0o644)), dst, opt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	assertEmpty(t, dst)
}

func inode(t *testing.T, p string) uint64 {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

func TestReplaceAppliesChangesToAnExistingTree(t *testing.T) {
	dst, sibling := sandboxDirs(t)
	opt := projectOptions()
	if _, err := Extract(context.Background(), buildTar(t,
		fileE("main.go", "v1", 0o644),
		fileE("pkg/a.go", "a1", 0o644),
		fileE("pkg/b.go", "b1", 0o644),
		fileE("was-file", "f", 0o644),
		fileE("was-dir/x", "x", 0o644),
		linkE("was-link", "pkg"),
		fileE("untouched", "u", 0o600),
	), dst, opt); err != nil {
		t.Fatal(err)
	}
	// Another name of the first main.go: if the change were written into
	// the existing file, this name would show it.
	witness := filepath.Join(dst, "witness")
	if err := os.Link(filepath.Join(dst, "main.go"), witness); err != nil {
		t.Fatal(err)
	}
	before := inode(t, filepath.Join(dst, "main.go"))
	keep := inode(t, filepath.Join(dst, "untouched"))

	opt.Replace = true
	stats, err := Extract(context.Background(), buildTar(t,
		fileE("main.go", "v2", 0o755),
		fileE("pkg/a.go", "a2", 0o644),
		// A file becomes a directory, by an entry inside it only.
		fileE("was-file/inside", "i", 0o644),
		// A directory becomes a file.
		fileE("was-dir", "now a file", 0o644),
		// A link becomes a directory with content.
		dirE("was-link/", 0o755),
		fileE("was-link/c.go", "c", 0o644),
	), dst, opt)
	if err != nil {
		t.Fatal(err)
	}
	assertEmpty(t, sibling)
	for p, want := range map[string]string{
		"main.go":         "v2",
		"witness":         "v1",
		"pkg/a.go":        "a2",
		"pkg/b.go":        "b1",
		"was-file/inside": "i",
		"was-dir":         "now a file",
		"was-link/c.go":   "c",
		"untouched":       "u",
	} {
		if got := readFile(t, filepath.Join(dst, p)); got != want {
			t.Errorf("%s = %q, want %q", p, got, want)
		}
	}
	if inode(t, filepath.Join(dst, "main.go")) == before {
		t.Error("main.go is the same inode: the change was written into the existing file")
	}
	if inode(t, filepath.Join(dst, "untouched")) != keep {
		t.Error("a file the changes do not name was replaced")
	}
	if _, err := os.Lstat(filepath.Join(dst, "pkg/c.go")); !os.IsNotExist(err) {
		t.Errorf("the directory entry was created through the link it replaces: %v", err)
	}
	if stats.ImplicitDirs != 1 {
		t.Errorf("ImplicitDirs = %d, want was-file", stats.ImplicitDirs)
	}
}

func TestWithoutReplaceAFileAboveAnEntryIsAnError(t *testing.T) {
	dst, _ := sandboxDirs(t)
	opt := projectOptions()
	if _, err := Extract(context.Background(), buildTar(t, fileE("was-file", "f", 0o644)), dst, opt); err != nil {
		t.Fatal(err)
	}
	_, err := Extract(context.Background(), buildTar(t, fileE("was-file/inside", "i", 0o644)), dst, opt)
	if err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("err = %v", err)
	}
	if got := readFile(t, filepath.Join(dst, "was-file")); got != "f" {
		t.Fatalf("was-file = %q", got)
	}
}

func TestSync(t *testing.T) {
	dst, _ := sandboxDirs(t)
	opt := projectOptions()
	opt.Sync = true
	if _, err := Extract(context.Background(), buildTar(t, fileE("a/b", "x", 0o644)), dst, opt); err != nil {
		t.Fatalf("with Sync: %v", err)
	}
}
