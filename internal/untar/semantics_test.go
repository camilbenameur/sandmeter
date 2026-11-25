package untar

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// collect returns options that record every reported entry, and the record.
func collect(opt Options) (Options, *[]Entry) {
	var got []Entry
	opt.OnEntry = func(e Entry) error {
		got = append(got, e)
		return nil
	}
	return opt, &got
}

// last returns the last report for path.
func last(t *testing.T, got []Entry, path string) Entry {
	t.Helper()
	for i := len(got) - 1; i >= 0; i-- {
		if got[i].Path == path {
			return got[i]
		}
	}
	t.Fatalf("no entry reported for %q in %+v", path, got)
	return Entry{}
}

func owned(e ent, uid, gid int) ent {
	e.hdr.Uid, e.hdr.Gid = uid, gid
	return e
}

// The ids cannot be applied without root, so the tests read what was
// computed for each entry from the report: it is what a root caller applies.
func TestIDOutsideTheRangeIsSquashedAndLosesSetuid(t *testing.T) {
	const shift = 1879048192
	dst, _ := sandboxDirs(t)
	opt, got := collect(Options{IDShift: shift, Whiteouts: WhiteoutRecord})
	stats, err := Extract(context.Background(), buildTar(t,
		owned(fileE("bin/su", "x", 0o4755), 1_000_000, 1_000_000),
		owned(fileE("bin/sg", "x", 0o2755), 0, 70_000),
		owned(fileE("bin/in", "x", 0o6755), 65535, 65535),
		owned(dirE("d/", 0o2775), 65536, 5),
		owned(linkE("l", "bin/in"), 123456, 5),
		owned(fileE("bin/root", "x", 0o4755), 0, 0),
	), dst, opt)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path     string
		uid, gid uint32
		mode     uint32
	}{
		{"bin/su", shift + 65534, shift + 65534, 0o755},
		{"bin/sg", shift, shift + 65534, 0o755},
		{"bin/in", shift + 65535, shift + 65535, 0o6755},
		{"d", shift + 65534, shift + 5, 0o775},
		{"l", shift + 65534, shift + 5, 0},
		{"bin/root", shift, shift, 0o4755},
	} {
		e := last(t, *got, c.path)
		if e.UID != c.uid || e.GID != c.gid || e.Mode != c.mode {
			t.Errorf("%s: owner %d:%d mode %04o, want %d:%d mode %04o", c.path, e.UID, e.GID, e.Mode, c.uid, c.gid, c.mode)
		}
		if e.UID < shift || e.UID >= shift+DefaultIDRange || e.GID < shift || e.GID >= shift+DefaultIDRange {
			t.Errorf("%s: owner %d:%d is outside the range of the sandbox", c.path, e.UID, e.GID)
		}
	}
	if stats.Squashed != 4 {
		t.Errorf("Squashed = %d, want 4", stats.Squashed)
	}
	// The modes on disk are the computed ones.
	for p, want := range map[string]os.FileMode{
		"bin/su":   0o755,
		"bin/sg":   0o755,
		"bin/in":   0o755 | os.ModeSetuid | os.ModeSetgid,
		"bin/root": 0o755 | os.ModeSetuid,
	} {
		fi, err := os.Lstat(filepath.Join(dst, p))
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid); got != want {
			t.Errorf("%s has mode %v on disk, want %v", p, got, want)
		}
	}
}

func TestSmallerIDRange(t *testing.T) {
	dst, _ := sandboxDirs(t)
	opt, got := collect(Options{IDShift: 5000, IDRange: 1000, Whiteouts: WhiteoutRecord})
	if _, err := Extract(context.Background(), buildTar(t,
		owned(fileE("a", "", 0o4755), 999, 999),
		owned(fileE("b", "", 0o4755), 1000, 0),
	), dst, opt); err != nil {
		t.Fatal(err)
	}
	if e := last(t, *got, "a"); e.UID != 5999 || e.Mode != 0o4755 {
		t.Errorf("a: %+v", e)
	}
	// The range does not hold 65534: the last id of the range stands in.
	if e := last(t, *got, "b"); e.UID != 5999 || e.GID != 5000 || e.Mode != 0o755 {
		t.Errorf("b: %+v", e)
	}
}

func TestNegativeIDIsRefused(t *testing.T) {
	dst, _ := sandboxDirs(t)
	root, err := os.OpenRoot(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	e := &extractor{ctx: context.Background(), root: root, idRange: DefaultIDRange}
	if _, _, _, err := e.owner(&tar.Header{Uid: -1}); err == nil {
		t.Fatal("a negative uid was given an owner")
	}
}

func TestImplicitParentsDoNotDependOnTheUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)

	dst := t.TempDir()
	if err := os.Chmod(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	const shift = 100000
	opt, got := collect(Options{IDShift: shift, Whiteouts: WhiteoutRecord})
	stats, err := Extract(context.Background(), buildTar(t,
		fileE("app/bin/tool", "x", 0o755),
		dirE("listed/", 0o750),
		fileE("listed/f", "y", 0o644),
	), dst, opt)
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{
		".":            0o755,
		"app":          0o755,
		"app/bin":      0o755,
		"app/bin/tool": 0o755,
		"listed":       0o750,
		"listed/f":     0o644,
	} {
		fi, err := os.Stat(filepath.Join(dst, p))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s has mode %v under umask 077, want %v", p, fi.Mode().Perm(), want)
		}
	}
	if stats.ImplicitDirs != 2 {
		t.Errorf("ImplicitDirs = %d, want 2", stats.ImplicitDirs)
	}
	for _, p := range []string{"app", "app/bin"} {
		e := last(t, *got, p)
		if !e.Implicit || e.Type != TypeDir || e.UID != shift || e.GID != shift || e.Mode != 0o755 {
			t.Errorf("%s: %+v, want an implicit directory of the sandbox's root with mode 0755", p, e)
		}
	}
	if e := last(t, *got, "listed"); e.Implicit || e.Mode != 0o750 {
		t.Errorf("listed: %+v", e)
	}
}

func TestListedDirectoryAfterItsContentHasTheLastWord(t *testing.T) {
	dst, _ := sandboxDirs(t)
	opt, got := collect(Options{IDShift: 7, Whiteouts: WhiteoutRecord})
	if _, err := Extract(context.Background(), buildTar(t,
		fileE("d/f", "x", 0o644),
		owned(dirE("d/", 0o700), 12, 13),
	), dst, opt); err != nil {
		t.Fatal(err)
	}
	e := last(t, *got, "d")
	if e.Implicit || e.UID != 19 || e.GID != 20 || e.Mode != 0o700 {
		t.Fatalf("d: %+v, want what its entry says", e)
	}
}

func TestImplicitDirectoriesCountAsEntries(t *testing.T) {
	dst, _ := sandboxDirs(t)
	_, err := Extract(context.Background(), buildTar(t, fileE(deepName(50)+"/f", "", 0o644)), dst, Options{Whiteouts: WhiteoutRecord, MaxEntries: 20})
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("err = %v: one header that needs fifty directories must fall under a cap of twenty entries", err)
	}
	dst2, _ := sandboxDirs(t)
	stats, err := Extract(context.Background(), buildTar(t, fileE(deepName(50)+"/f", "", 0o644)), dst2, Options{Whiteouts: WhiteoutRecord, MaxEntries: 51})
	if err != nil || stats.Entries != 51 || stats.ImplicitDirs != 50 {
		t.Fatalf("stats = %+v, err = %v", stats, err)
	}
}

func TestSkippedEntryLeavesNoDirectory(t *testing.T) {
	dst, _ := sandboxDirs(t)
	if _, err := Extract(context.Background(), buildTar(t,
		ent{hdr: tar.Header{Typeflag: tar.TypeChar, Name: "dev/deep/null", Devmajor: 1, Devminor: 3, Mode: 0o666}},
		hardE("links/h", "../../outside"),
	), dst, Options{Whiteouts: WhiteoutRecord}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "dev")); !os.IsNotExist(err) {
		t.Fatalf("a directory was created for an entry that was skipped: %v", err)
	}
}

func TestAbsoluteSymlinkAsParentResolvesInsideTheTree(t *testing.T) {
	dst, sibling := sandboxDirs(t)
	opt, got := collect(Options{Whiteouts: WhiteoutRecord})
	stats, err := Extract(context.Background(), buildTar(t,
		dirE("usr/lib/", 0o755),
		linkE("lib", "/usr/lib"),
		fileE("lib/libc.so", "elf", 0o755),
		// A chain: relative, then absolute, with dots on the way.
		linkE("usr/lib64", "./lib/../lib"),
		linkE("lib64", "/usr/./lib64"),
		fileE("lib64/ld.so", "ld", 0o755),
		dirE("lib64/sub/", 0o700),
		// A link to a directory that does not exist yet: it is created
		// where the link says.
		linkE("opt", "/var/opt"),
		fileE("opt/tool/bin", "t", 0o755),
	), dst, opt)
	if err != nil {
		t.Fatal(err)
	}
	assertEmpty(t, sibling)
	for p, want := range map[string]string{
		"usr/lib/libc.so":  "elf",
		"usr/lib/ld.so":    "ld",
		"var/opt/tool/bin": "t",
	} {
		if got := readFile(t, filepath.Join(dst, p)); got != want {
			t.Errorf("%s = %q, want %q", p, got, want)
		}
	}
	if got, _ := os.Readlink(filepath.Join(dst, "lib")); got != "/usr/lib" {
		t.Errorf("the link was rewritten to %q", got)
	}
	// The report names the real place.
	last(t, *got, "usr/lib/libc.so")
	last(t, *got, "usr/lib/sub")
	if e := last(t, *got, "var/opt"); !e.Implicit {
		t.Errorf("var/opt: %+v", e)
	}
	if stats.ImplicitDirs != 4 {
		t.Errorf("ImplicitDirs = %d, want usr, var, var/opt and var/opt/tool", stats.ImplicitDirs)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dst, "usr/lib/sub"), 0o755) })
}

func TestSymlinkLoopAsParentIsAnError(t *testing.T) {
	dst, sibling := sandboxDirs(t)
	_, err := Extract(context.Background(), buildTar(t,
		linkE("a", "b"),
		linkE("b", "/a"),
		fileE("a/f", "x", 0o644),
	), dst, Options{Whiteouts: WhiteoutRecord})
	if err == nil || !strings.Contains(err.Error(), "too many levels") {
		t.Fatalf("err = %v, want a refusal of the loop", err)
	}
	assertEmpty(t, sibling)
}

func TestLinkThatClimbsAboveTheTreeIsAnError(t *testing.T) {
	for target, inside := range map[string]bool{
		"..":              true, // x/.. is the destination itself
		"y/../../in":      true,
		"../..":           false,
		"../../outside":   false,
		"/..":             false,
		"/../outside":     false,
		"y/../../../etc":  false,
		"/x/../../../etc": false,
	} {
		dst, sibling := sandboxDirs(t)
		_, err := Extract(context.Background(), buildTar(t,
			dirE("x/", 0o755),
			linkE("x/up", target),
			fileE("x/up/f", "x", 0o644),
		), dst, Options{Whiteouts: WhiteoutRecord})
		assertEmpty(t, sibling)
		if inside && err != nil {
			t.Errorf("target %q stays inside and failed: %v", target, err)
		}
		if !inside && err == nil {
			t.Errorf("target %q leaves the destination and was followed", target)
		}
	}
}

func TestCapsHoldOnTheRealPath(t *testing.T) {
	dst, _ := sandboxDirs(t)
	// Each name is short; the link makes the real path as deep as both.
	_, err := Extract(context.Background(), buildTar(t,
		dirE(deepName(6), 0o755),
		linkE("l", deepName(6)),
		dirE("l/"+deepName(6), 0o755),
	), dst, Options{Whiteouts: WhiteoutRecord, MaxDepth: 8})
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("err = %v, want the depth limit on the path behind the link", err)
	}
}

func TestFileWhereADirectoryIsNeededIsAnError(t *testing.T) {
	dst, _ := sandboxDirs(t)
	_, err := Extract(context.Background(), buildTar(t,
		fileE("a", "file", 0o644),
		fileE("a/b", "x", 0o644),
	), dst, Options{Whiteouts: WhiteoutRecord})
	if err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("err = %v", err)
	}
	if got := readFile(t, filepath.Join(dst, "a")); got != "file" {
		t.Fatalf("a = %q", got)
	}
}

// state is what an extraction left, for comparing two orders of the same
// entries.
func state(t *testing.T, dst string, stats Stats) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(dst, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dst, p)
		lines = append(lines, fmt.Sprintf("%s %v", rel, d.Type()))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	wh := append([]string(nil), stats.WhiteoutPaths...)
	op := append([]string(nil), stats.OpaquePaths...)
	sort.Strings(wh)
	sort.Strings(op)
	return fmt.Sprintf("%s\nwhiteouts %v\nopaque %v", strings.Join(lines, "\n"), wh, op)
}

func TestWhiteoutAndContentOfOneArchiveDoNotDependOnOrder(t *testing.T) {
	entries := []ent{
		fileE(".wh.d", "", 0o644),
		dirE("d/", 0o755),
		fileE("d/new", "n", 0o644),
	}
	orders := [][]int{{0, 1, 2}, {1, 2, 0}, {1, 0, 2}, {2, 0, 1}, {2, 1, 0}, {0, 2, 1}}
	var first string
	for _, order := range orders {
		dst, _ := sandboxDirs(t)
		var ents []ent
		for _, i := range order {
			ents = append(ents, entries[i])
		}
		stats, err := Extract(context.Background(), buildTar(t, ents...), dst, Options{Whiteouts: WhiteoutRecord})
		if err != nil {
			t.Fatalf("order %v: %v", order, err)
		}
		if got := readFile(t, filepath.Join(dst, "d/new")); got != "n" {
			t.Fatalf("order %v: the content of the archive under the name it whites out is %q", order, got)
		}
		if stats.Whiteouts != 1 || stats.Opaques != 1 || len(stats.OpaquePaths) != 1 || stats.OpaquePaths[0] != "d" {
			t.Fatalf("order %v: %d whiteouts, opaque %v: the directory must hide the one below, once", order, stats.Whiteouts, stats.OpaquePaths)
		}
		got := state(t, dst, stats)
		if first == "" {
			first = got
		} else if got != first {
			t.Fatalf("order %v gives\n%s\nand order %v gave\n%s", order, got, orders[0], first)
		}
	}
}

func TestWhiteoutThenFileKeepsTheFile(t *testing.T) {
	for _, flip := range []bool{false, true} {
		dst, _ := sandboxDirs(t)
		ents := []ent{fileE("etc/.wh.conf", "", 0o644), fileE("etc/conf", "new", 0o644)}
		if flip {
			ents[0], ents[1] = ents[1], ents[0]
		}
		stats, err := Extract(context.Background(), buildTar(t, ents...), dst, Options{Whiteouts: WhiteoutRecord})
		if err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, filepath.Join(dst, "etc/conf")); got != "new" {
			t.Fatalf("flip=%v: etc/conf = %q", flip, got)
		}
		// A file hides the lower one by standing there: nothing is opaque.
		if stats.Whiteouts != 1 || stats.Opaques != 0 {
			t.Fatalf("flip=%v: stats = %+v", flip, stats)
		}
	}
}

func TestRecreatedDirectoryUnderAHiddenNameIsOpaqueAgain(t *testing.T) {
	dst, _ := sandboxDirs(t)
	opt, got := collect(Options{Whiteouts: WhiteoutRecord})
	stats, err := Extract(context.Background(), buildTar(t,
		fileE("d/.wh..wh..opq", "", 0o644),
		fileE("d/a", "1", 0o644),
		// d becomes a file, then a directory again: the lower d is still
		// hidden, so the new directory is marked like the first.
		fileE("d", "file", 0o644),
		dirE("d/", 0o755),
		fileE("d/b", "2", 0o644),
		// The marker again changes nothing.
		fileE("d/.wh..wh..opq", "", 0o644),
	), dst, opt)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Opaques != 2 {
		t.Fatalf("Opaques = %d, want one mark per directory that stood there", stats.Opaques)
	}
	n := 0
	for _, e := range *got {
		if e.Type == TypeOpaque && e.Path == "d" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d opaque reports for d, want 2", n)
	}
	if _, err := os.Lstat(filepath.Join(dst, "d/a")); !os.IsNotExist(err) {
		t.Fatalf("d/a survived the replacement of d: %v", err)
	}
}

func TestOnEntryReceivesEveryEntryOnceWithTheDigestOfWhatWasWritten(t *testing.T) {
	dst, _ := sandboxDirs(t)
	big := strings.Repeat("0123456789abcdef", 20_000)
	opt, got := collect(Options{Whiteouts: WhiteoutRecord})
	_, err := Extract(context.Background(), buildTar(t,
		dirE("d/", 0o750),
		fileE("d/small", "hello", 0o640),
		fileE("d/big", big, 0o600),
		fileE("d/empty", "", 0o644),
		linkE("d/link", "../elsewhere"),
		hardE("d/hard", "d/small"),
		fileE("implied/f", "x", 0o644),
		fileE("d/.wh.gone", "", 0o644),
		fileE("o/.wh..wh..opq", "", 0o644),
		ent{hdr: tar.Header{Typeflag: tar.TypeFifo, Name: "d/fifo", Mode: 0o600}},
		// The same path twice: two reports, the later one tells what is
		// there.
		fileE("d/small", "HELLO again", 0o600),
	), dst, opt)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		path   string
		typ    EntryType
		mode   uint32
		size   int64
		target string
		sum    string
		impl   bool
	}
	sum := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	want := []row{
		{"d", TypeDir, 0o750, 0, "", "", false},
		{"d/small", TypeFile, 0o640, 5, "", sum("hello"), false},
		{"d/big", TypeFile, 0o600, int64(len(big)), "", sum(big), false},
		{"d/empty", TypeFile, 0o644, 0, "", sum(""), false},
		{"d/link", TypeSymlink, 0, 0, "../elsewhere", "", false},
		{"d/hard", TypeHardlink, 0, 0, "d/small", "", false},
		{"implied", TypeDir, 0o755, 0, "", "", true},
		{"implied/f", TypeFile, 0o644, 1, "", sum("x"), false},
		{"d/gone", TypeWhiteout, 0, 0, "", "", false},
		{"o", TypeDir, 0o755, 0, "", "", true},
		{"o", TypeOpaque, 0, 0, "", "", false},
		{"d/small", TypeFile, 0o600, 11, "", sum("HELLO again"), false},
	}
	if len(*got) != len(want) {
		t.Fatalf("%d reports, want %d:\n%+v", len(*got), len(want), *got)
	}
	zero := fmt.Sprintf("%x", [sha256.Size]byte{})
	for i, w := range want {
		e := (*got)[i]
		s := fmt.Sprintf("%x", e.SHA256)
		if w.sum == "" {
			w.sum = zero
		}
		if e.Path != w.path || e.Type != w.typ || e.Mode != w.mode || e.Size != w.size || e.Target != w.target || s != w.sum || e.Implicit != w.impl {
			t.Errorf("report %d = %+v (sha256 %s), want %+v", i, e, s, w)
		}
	}
	// The digest is of the bytes on disk.
	onDisk, err := os.ReadFile(filepath.Join(dst, "d/big"))
	if err != nil {
		t.Fatal(err)
	}
	if e := last(t, *got, "d/big"); e.SHA256 != sha256.Sum256(onDisk) {
		t.Error("the digest reported for d/big is not the digest of the file")
	}
}

func TestOnEntryErrorStopsTheExtraction(t *testing.T) {
	dst, _ := sandboxDirs(t)
	stop := errors.New("enough")
	n := 0
	_, err := Extract(context.Background(), buildTar(t,
		fileE("a", "1", 0o644), fileE("b", "2", 0o644), fileE("c", "3", 0o644),
	), dst, Options{Whiteouts: WhiteoutRecord, OnEntry: func(Entry) error {
		if n++; n == 2 {
			return stop
		}
		return nil
	}})
	if !errors.Is(err, stop) {
		t.Fatalf("err = %v, want the callback's", err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "c")); !os.IsNotExist(err) {
		t.Fatalf("the extraction went on after the callback refused: %v", err)
	}
}

func TestHardlinkToASymlinkLinksTheLinkItself(t *testing.T) {
	dst, sibling := sandboxDirs(t)
	if err := os.WriteFile(filepath.Join(sibling, "secret"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Extract(context.Background(), buildTar(t,
		linkE("out", "../outside/secret"),
		hardE("in", "out"),
	), dst, Options{Whiteouts: WhiteoutRecord}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(dst, "in"))
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("in: %v, %v: a hard link to a symbolic link must be the link, not what it points to", fi, err)
	}
}
