//go:build integration

package untar

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

func TestMain(m *testing.M) {
	os.Exit(testhost.Main(m))
}

// asRoot declares that a test needs root and that it must leave the host as
// it found it.
func asRoot(t *testing.T) {
	t.Helper()
	testhost.Require(t, testhost.Root)
	testhost.AssertClean(t)
}

func ownerOf(t *testing.T, p string) (uid, gid uint32, mode os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return st.Uid, st.Gid, fi.Mode()
}

func opaqueAttr(t *testing.T, p string) string {
	t.Helper()
	buf := make([]byte, 8)
	n, err := unix.Lgetxattr(p, "trusted.overlay.opaque", buf)
	if err == unix.ENODATA {
		return ""
	}
	if err != nil {
		// tmpfs before kernel 6.6 refuses trusted.* xattrs; the failure
		// would then come from extraction itself, so reaching here is a
		// real miss.
		t.Fatalf("getxattr %s: %v", p, err)
	}
	return string(buf[:n])
}

func TestIntegrationOverlayWhiteouts(t *testing.T) {
	asRoot(t)
	dst, _ := sandboxDirs(t)
	stats, err := Extract(context.Background(), buildTar(t,
		fileE("d/.wh.gone", "", 0o644),
		fileE("opq/.wh..wh..opq", "", 0o644),
		fileE("opq/f", "x", 0o644),
	), dst, Options{Whiteouts: WhiteoutOverlay})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Whiteouts != 1 || stats.Opaques != 1 {
		t.Fatalf("stats = %+v", stats)
	}

	fi, err := os.Lstat(filepath.Join(dst, "d/gone"))
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	if fi.Mode()&os.ModeCharDevice == 0 || st.Rdev != 0 {
		t.Fatalf("whiteout is %v rdev %d, want char device 0:0", fi.Mode(), st.Rdev)
	}
	if got := opaqueAttr(t, filepath.Join(dst, "opq")); got != "y" {
		t.Fatalf("opaque xattr of opq = %q, want y", got)
	}
}

// A whiteout and content of the same archive under one name: the content
// stays, a directory there is opaque, and no device is left in its place,
// in both orders.
func TestIntegrationWhiteoutOverContentOfTheSameArchive(t *testing.T) {
	asRoot(t)
	for name, ents := range map[string][]ent{
		"whiteout first": {fileE(".wh.d", "", 0o644), fileE("d/new", "n", 0o644)},
		"content first":  {dirE("d/", 0o755), fileE("d/new", "n", 0o644), fileE(".wh.d", "", 0o644)},
		"listed after":   {fileE(".wh.d", "", 0o644), dirE("d/", 0o755), fileE("d/new", "n", 0o644)},
	} {
		t.Run(name, func(t *testing.T) {
			dst, _ := sandboxDirs(t)
			stats, err := Extract(context.Background(), buildTar(t, ents...), dst, Options{IDShift: 100000, Whiteouts: WhiteoutOverlay})
			if err != nil {
				t.Fatal(err)
			}
			_, _, mode := ownerOf(t, filepath.Join(dst, "d"))
			if !mode.IsDir() {
				t.Fatalf("d is %v, want the directory of the archive", mode)
			}
			if got := readFile(t, filepath.Join(dst, "d/new")); got != "n" {
				t.Fatalf("d/new = %q", got)
			}
			if got := opaqueAttr(t, filepath.Join(dst, "d")); got != "y" {
				t.Fatalf("opaque xattr of d = %q, want y: the directory below would show through", got)
			}
			if stats.Whiteouts != 1 || stats.Opaques != 1 {
				t.Fatalf("stats = %+v", stats)
			}
		})
	}
}

func TestIntegrationIDShift(t *testing.T) {
	asRoot(t)
	dst, _ := sandboxDirs(t)
	f := fileE("d/f", "x", 0o4755)
	f.hdr.Uid, f.hdr.Gid = 1000, 100
	d := dirE("d/", 0o755)
	d.hdr.Uid, d.hdr.Gid = 5, 6
	l := linkE("d/l", "f")
	l.hdr.Uid, l.hdr.Gid = 7, 8

	const shift = 100000
	if _, err := Extract(context.Background(), buildTar(t, d, f, l), dst, Options{IDShift: shift, Whiteouts: WhiteoutRecord}); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string][2]uint32{
		"d":   {shift + 5, shift + 6},
		"d/f": {shift + 1000, shift + 100},
		"d/l": {shift + 7, shift + 8},
	} {
		uid, gid, _ := ownerOf(t, filepath.Join(dst, p))
		if uid != want[0] || gid != want[1] {
			t.Errorf("%s owner = %d:%d, want %d:%d", p, uid, gid, want[0], want[1])
		}
	}
	// chown must not have stripped setuid: the mode is applied afterwards.
	fi, _ := os.Stat(filepath.Join(dst, "d/f"))
	if fi.Mode()&os.ModeSetuid == 0 {
		t.Errorf("setuid lost: %v", fi.Mode())
	}
}

// Nothing an archive names can end up owned outside the range of the
// sandbox, or setuid to an id the archive did not really name: the walk at
// the end looks at every inode the extraction left.
func TestIntegrationNoOwnerOutsideTheRange(t *testing.T) {
	asRoot(t)
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)

	dst := t.TempDir()
	const shift = 1879048192
	su := fileE("usr/bin/su", "x", 0o4755)
	su.hdr.Uid, su.hdr.Gid = 1_000_000, 1_000_000
	sg := fileE("usr/bin/sg", "x", 0o2755)
	sg.hdr.Gid = 4_000_000_000
	dev := fileE("opt/.wh.old", "", 0o644)
	dev.hdr.Uid, dev.hdr.Gid = 2_000_000, 0
	keep := fileE("bin/ping", "x", 0o4755)
	link := linkE("lnk", "bin")
	link.hdr.Uid = 70000
	stats, err := Extract(context.Background(), buildTar(t, su, sg, dev, keep, link,
		fileE("deep/er/est/f", "y", 0o600),
	), dst, Options{IDShift: shift, Whiteouts: WhiteoutOverlay})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Squashed != 4 || stats.OwnershipSkipped {
		t.Errorf("stats = %+v, want four squashed entries and ownership applied", stats)
	}
	err = filepath.WalkDir(dst, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		uid, gid, _ := ownerOf(t, p)
		if uid < shift || uid >= shift+DefaultIDRange || gid < shift || gid >= shift+DefaultIDRange {
			t.Errorf("%s is owned by %d:%d, outside [%d, %d)", p, uid, gid, shift, shift+DefaultIDRange)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]struct {
		uid, gid uint32
		mode     os.FileMode
	}{
		// Squashed: nobody, and neither setuid nor setgid.
		"usr/bin/su": {shift + Nobody, shift + Nobody, 0o755},
		"usr/bin/sg": {shift, shift + Nobody, 0o755},
		// In range: the bit stays.
		"bin/ping": {shift, shift, 0o755 | os.ModeSetuid},
		// Not listed by the archive: root of the sandbox, 0755 whatever the
		// umask.
		".":             {shift, shift, 0o755 | os.ModeDir},
		"usr":           {shift, shift, 0o755 | os.ModeDir},
		"usr/bin":       {shift, shift, 0o755 | os.ModeDir},
		"deep/er/est":   {shift, shift, 0o755 | os.ModeDir},
		"deep/er/est/f": {shift, shift, 0o600},
		"opt/old":       {shift + Nobody, shift, os.ModeDevice | os.ModeCharDevice},
	} {
		uid, gid, mode := ownerOf(t, filepath.Join(dst, p))
		mode &= os.ModeType | os.ModePerm | os.ModeSetuid | os.ModeSetgid
		if p == "opt/old" {
			mode &= os.ModeType
		}
		if uid != want.uid || gid != want.gid || mode != want.mode {
			t.Errorf("%s: owner %d:%d mode %v, want %d:%d mode %v", p, uid, gid, mode, want.uid, want.gid, want.mode)
		}
	}
}
