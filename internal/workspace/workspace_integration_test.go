//go:build integration

package workspace

import (
	"archive/tar"
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// mustMknod makes a device node. These tests run as root on a throwaway
// host: a failure to make one is a failure of the test, never a skip, so that
// a run that was asked to prove something cannot pass having proved nothing.
func mustMknod(t *testing.T, p string, mode uint32, dev int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mknod(p, mode, dev); err != nil {
		t.Fatalf("mknod %s as root: %v; run the integration tests with a TMPDIR on a filesystem that allows device nodes (not a nodev mount)", p, err)
	}
}

// requireOwned fails for every entry below root, root included, that is not
// owned by id, and for a mode with a setuid, setgid or sticky bit. It returns
// how many entries it saw.
func requireOwned(t *testing.T, root string, id uint32) int {
	t.Helper()
	seen := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		if st.Uid != id || st.Gid != id {
			t.Errorf("%s is owned by %d:%d, want %d:%d", path, st.Uid, st.Gid, id, id)
		}
		if fi.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
			t.Errorf("%s has the mode %v", path, fi.Mode())
		}
		seen++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return seen
}

// TestImportOwnsEverythingByTheSandboxRoot runs as root: after Import with an
// id base, every entry of the layer, the project directory included, belongs
// to the id the sandbox sees as its root, whatever owner the sender gave.
func TestImportOwnsEverythingByTheSandboxRoot(t *testing.T) {
	testhost.Require(t, "root")
	testhost.AssertClean(t)

	// A project as Pack writes it: every owner is 0.
	_, archive := mustPack(t, sample(t), Options{})
	layer := t.TempDir()
	if _, err := Import(context.Background(), bytes.NewReader(archive), layer, ImportOptions{IDBase: idBase}); err != nil {
		t.Fatalf("Import: %v", err)
	}
	if seen := requireOwned(t, filepath.Join(layer, Dir), idBase); seen < 8 {
		t.Errorf("walked %d entries", seen)
	}
	if fi, err := os.Lstat(filepath.Join(layer, Dir)); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("the project directory: %v %v", fi, err)
	}

	// A hand-made stream whose owners are anything but the base: a user id,
	// the base plus five, the base itself. Squashing is what the test is
	// about, and a stream whose owner is 0 shows nothing of it, because the
	// shift of 0 is the base.
	hand := makeTar(t,
		te{name: "d", typ: tar.TypeDir, uid: 1000, gid: 1000},
		te{name: "d/f", body: "x", uid: idBase + 5, gid: idBase + 5},
		te{name: "d/g", body: "y", uid: 1000, gid: 0},
		te{name: "l", typ: tar.TypeSymlink, link: "d/f", uid: 1000, gid: 1000},
		te{name: "top", body: "z", uid: idBase, gid: 4242},
	)
	layer = t.TempDir()
	if _, err := Import(context.Background(), bytes.NewReader(hand), layer, ImportOptions{IDBase: idBase}); err != nil {
		t.Fatalf("Import of a hand-made stream: %v", err)
	}
	if seen := requireOwned(t, filepath.Join(layer, Dir), idBase); seen != 6 {
		t.Errorf("walked %d entries, want 6", seen)
	}
}

// TestApplyDeltaOwnsEverythingByTheSandboxRoot runs as root: the extractor
// takes another path for a delta (it replaces what is there), and the files
// it writes belong to the sandbox's root as well.
func TestApplyDeltaOwnsEverythingByTheSandboxRoot(t *testing.T) {
	testhost.Require(t, "root")
	testhost.AssertClean(t)

	// The session's layer was made by Import with the id base, as root.
	s := newSession(t, Options{})
	opt := ImportOptions{IDBase: idBase}
	requireOwned(t, filepath.Join(s.layer, Dir), idBase)

	// A delta that rewrites a file with the content and the mode it has,
	// under another owner: the manifest hash does not move, and the new file
	// must still belong to the base, which a stream whose owner is 0 could
	// not show.
	readme, err := os.ReadFile(filepath.Join(s.dir, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	e := entryAt(t, s.manifest, "README.md")
	body := makeTar(t, te{name: "README.md", body: string(readme), uid: 1000, gid: 1000, mode: int64(e.Mode)})
	entries, bytesTotal := s.manifest.Totals()
	stream := makeDelta(t, DeltaHeader{ManifestSHA256: s.hash, Entries: entries, Bytes: bytesTotal}, body)
	if _, err := ApplyDelta(context.Background(), bytes.NewReader(stream), s.layer, s.manifest, opt); err != nil {
		t.Fatalf("ApplyDelta: %v", err)
	}
	requireOwned(t, filepath.Join(s.layer, Dir), idBase)

	// And a delta made by Refresh, which adds entries (the session applies it
	// with the id base as well).
	write(t, s.dir, "added/file.txt", "new\n", 0o644)
	s.sync()
	if seen := requireOwned(t, filepath.Join(s.layer, Dir), idBase); seen < 10 {
		t.Errorf("walked %d entries", seen)
	}
}

// TestSupersedeFindsRealWhiteoutsAndOpaqueMarks makes the entries overlayfs
// makes, with mknod and the trusted attribute, and checks that Supersede finds
// and drops them. A character device with a number other than 0:0 is not a
// whiteout and is reported as another kind of entry.
func TestSupersedeFindsRealWhiteoutsAndOpaqueMarks(t *testing.T) {
	testhost.Require(t, "root")
	testhost.AssertClean(t)
	// A root without CAP_SYS_ADMIN (a container with the capability dropped)
	// reads no trusted attribute: the test would prove nothing, so it fails.
	if err := requireSysAdmin(); err != nil {
		t.Fatalf("this test must run with CAP_SYS_ADMIN: %v", err)
	}

	upper := t.TempDir()
	ws := filepath.Join(upper, Dir)
	write(t, ws, "keep/untouched.txt", "stays", 0o644)
	write(t, ws, "opq/sub/file.txt", "sandbox", 0o644)
	write(t, ws, "opq/sibling.txt", "sandbox", 0o644)
	mustMknod(t, filepath.Join(ws, "deleted.txt"), unix.S_IFCHR, 0)
	mustMknod(t, filepath.Join(ws, "wh"), unix.S_IFCHR, 0)
	// 1:3 is the null device: a character device, and no whiteout.
	mustMknod(t, filepath.Join(ws, "chr"), unix.S_IFCHR|0o600, int(unix.Mkdev(1, 3)))
	if err := unix.Setxattr(filepath.Join(ws, "opq"), opaqueMark, []byte("y"), 0); err != nil {
		t.Fatalf("set %s as root: %v; run the integration tests with a TMPDIR on a filesystem that stores trusted attributes (not an overlay or a FUSE mount)", opaqueMark, err)
	}

	res, err := Supersede(context.Background(), []Layer{{Name: "upper", Dir: upper}}, files("deleted.txt", "wh/a/b.txt", "opq/sub/file.txt", "chr"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := itemsOf(res)
	want := map[string]string{
		"deleted.txt@upper":      "whiteout ",
		"wh@upper":               "whiteout ",
		"chr@upper":              "other ",
		"opq@upper":              "opaque ",
		"opq/sub/file.txt@upper": "file " + hashOf("sandbox"),
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	checkOrder(t, res)
	if _, err := unix.Getxattr(filepath.Join(ws, "opq"), opaqueMark, make([]byte, 1)); err == nil {
		t.Error("the opaque mark is still set")
	}
	for _, p := range []string{"deleted.txt", "wh", "chr"} {
		if _, err := os.Lstat(filepath.Join(ws, p)); err == nil {
			t.Errorf("%s is still there", p)
		}
	}
	for _, p := range []string{"keep/untouched.txt", "opq/sibling.txt"} {
		if _, err := os.Lstat(filepath.Join(ws, p)); err != nil {
			t.Errorf("%s was removed: %v", p, err)
		}
	}

	// A path the host deleted leaves the marks above it alone: the
	// sandbox's deletion of a directory stays.
	mustMknod(t, filepath.Join(ws, "gone"), unix.S_IFCHR, 0)
	if err := unix.Setxattr(filepath.Join(ws, "keep"), opaqueMark, []byte("y"), 0); err != nil {
		t.Fatalf("set %s as root: %v", opaqueMark, err)
	}
	res, err = Supersede(context.Background(), []Layer{{Name: "upper", Dir: upper}}, nil, []string{"gone/x", "keep/untouched.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if got := itemsOf(res); len(got) != 1 || got["keep/untouched.txt@upper"] != "file "+hashOf("stays") {
		t.Errorf("got %v", got)
	}
	if _, err := os.Lstat(filepath.Join(ws, "gone")); err != nil {
		t.Errorf("the whiteout of gone was dropped for a deleted path below it: %v", err)
	}
	if _, err := unix.Getxattr(filepath.Join(ws, "keep"), opaqueMark, make([]byte, 1)); err != nil {
		t.Errorf("the opaque mark of keep was cleared for a deleted path in it: %v", err)
	}
}
