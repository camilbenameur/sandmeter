//go:build integration

package differ

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/testhost"
	"github.com/camilbenameur/sandmeter/receipt"
)

// overlayOptions are the options every sandbox root is mounted with. The
// rules of Diff hold for them and for no others: with metacopy or redirects
// on, the upper layer would hold marks that Diff does not read.
const overlayOptions = "index=off,metacopy=off,redirect_dir=nofollow,xino=auto"

// plainPath is what a directory may look like to be named in an overlay
// option string, where a comma or a colon would change the meaning.
var plainPath = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)

// mountOverlay mounts lowers (topmost first) under upper at merged, and
// returns the function that unmounts it. It is also unmounted, lazily, when
// the test ends, whatever happened before.
func mountOverlay(t *testing.T, lowers []string, upper, work, merged string) (unmount func()) {
	t.Helper()
	for _, dir := range append([]string{upper, work, merged}, lowers...) {
		if !plainPath.MatchString(dir) {
			t.Fatalf("the directory %q cannot be named in an overlay option string: set TMPDIR to a plain path", dir)
		}
	}
	data := "lowerdir=" + strings.Join(lowers, ":") + ",upperdir=" + upper + ",workdir=" + work + "," + overlayOptions
	if err := unix.Mount("overlay", merged, "overlay", unix.MS_NODEV|unix.MS_NOSUID, data); err != nil {
		t.Fatalf("mount an overlay with %q: %v", data, err)
	}
	mounted := true
	t.Cleanup(func() {
		if mounted {
			_ = unix.Unmount(merged, unix.MNT_DETACH)
		}
	})
	return func() {
		t.Helper()
		if err := unix.Unmount(merged, 0); err != nil {
			t.Fatalf("unmount %s: %v", merged, err)
		}
		mounted = false
	}
}

// mergedView lists a mounted overlay as the model's table of paths: what a
// program in the sandbox sees.
func mergedView(t *testing.T, root string) view {
	t.Helper()
	v := view{}
	err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			return err
		}
		n := mnode{kind: kindOf(st.Mode), mode: st.Mode & 0o7777}
		switch n.kind {
		case receipt.TypeFile:
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			n.data = sum(string(b))
		case receipt.TypeSymlink:
			if n.data, err = os.Readlink(p); err != nil {
				return err
			}
		}
		v[filepath.ToSlash(rel)] = n
		return nil
	})
	if err != nil {
		t.Fatalf("list the mounted overlay at %s: %v", root, err)
	}
	return v
}

// sameView fails the test unless the entries of a diff, applied to the view
// before, give the view after.
func sameView(t *testing.T, before, after view, entries []receipt.DiffEntryV2) {
	t.Helper()
	replayed := replay(t, before, entries)
	for p, want := range after {
		if got, ok := replayed[p]; !ok {
			t.Errorf("%s: the kernel shows %+v; the entries of the diff do not give the name", p, want)
		} else if got != want {
			t.Errorf("%s: the kernel shows %+v; the entries of the diff give %+v", p, want, got)
		}
	}
	for p, got := range replayed {
		if _, ok := after[p]; !ok {
			t.Errorf("%s: the entries of the diff give %+v; the kernel does not show the name", p, got)
		}
	}
}

// TestDiffAgainstTheKernel does through a real overlay mount what a command
// does in a sandbox, then holds the diff of the upper directory to what the
// kernel itself showed before and after: the labels one by one, and the two
// listings of the mount point, which the entries must explain in full. It
// runs twice: over two layers written by hand, then with the first upper
// directory as a snapshot beneath a new one, so that the whiteouts and the
// opaque directory the kernel wrote are read back as marks of a lower layer.
func TestDiffAgainstTheKernel(t *testing.T) {
	testhost.Require(t, testhost.Root, testhost.Overlay)
	testhost.AssertClean(t)

	// Modes and owners are compared: the runner's umask must not decide
	// them.
	old := unix.Umask(0o022)
	t.Cleanup(func() { unix.Umask(old) })

	dir := t.TempDir()
	paths := map[string]string{}
	for _, name := range []string{"bottom", "top", "upper1", "work1", "upper2", "work2", "merged"} {
		paths[name] = mkdir(t, dir, name, 0o755)
	}
	bottom, top, merged := paths["bottom"], paths["top"], paths["merged"]

	mkfile(t, bottom, "etc/conf", "bottom")
	mkfile(t, bottom, "etc/keep", "keep")
	mkfile(t, bottom, "srv/data/a", "a")
	mkfile(t, bottom, "srv/data/b", "b")
	mkfile(t, bottom, "var/log/old", "x")
	mkfile(t, bottom, "home/file", "owned")
	mkfile(t, bottom, "mv/from", "moved")
	mkfile(t, bottom, "hidden", "below")
	mkfile(t, bottom, "cut/below", "x")
	mkfile(t, bottom, "opq/below", "x")
	mkfile(t, bottom, "gone/dir/inner", "x")
	mklink(t, bottom, "link", "etc/conf")

	mkfile(t, top, "etc/conf", "top")
	mkfile(t, top, "top-only", "t")
	mkfile(t, top, "opq/mid", "mid")
	mkwhiteout(t, top, "hidden")
	mkwhiteout(t, top, "cut")
	if err := unix.Setxattr(filepath.Join(top, "opq"), opaqueMark, []byte("y"), 0); err != nil {
		t.Fatalf("mark a directory of a lower layer opaque (the filesystem of %s must take trusted attributes): %v", dir, err)
	}

	// A sandbox whose ids start at idBase: the files root creates here do
	// not belong to it, and one file is given to its ids 7 and 8.
	const idBase = 100000

	m := func(rel string) string { return filepath.Join(merged, rel) }
	write := func(t *testing.T, rel, content string) {
		t.Helper()
		check(t, os.WriteFile(m(rel), []byte(content), 0o644))
	}

	t.Run("over two lower layers", func(t *testing.T) {
		unmount := mountOverlay(t, []string{top, bottom}, paths["upper1"], paths["work1"], merged)
		before := mergedView(t, merged)
		if _, ok := before["hidden"]; ok {
			t.Fatal("the kernel shows a name that the top lower layer deletes: the layers are not what the test means them to be")
		}
		if _, ok := before["opq/below"]; ok {
			t.Fatal("the kernel shows a name beneath an opaque directory of the top lower layer")
		}

		// Over a name that a lower layer deleted.
		write(t, "hidden", "new")
		// Delete, then create over the name just deleted.
		check(t, os.Remove(m("etc/keep")))
		write(t, "etc/keep", "again")
		// Delete a file, a directory with what it holds, a link.
		check(t, os.Remove(m("top-only")))
		check(t, os.RemoveAll(m("gone/dir")))
		check(t, os.Remove(m("link")))
		// rm -r, then mkdir: the kernel makes the new directory opaque.
		check(t, os.RemoveAll(m("srv/data")))
		check(t, os.Mkdir(m("srv/data"), 0o755))
		write(t, "srv/data/c", "c")
		// Mode of a lower directory, owner of a lower file.
		check(t, os.Chmod(m("var/log"), 0o700))
		check(t, os.Chown(m("home/file"), idBase+7, idBase+8))
		// Rename a file.
		check(t, os.Rename(m("mv/from"), m("mv/to")))
		// A directory over a name that a lower layer deleted.
		check(t, os.Mkdir(m("cut"), 0o755))
		write(t, "cut/new", "n")
		// A name that an opaque directory of a lower layer hides.
		write(t, "opq/below", "new")
		// A new directory, which the kernel marks opaque although it hides
		// nothing.
		check(t, os.Mkdir(m("etc/newdir"), 0o750))
		write(t, "etc/newdir/f", "f")
		// Change a lower file; add a link.
		write(t, "etc/conf", "top and more")
		check(t, os.Symlink("etc/keep", m("newlink")))
		// Created and deleted again: no trace.
		write(t, "scratch", "s")
		check(t, os.Remove(m("scratch")))

		after := mergedView(t, merged)
		unmount()

		in := Input{Upper: paths["upper1"], Lowers: []string{top, bottom}, IDBase: idBase}
		res := walk(t, in, DefaultBudget())
		if res.Diff.Status != receipt.DiffComplete {
			t.Errorf("status %q, reasons %v", res.Diff.Status, res.Diff.Reasons)
		}
		sameLabels(t, labels(res), map[string]string{
			"hidden":       "add file",
			"etc/keep":     "modify file",
			"top-only":     "delete file",
			"gone/dir":     "delete dir",
			"link":         "delete symlink",
			"srv/data":     "opaque dir",
			"srv/data/c":   "add file",
			"var/log":      "modify dir",
			"home/file":    "modify file",
			"mv/from":      "delete file",
			"mv/to":        "add file",
			"cut":          "add dir",
			"cut/new":      "add file",
			"opq/below":    "add file",
			"etc/newdir":   "add dir",
			"etc/newdir/f": "add file",
			"etc/conf":     "modify file",
			"newlink":      "add symlink",
		})
		sameView(t, before, after, res.Diff.Entries)

		e := byPathV2(res)
		if got := e["home/file"]; got.UID != 7 || got.GID != 8 {
			t.Errorf("home/file: owner %d:%d, want 7:8 (host ids %d and %d under base %d)", got.UID, got.GID, idBase+7, idBase+8, idBase)
		}
		if got := e["hidden"]; got.UID != 65534 || got.GID != 65534 {
			t.Errorf("hidden: owner %d:%d, want 65534:65534: the host's root is not an id of the sandbox", got.UID, got.GID)
		}
		if got := e["var/log"]; got.Mode != 0o700 {
			t.Errorf("var/log: mode %#o, want 0700", got.Mode)
		}
		if got := e["etc/conf"]; got.SHA256 != sum("top and more") {
			t.Errorf("etc/conf: hash %s, want that of the new content", got.SHA256)
		}
		for _, entry := range res.Diff.Entries {
			for _, name := range entry.Xattrs {
				if strings.HasPrefix(name, "trusted.overlay.") {
					t.Errorf("%s: lists the attribute %q, which is the overlay's own", entry.Path, name)
				}
			}
		}

		// The same tree gives the same bytes.
		first, err := json.Marshal(res.Diff)
		check(t, err)
		second, err := json.Marshal(walk(t, in, DefaultBudget()).Diff)
		check(t, err)
		if string(first) != string(second) {
			t.Errorf("two walks of one upper directory differ:\n %s\n %s", first, second)
		}
	})
	if t.Failed() {
		t.Fatal("the first mount did not give what the second builds on")
	}

	t.Run("over a snapshot the kernel wrote", func(t *testing.T) {
		lowers := []string{paths["upper1"], top, bottom}
		unmount := mountOverlay(t, lowers, paths["upper2"], paths["work2"], merged)
		before := mergedView(t, merged)

		// Over a whiteout of the snapshot.
		write(t, "top-only", "back")
		// Beneath the snapshot's opaque directory, at a name the bottom
		// layer holds.
		write(t, "srv/data/a", "again")
		// A directory over one the snapshot deleted.
		check(t, os.Mkdir(m("gone/dir"), 0o755))
		write(t, "gone/dir/inner", "new")
		// Delete a file the snapshot added, and one it put over a name a
		// layer further down had deleted.
		check(t, os.Remove(m("mv/to")))
		check(t, os.Remove(m("hidden")))
		// Change a file in a directory the snapshot added, and the mode of
		// another such directory.
		write(t, "etc/newdir/f", "changed")
		check(t, os.Chmod(m("cut"), 0o700))

		after := mergedView(t, merged)
		unmount()

		res := walk(t, Input{Upper: paths["upper2"], Lowers: lowers, IDBase: idBase}, DefaultBudget())
		if res.Diff.Status != receipt.DiffComplete {
			t.Errorf("status %q, reasons %v", res.Diff.Status, res.Diff.Reasons)
		}
		sameLabels(t, labels(res), map[string]string{
			"top-only":       "add file",
			"srv/data/a":     "add file",
			"gone/dir":       "add dir",
			"gone/dir/inner": "add file",
			"mv/to":          "delete file",
			"hidden":         "delete file",
			"etc/newdir/f":   "modify file",
			"cut":            "modify dir",
		})
		sameView(t, before, after, res.Diff.Entries)
	})
}
