//go:build linux

package fsx

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// underUmask runs the rest of the test under the given umask. The umask
// belongs to the process: no test of this package runs in parallel.
func underUmask(t *testing.T, mask int) {
	t.Helper()
	old := unix.Umask(mask)
	t.Cleanup(func() { unix.Umask(old) })
}

// plantedRoot builds a directory as a sandbox could have left it: real
// entries, and links that lead elsewhere, inside and outside.
func plantedRoot(t *testing.T) (root *os.File, outside string) {
	t.Helper()
	base := t.TempDir()
	outside = filepath.Join(base, "outside")
	rootDir := filepath.Join(base, "root")
	for _, d := range []string{outside, filepath.Join(rootDir, "real", "sub")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for path, content := range map[string]string{
		filepath.Join(outside, "secret"):               "outside",
		filepath.Join(rootDir, "real", "sub", "file"):  "inside",
		filepath.Join(rootDir, "outside", "secret"):    "inside twin",
		filepath.Join(rootDir, "real", "sub", "plain"): "plain",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"abs-out":       outside,
		"rel-out":       "../outside",
		"to-real":       "real",
		"real/sub/link": "file",
		"abs-in":        "/real",
	} {
		if err := os.Symlink(target, filepath.Join(rootDir, link)); err != nil {
			t.Fatal(err)
		}
	}
	return openDir(t, rootDir), outside
}

func readAll(t *testing.T, f *os.File) string {
	t.Helper()
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOpenInRootOpensWhatIsInside(t *testing.T) {
	root, _ := plantedRoot(t)
	for _, open := range []struct {
		name string
		fn   func(*os.File, string, int) (*os.File, error)
	}{{"OpenInRoot", OpenInRoot}, {"OpenBeneath", OpenBeneath}} {
		f, err := open.fn(root, "real/sub/file", unix.O_RDONLY)
		if err != nil {
			t.Fatalf("%s: %v", open.name, err)
		}
		if got := readAll(t, f); got != "inside" {
			t.Errorf("%s read %q", open.name, got)
		}
		d, err := open.fn(root, "real/sub", unix.O_PATH|unix.O_DIRECTORY)
		if err != nil {
			t.Fatalf("%s on a directory with O_PATH: %v", open.name, err)
		}
		flags, err := unix.FcntlInt(d.Fd(), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("%s: the descriptor is not close-on-exec (flags %#x, %v)", open.name, flags, err)
		}
		d.Close()
	}
}

// TestOpenRefusesLinks: a symbolic link is refused wherever it sits in the
// path, whether it leads outside or stays inside.
func TestOpenRefusesLinks(t *testing.T) {
	root, _ := plantedRoot(t)
	for _, rel := range []string{
		"abs-out/secret", // a component that leads outside
		"rel-out/secret",
		"abs-out", // the last component
		"to-real/sub/file",
		"real/sub/link",
		"abs-in/sub/file",
	} {
		for _, open := range []struct {
			name string
			fn   func(*os.File, string, int) (*os.File, error)
		}{{"OpenInRoot", OpenInRoot}, {"OpenBeneath", OpenBeneath}} {
			f, err := open.fn(root, rel, unix.O_RDONLY)
			if err == nil {
				f.Close()
				t.Errorf("%s opened %q, which goes through a symbolic link", open.name, rel)
				continue
			}
			if !errors.Is(err, unix.ELOOP) {
				t.Errorf("%s(%q): %v, want ELOOP", open.name, rel, err)
			}
		}
	}
}

// TestOpenCannotLeaveTheRoot: "..", and a leading slash, never reach what is
// outside. OpenInRoot brings them back inside; OpenBeneath refuses them.
func TestOpenCannotLeaveTheRoot(t *testing.T) {
	root, outside := plantedRoot(t)
	if _, err := os.Stat(filepath.Join(outside, "secret")); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"../outside/secret", "real/../../outside/secret", "/outside/secret", "../../../../../../outside/secret"} {
		// In the root there is an "outside/secret" of its own: that one is
		// what a path clamped to the root finds.
		f, err := OpenInRoot(root, rel, unix.O_RDONLY)
		if err != nil {
			t.Errorf("OpenInRoot(%q): %v, want the file of that name inside the root", rel, err)
		} else if got := readAll(t, f); got != "inside twin" {
			t.Errorf("OpenInRoot(%q) read %q: it left the root", rel, got)
		}
		f, err = OpenBeneath(root, rel, unix.O_RDONLY)
		if err == nil {
			f.Close()
			t.Errorf("OpenBeneath opened %q, which leaves the root", rel)
		} else if !errors.Is(err, unix.EXDEV) {
			t.Errorf("OpenBeneath(%q): %v, want EXDEV", rel, err)
		}
	}
	// A name that only exists outside is not found.
	if err := os.WriteFile(filepath.Join(outside, "only-outside"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenInRoot(root, "../outside/only-outside", unix.O_RDONLY); !errors.Is(err, unix.ENOENT) {
		if err == nil {
			f.Close()
		}
		t.Errorf("OpenInRoot on a file that exists only outside the root: %v, want ENOENT", err)
	}
}

func TestOpenRefusesToCreate(t *testing.T) {
	root, _ := plantedRoot(t)
	for _, flags := range []int{unix.O_WRONLY | unix.O_CREAT, unix.O_RDWR | unix.O_TMPFILE} {
		if f, err := OpenInRoot(root, "real/new", flags); err == nil {
			f.Close()
			t.Errorf("OpenInRoot accepted the flags %#x", flags)
		}
	}
	if _, err := os.Lstat(filepath.Join(root.Name(), "real", "new")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file was created: %v", err)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	underUmask(t, 0o077)
	dir := t.TempDir()
	d := openDir(t, dir)
	path := filepath.Join(dir, "record")

	if err := WriteFileAtomic(d, "record", []byte("first"), 0o644); err != nil {
		t.Fatal(err)
	}
	check := func(want string, mode os.FileMode) {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil || string(b) != want {
			t.Errorf("content %q, %v; want %q", b, err, want)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != mode {
			t.Errorf("mode %v, want a regular file with %04o whatever the umask", fi.Mode(), mode)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.Name() != "record" && e.Name() != "elsewhere" {
				t.Errorf("%s was left in the directory", e.Name())
			}
		}
	}
	check("first", 0o644)

	if err := WriteFileAtomic(d, "record", []byte("second, longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("second, longer", 0o600)

	// A link under the name is replaced, and nothing is written through it.
	elsewhere := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(elsewhere, []byte("untouched"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, path); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(d, "record", []byte("third"), 0o640); err != nil {
		t.Fatal(err)
	}
	check("third", 0o640)
	if b, _ := os.ReadFile(elsewhere); string(b) != "untouched" {
		t.Errorf("the target of the link now holds %q", b)
	}
}

func TestWriteFileAtomicRefusals(t *testing.T) {
	dir := t.TempDir()
	d := openDir(t, dir)
	for _, name := range []string{"", ".", "..", "a/b", "/abs"} {
		if err := WriteFileAtomic(d, name, nil, 0o600); err == nil {
			t.Errorf("accepted the name %q", name)
		}
	}
	// The name is a directory with something in it: the rename fails, and
	// the temporary file does not stay.
	if err := os.MkdirAll(filepath.Join(dir, "taken", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(d, "taken", []byte("x"), 0o600); err == nil {
		t.Error("replaced a directory with a file")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "taken" {
		t.Errorf("after a failed write the directory holds %v", entries)
	}
}

func TestMkdirSetsModeWhateverTheUmask(t *testing.T) {
	underUmask(t, 0o077)
	dir := t.TempDir()
	for name, mode := range map[string]os.FileMode{
		"plain":  0o755,
		"closed": 0o700,
		"tmp":    os.ModeSticky | 0o777,
		"group":  os.ModeSetgid | 0o750,
	} {
		path := filepath.Join(dir, name)
		if err := Mkdir(path, mode, -1, -1); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		const bits = os.ModePerm | os.ModeSticky | os.ModeSetgid | os.ModeSetuid
		if !fi.IsDir() || fi.Mode()&bits != mode {
			t.Errorf("%s has mode %v, want %v under umask 077", name, fi.Mode()&bits, mode)
		}
	}
	// Its own ids are ids any user may give.
	path := filepath.Join(dir, "owned")
	if err := Mkdir(path, 0o711, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	if int(st.Uid) != os.Getuid() || int(st.Gid) != os.Getgid() || st.Mode&0o7777 != 0o711 {
		t.Errorf("owner %d:%d mode %04o", st.Uid, st.Gid, st.Mode&0o7777)
	}
}

func TestMkdirLeavesAnExistingDirectoryAlone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "there")
	if err := os.Mkdir(path, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o750); err != nil {
		t.Fatal(err)
	}
	err := Mkdir(path, 0o777, -1, -1)
	if !errors.Is(err, unix.EEXIST) {
		t.Fatalf("error %v, want EEXIST", err)
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("the error %q does not name the path", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("the existing directory is gone: %v", err)
	}
	if fi.Mode().Perm() != 0o750 {
		t.Errorf("the mode of the existing directory changed to %v", fi.Mode().Perm())
	}
}

// TestMkdirRemovesWhatItCouldNotFinish: when the owner cannot be set, no
// directory with the wrong owner is left behind.
func TestMkdirRemovesWhatItCouldNotFinish(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may give a directory to anybody")
	}
	path := filepath.Join(t.TempDir(), "notmine")
	if err := Mkdir(path, 0o755, 0, 0); !errors.Is(err, unix.EPERM) {
		t.Fatalf("error %v, want EPERM", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory was left behind: %v", err)
	}
}

func TestDifferentNamespaces(t *testing.T) {
	// The same file twice is one namespace.
	if private, err := differentNamespaces("/proc/self/ns/mnt", "/proc/self/ns/mnt"); err != nil || private {
		t.Errorf("a namespace compared with itself: %v, %v", private, err)
	}
	// Two kinds of namespace are never the same object.
	if private, err := differentNamespaces("/proc/self/ns/mnt", "/proc/self/ns/uts"); err != nil || !private {
		t.Errorf("two different namespaces: %v, %v", private, err)
	}
	for _, missing := range [][2]string{
		{"/proc/self/ns/nonexistent", "/proc/self/ns/mnt"},
		{"/proc/self/ns/mnt", "/proc/self/ns/nonexistent"},
	} {
		if private, err := differentNamespaces(missing[0], missing[1]); err == nil || private {
			t.Errorf("an unreadable namespace: %v, %v; want an error and false", private, err)
		}
	}
	// Whatever this process may read, the answer and the error never both
	// say yes.
	if private, err := InPrivateMountNS(); err != nil && private {
		t.Errorf("InPrivateMountNS answered true with the error %v", err)
	}
}
