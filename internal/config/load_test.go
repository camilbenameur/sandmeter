package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/layout"
)

// tree builds <root>/etc/sandmeter/config.toml the way a package installs
// it, owned by the user who runs the test, and returns the root and the
// path of the file. The tests load it with that user as the trusted owner:
// what they change, one thing at a time, is what root would see changed on
// a real host.
func tree(t *testing.T, content string) (root, file string) {
	t.Helper()
	root = t.TempDir()
	dir := filepath.Join(root, "etc", "sandmeter")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(dir, "config.toml")
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	// Modes are set again, whatever the umask of the test run.
	for path, mode := range map[string]os.FileMode{root: 0o700, filepath.Join(root, "etc"): 0o755, dir: 0o755, file: 0o644} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	return root, file
}

func me() uint32 { return uint32(os.Getuid()) }

const sample = "[budgets]\nsessions = 3\n"

func TestLoadReadsATrustedFile(t *testing.T) {
	root, file := tree(t, sample)
	c, problems := load(root, file, me())
	if len(problems) != 0 {
		t.Fatalf("refused:\n%v", problems)
	}
	want := Builtin()
	want.Budgets.Sessions = 3
	want.File = file
	if !reflect.DeepEqual(c, want) {
		t.Errorf("loaded\n %+v\nwant\n %+v", c, want)
	}
	// Stricter modes are fine too.
	for _, strict := range []struct {
		path string
		mode os.FileMode
	}{{file, 0o600}, {filepath.Dir(file), 0o700}, {file, 0o400}} {
		chmod(t, strict.path, strict.mode)
		if _, problems := load(root, file, me()); len(problems) != 0 {
			t.Errorf("%s with mode %04o is refused:\n%v", strict.path, strict.mode, problems)
		}
	}
}

func TestLoadWithoutAFileIsBuiltin(t *testing.T) {
	root, file := tree(t, sample)
	for name, path := range map[string]string{
		"no file":      filepath.Join(filepath.Dir(file), "other.toml"),
		"no directory": filepath.Join(root, "etc", "absent", "config.toml"),
		"nothing":      filepath.Join(root, "opt", "x", "y", "config.toml"),
	} {
		c, problems := load(root, path, me())
		if len(problems) != 0 || !reflect.DeepEqual(c, Builtin()) {
			t.Errorf("%s: %+v, %v; want the built-in configuration", name, c, problems)
		}
	}
}

// TestLoadWithoutAFileUnderAWritableDirectoryIsRefused: whoever can write a
// directory can remove the file from it, and the built-in configuration would
// then replace everything the operator tightened.
func TestLoadWithoutAFileUnderAWritableDirectoryIsRefused(t *testing.T) {
	root, file := tree(t, sample)
	dir := filepath.Dir(file)
	for _, tc := range []struct {
		name string
		path string
		bad  string
	}{
		{"no file in a directory others can write", filepath.Join(dir, "other.toml"), dir},
		{"a file removed from it", file, dir},
		{"no directory below a directory a group can write", filepath.Join(root, "etc", "absent", "config.toml"), filepath.Join(root, "etc")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "a file removed from it" {
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
			}
			chmod(t, tc.bad, 0o777)
			c, problems := load(root, tc.path, me())
			if len(problems) == 0 {
				t.Fatalf("loaded %+v: want a refusal", c)
			}
			if problems[0].Where != tc.bad || !strings.Contains(problems[0].Detail, "writable by its group or by others") {
				t.Errorf("refused as %v: want %s named as writable", problems, tc.bad)
			}
		})
	}
}

// TestLoadRefusesWhatSomebodyElseCouldHaveWritten is the trust rule, one
// fault at a time. Each refusal names the component at fault.
func TestLoadRefusesWhatSomebodyElseCouldHaveWritten(t *testing.T) {
	for _, tc := range []struct {
		name string
		// spoil changes the tree and returns the component that must be
		// named.
		spoil  func(t *testing.T, root, file string) string
		detail string
	}{
		{"a file its group can write", func(t *testing.T, root, file string) string {
			chmod(t, file, 0o664)
			return file
		}, "has mode 0664, writable by its group or by others (chmod go-w "},
		{"a file others can write", func(t *testing.T, root, file string) string {
			chmod(t, file, 0o646)
			return file
		}, "has mode 0646, writable by its group or by others"},
		{"a directory others can write", func(t *testing.T, root, file string) string {
			chmod(t, filepath.Dir(file), 0o757)
			return filepath.Dir(file)
		}, "has mode 0757, writable by its group or by others (chmod go-w "},
		{"a sticky directory others can write", func(t *testing.T, root, file string) string {
			chmod(t, filepath.Dir(file), 0o777|os.ModeSticky)
			return filepath.Dir(file)
		}, "has mode 1777, writable"},
		{"a directory higher up that a group can write", func(t *testing.T, root, file string) string {
			chmod(t, filepath.Join(root, "etc"), 0o775)
			return filepath.Join(root, "etc")
		}, "has mode 0775, writable"},
		{"the top directory", func(t *testing.T, root, file string) string {
			chmod(t, root, 0o770)
			return root
		}, "has mode 0770, writable"},
		{"a link in place of the file", func(t *testing.T, root, file string) string {
			real := filepath.Join(root, "real.toml")
			rename(t, file, real)
			symlink(t, real, file)
			return file
		}, "is a symbolic link"},
		{"a link in place of a directory", func(t *testing.T, root, file string) string {
			real := filepath.Join(root, "real")
			rename(t, filepath.Dir(file), real)
			symlink(t, real, filepath.Dir(file))
			return filepath.Dir(file)
		}, "is a symbolic link"},
		{"a relative link higher up", func(t *testing.T, root, file string) string {
			rename(t, filepath.Join(root, "etc"), filepath.Join(root, "etc.real"))
			symlink(t, "etc.real", filepath.Join(root, "etc"))
			return filepath.Join(root, "etc")
		}, "is a symbolic link"},
		{"a directory in place of the file", func(t *testing.T, root, file string) string {
			remove(t, file)
			if err := os.Mkdir(file, 0o755); err != nil {
				t.Fatal(err)
			}
			return file
		}, "is not a regular file"},
		{"a pipe in place of the file", func(t *testing.T, root, file string) string {
			remove(t, file)
			if err := unix.Mkfifo(file, 0o644); err != nil {
				t.Fatal(err)
			}
			chmod(t, file, 0o644)
			return file
		}, "is not a regular file"},
		{"a file in place of a directory", func(t *testing.T, root, file string) string {
			dir := filepath.Dir(file)
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dir, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			chmod(t, dir, 0o644)
			return dir
		}, "is not a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, file := tree(t, sample)
			where := tc.spoil(t, root, file)
			done := make(chan struct{})
			var c Config
			var problems Problems
			go func() {
				defer close(done)
				c, problems = load(root, file, me())
			}()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the load is still waiting: it must never block on what stands in place of the file")
			}
			if len(problems) != 1 || problems[0].Where != where || !strings.Contains(problems[0].Detail, tc.detail) {
				t.Errorf("refused with\n%v\nwant one problem at %s: ...%s...", problems, where, tc.detail)
			}
			if !reflect.DeepEqual(c, Config{}) {
				t.Errorf("a refused file left a configuration behind: %+v", c)
			}
		})
	}
}

// TestLoadRefusesAForeignOwner: the tree belongs to the user who runs the
// test, and another uid is the one that is trusted. Every component is then
// somebody else's, as a file dropped by a user is for root.
func TestLoadRefusesAForeignOwner(t *testing.T) {
	root, file := tree(t, sample)
	other := me() + 1
	c, problems := load(root, file, other)
	var where []string
	for _, p := range problems {
		where = append(where, p.Where)
		if !strings.Contains(p.Detail, "is owned by uid ") || !strings.Contains(p.Detail, "chown ") {
			t.Errorf("%v does not name the owner and the fix", p)
		}
	}
	want := []string{root, filepath.Join(root, "etc"), filepath.Join(root, "etc", "sandmeter"), file}
	if !reflect.DeepEqual(where, want) || !reflect.DeepEqual(c, Config{}) {
		t.Errorf("problems at %q, want %q", where, want)
	}

	// In the product the trusted owner is root, and the message says so.
	if me() != 0 {
		_, problems = load(root, file, 0)
		if len(problems) != 4 || !strings.Contains(problems[3].Detail, "not by root (chown root:root "+file+")") {
			t.Errorf("with root as the owner:\n%v", problems)
		}
	}

	// Owner and mode are reported together.
	chmod(t, file, 0o666)
	_, problems = load(root, file, other)
	if last := problems[len(problems)-1]; !strings.Contains(last.Detail, "is owned by uid") || !strings.Contains(last.Detail, " and has mode 0666") {
		t.Errorf("a foreign, writable file: %v", last)
	}
}

func TestLoadRefusesABadPath(t *testing.T) {
	root, file := tree(t, sample)
	for name, path := range map[string]string{
		"relative":       "etc/sandmeter/config.toml",
		"not clean":      filepath.Dir(file) + "/../sandmeter/config.toml",
		"outside":        "/etc/sandmeter/config.toml",
		"the root":       root,
		"trailing slash": file + "/",
	} {
		c, problems := load(root, path, me())
		if len(problems) != 1 || !reflect.DeepEqual(c, Config{}) {
			t.Errorf("%s: %+v, %v", name, c, problems)
		}
	}
}

func TestLoadReportsTheFaultsOfTheContent(t *testing.T) {
	root, file := tree(t, "[ids]\nbase = 100000000000\n[budgets]\nsesions = 1\n")
	_, problems := load(root, file, me())
	if len(problems) != 2 || problems[0].Where != "ids.base" || problems[1].Where != "operator file" {
		t.Errorf("problems:\n%v", problems)
	}

	// A file longer than an operator file can be is not read to its end.
	long := strings.Repeat("# filler\n", 64<<10)
	root, file = tree(t, long)
	_, problems = load(root, file, me())
	if len(problems) != 1 || !strings.Contains(problems[0].Detail, "the most that is read") {
		t.Errorf("a long file:\n%v", problems)
	}
}

// TestLoadAndCheckOnThisHost runs the exported functions, which trust root
// and walk from "/". On a host without an operator file that is the
// built-in configuration.
func TestLoadAndCheckOnThisHost(t *testing.T) {
	if _, err := os.Lstat(layout.ConfigFile); err == nil {
		// Whatever the file of this host says, the answer is consistent.
		c, err := Load("")
		if problems := Check(""); (err == nil) != (len(problems) == 0) {
			t.Errorf("Load says %v and Check says %v", err, problems)
		}
		if err == nil && c.File != layout.ConfigFile {
			t.Errorf("File = %q", c.File)
		}
		return
	}
	for _, path := range []string{"", layout.ConfigFile} {
		c, err := Load(path)
		if err != nil || !reflect.DeepEqual(c, Builtin()) {
			t.Errorf("Load(%q) = %+v, %v; want the built-in configuration", path, c, err)
		}
		if problems := Check(path); len(problems) != 0 {
			t.Errorf("Check(%q) = %v", path, problems)
		}
	}
	if _, err := Load("etc/config.toml"); err == nil {
		t.Error("a relative path was accepted")
	}
	if me() != 0 {
		// A file of the user who runs the test is not root's.
		_, file := tree(t, sample)
		_, err := Load(file)
		if err == nil || !strings.Contains(err.Error(), "not by root") {
			t.Errorf("Load of a file that is not root's: %v", err)
		}
		if problems := Check(file); len(problems) == 0 {
			t.Error("Check accepted a file that is not root's")
		}
	}
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func rename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}
