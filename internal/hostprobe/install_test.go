package hostprobe

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/policy"
)

func TestInstall(t *testing.T) {
	want(t, newFake().run(t), CheckInstall, Yes)

	for _, tc := range []struct {
		name   string
		change func(f *fake)
		says   string
	}{
		{"the binary belongs to a user", func(f *fake) {
			f.stats["/usr/bin/sandmeterd"] = FileStat{Mode: 0o755, UID: 1000}
		}, "/usr/bin/sandmeterd belongs to uid 1000"},
		{"the binary is group-writable", func(f *fake) {
			f.stats["/usr/bin/sandmeterd"] = FileStat{Mode: 0o775}
		}, "/usr/bin/sandmeterd can be written by its group or by others (mode 0775)"},
		{"a directory above the binary is world-writable", func(f *fake) {
			f.stats["/usr/bin"] = FileStat{Mode: fs.ModeDir | fs.ModeSticky | 0o777}
		}, "/usr/bin can be written by its group or by others"},
		{"a directory above the binary belongs to a user", func(f *fake) {
			f.stats["/usr"] = FileStat{Mode: fs.ModeDir | 0o755, UID: 1000}
		}, "/usr belongs to uid 1000"},
		{"the binary runs from a build directory", func(f *fake) {
			f.exe = "/home/alice/sandmeter/sandmeterd"
			f.stats["/home"] = rootDir
			f.stats["/home/alice"] = FileStat{Mode: fs.ModeDir | 0o755, UID: 1000}
			f.stats["/home/alice/sandmeter"] = FileStat{Mode: fs.ModeDir | 0o755, UID: 1000}
			f.stats["/home/alice/sandmeter/sandmeterd"] = FileStat{Mode: 0o755, UID: 1000}
		}, "/home/alice belongs to uid 1000"},
		{"the home is open to others", func(f *fake) {
			f.stats["/var/lib/sandmeter"] = FileStat{Mode: fs.ModeDir | 0o755}
		}, "the home directory /var/lib/sandmeter has mode 0755 and must give its group and others nothing (0700)"},
		{"the state directory can be listed by its group", func(f *fake) {
			f.stats["/var/lib/sandmeter/state"] = FileStat{Mode: fs.ModeDir | 0o750}
		}, "the state directory /var/lib/sandmeter/state has mode 0750"},
		{"the home belongs to a user", func(f *fake) {
			f.stats["/var/lib/sandmeter"] = FileStat{Mode: fs.ModeDir | 0o700, UID: 997}
		}, "the home directory /var/lib/sandmeter belongs to uid 997"},
		{"the state directory is a link", func(f *fake) {
			f.stats["/var/lib/sandmeter/state"] = FileStat{Mode: fs.ModeSymlink | 0o777}
			f.links["/var/lib/sandmeter/state"] = "/srv/state"
		}, "the state directory /var/lib/sandmeter/state is a symbolic link"},
		{"the home is a file", func(f *fake) {
			f.stats["/var/lib/sandmeter"] = FileStat{Mode: 0o600}
		}, "is not a directory"},
		{"a directory above the home is group-writable", func(f *fake) {
			f.stats["/var/lib"] = FileStat{Mode: fs.ModeDir | 0o775}
		}, "/var/lib can be written by its group or by others (mode 0775)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			tc.change(f)
			r := f.run(t)
			c := want(t, r, CheckInstall, No, tc.says)
			if c.Fix == "" {
				t.Error("no fix line")
			}
			// The installation is one problem. Where the state path is not
			// root's alone, the trials that mount below it refuse too, and
			// that is tested on its own (TestNoMountBelowAPathOthersCanChange).
			var ids []string
			for _, p := range r.Problems(policy.BackendNative) {
				if p.ID != string(CheckOverlay) {
					ids = append(ids, p.ID)
				}
			}
			if len(ids) != 1 || ids[0] != string(CheckInstall) {
				t.Errorf("problems: %v", ids)
			}
		})
	}
}

func TestInstallOfAStoreNotCreatedYet(t *testing.T) {
	// Before the first start neither directory exists: the service creates
	// them closed, and there is nothing to object to.
	f := newFake()
	delete(f.stats, "/var/lib/sandmeter")
	delete(f.stats, "/var/lib/sandmeter/state")
	want(t, f.run(t), CheckInstall, Yes, "not created yet")

	// A state directory elsewhere, as the operator file may put it.
	f = newFake()
	f.stats["/srv"] = rootDir
	f.stats["/srv/sandmeter-state"] = FileStat{Mode: fs.ModeDir | 0o711}
	o := f.options()
	o.State = "/srv/sandmeter-state"
	want(t, runOptions(t, o), CheckInstall, No, "the state directory /srv/sandmeter-state has mode 0711")
}

func TestInstallThatCannotBeExamined(t *testing.T) {
	// Without privilege the state directory inside a closed home cannot be
	// looked at: that is not a finding about it.
	f := newFake()
	o := f.options()
	lstat := o.host.Lstat
	o.host.Lstat = func(path string) (FileStat, error) {
		if path == "/var/lib/sandmeter/state" {
			return FileStat{}, &fs.PathError{Op: "lstat", Path: path, Err: unix.EACCES}
		}
		return lstat(path)
	}
	want(t, runOptions(t, o), CheckInstall, Unknown, "the state directory /var/lib/sandmeter/state could not be examined (permission denied)")

	o = f.options()
	o.host.Executable = func() (string, error) { return "", errors.New("no /proc") }
	want(t, runOptions(t, o), CheckInstall, Unknown, "the running executable could not be named")

	// A definite finding is not hidden by something else that could not be
	// read.
	f.stats["/var/lib/sandmeter"] = FileStat{Mode: fs.ModeDir | 0o755}
	o = f.options()
	o.host.Executable = func() (string, error) { return "", errors.New("no /proc") }
	want(t, runOptions(t, o), CheckInstall, No, "has mode 0755", "could not be named")
}

func TestInstallWithPathsThatCannotBeUsed(t *testing.T) {
	f := newFake()
	o := f.options()
	o.Home = "relative/home"
	r := runOptions(t, o)
	want(t, r, CheckInstall, No, "the path must be absolute")
	want(t, r, CheckStateSpace, No, "the path must be absolute")
	// Nothing is mounted under a path that was refused.
	want(t, r, CheckOverlay, Unknown, "the path must be absolute")
	if f.overlayCalls.Load() != 0 || f.tmpfsCalls.Load() != 0 {
		t.Error("a trial mounted under a path that was refused")
	}

	o = f.options()
	o.State = "/var/lib/sandmeter/a:b"
	want(t, runOptions(t, o), CheckInstall, No, "colon")
}

// TestWalk is the rule the installation and the runsc check share: a path
// is trusted only if nobody but root can change where it leads.
func TestWalk(t *testing.T) {
	f := newFake()
	// /opt -> /usr/local, a link of root's, as on hosts that keep part of
	// their tree elsewhere.
	f.stats["/opt"] = FileStat{Mode: fs.ModeSymlink | 0o777}
	f.links["/opt"] = "/usr/local"
	// /usr/local/sbin -> bin, a relative link.
	f.stats["/usr/local/sbin"] = FileStat{Mode: fs.ModeSymlink | 0o777}
	f.links["/usr/local/sbin"] = "bin"
	// /usr/local/up -> ../bin/, which leaves the directory and comes back.
	f.stats["/usr/local/up"] = FileStat{Mode: fs.ModeSymlink | 0o777}
	f.links["/usr/local/up"] = "../bin/"
	// A link that a user planted in a directory that was open once.
	f.stats["/usr/local/theirs"] = FileStat{Mode: fs.ModeSymlink | 0o777, UID: 1000}
	f.links["/usr/local/theirs"] = "/home/mallory"
	// Two links that lead to each other.
	f.stats["/usr/local/a"] = FileStat{Mode: fs.ModeSymlink | 0o777}
	f.links["/usr/local/a"] = "b"
	f.stats["/usr/local/b"] = FileStat{Mode: fs.ModeSymlink | 0o777}
	f.links["/usr/local/b"] = "a"
	// A final link.
	f.stats["/usr/local/bin/link"] = FileStat{Mode: fs.ModeSymlink | 0o777}
	f.links["/usr/local/bin/link"] = "runsc"
	p := newProbe(f.options())

	for _, tc := range []struct {
		path, resolved string
		link           bool
	}{
		{"/usr/local/bin/runsc", "/usr/local/bin/runsc", false},
		{"/opt/bin/runsc", "/usr/local/bin/runsc", false},
		{"/usr/local/sbin/runsc", "/usr/local/bin/runsc", false},
		{"/opt/sbin/runsc", "/usr/local/bin/runsc", false},
		{"/usr/local/up/sandmeterd", "/usr/bin/sandmeterd", false},
		{"/usr/local/bin/link", "/usr/local/bin/link", true}, // not followed at the end
		{"/", "/", false},
		{"/usr/local/bin", "/usr/local/bin", false},
	} {
		resolved, st, err := p.walk(tc.path)
		if err != nil || resolved != tc.resolved || (st.Mode&fs.ModeSymlink != 0) != tc.link {
			t.Errorf("walk(%s) = %s, %v, %v; want %s, link: %v", tc.path, resolved, st.Mode, err, tc.resolved, tc.link)
		}
	}

	var u *errUntrusted
	for path, says := range map[string]string{
		"/usr/local/theirs/bin/runsc": "the link /usr/local/theirs belongs to uid 1000",
		"/usr/local/a/runsc":          "more than 40 links",
		"/usr/bin/sandmeterd/x":       "/usr/bin/sandmeterd is not a directory",
		"usr/bin":                     "not an absolute path",
	} {
		if _, _, err := p.walk(path); !errors.As(err, &u) || !strings.Contains(err.Error(), says) {
			t.Errorf("walk(%s): %v, want a refusal that says %q", path, err, says)
		}
	}
	if _, _, err := p.walk("/usr/local/bin/missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file that does not exist: %v", err)
	}
	if _, _, err := p.walk("/nowhere/at/all"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a directory that does not exist: %v", err)
	}

	// The root directory itself is held to the rule.
	f.stats["/"] = FileStat{Mode: fs.ModeDir | 0o777}
	if _, _, err := p.walk("/usr/bin/sandmeterd"); !errors.As(err, &u) {
		t.Errorf("a world-writable root directory: %v", err)
	}
}

func TestLayoutModeIsTheOneChecked(t *testing.T) {
	// The check takes the mode of a store from the layout package. This
	// test fails when the layout changes it, so that the cases above are
	// revisited, not so that the number is repeated.
	if layout.DirMode != 0o700 {
		t.Fatalf("layout.DirMode is %04o: the cases of TestInstall assume 0700", layout.DirMode)
	}
}

func TestRealLstatAndStatfs(t *testing.T) {
	dir := t.TempDir()
	st, err := realLstat(dir)
	if err != nil || !st.Mode.IsDir() || st.UID != uint32(unix.Geteuid()) {
		t.Errorf("lstat of a directory of the test: %+v, %v", st, err)
	}
	if err := unix.Symlink("target", dir+"/link"); err != nil {
		t.Fatal(err)
	}
	if st, err := realLstat(dir + "/link"); err != nil || st.Mode&fs.ModeSymlink == 0 {
		t.Errorf("lstat of a link: %+v, %v", st, err)
	}
	if _, err := realLstat(dir + "/missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("lstat of a missing file: %v", err)
	}
	if st, err := realLstat("/tmp"); err != nil || st.Mode&fs.ModeSticky == 0 {
		t.Logf("/tmp: %+v, %v (not sticky on this host)", st, err)
	}
	fst, err := realStatfs(dir)
	if err != nil || fst.Type == 0 {
		t.Errorf("statfs: %+v, %v", fst, err)
	}
	if _, err := realStatfs(dir + "/missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("statfs of a missing path: %v", err)
	}
	if exe, err := realExecutable(); err != nil || !strings.HasPrefix(exe, "/") {
		t.Errorf("executable: %q, %v", exe, err)
	}
	if rel, err := realUname(); err != nil || rel == "" {
		t.Errorf("uname: %q, %v", rel, err)
	}
}

func TestRealCommand(t *testing.T) {
	// The program is given an empty environment, whatever the test has.
	t.Setenv("SANDMETER_PROBE_TEST", "leaked")
	out, err := realCommand(context.Background(), "/usr/bin/env")
	if err != nil {
		t.Skipf("/usr/bin/env cannot be run here: %v", err)
	}
	if len(out) != 0 {
		t.Errorf("the program was started with an environment: %q", out)
	}

	// A program that does not end is stopped at the deadline.
	if _, err := os.Stat("/bin/sleep"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = realCommand(ctx, "/bin/sleep", "30")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a program that outlasts the deadline: %v", err)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("stopping it took %v", took)
		}
	}

	// A program that fails says so through the error.
	if _, err := realCommand(context.Background(), "/nonexistent/program"); err == nil {
		t.Error("a program that does not exist ran")
	}

	// Output beyond the bound is dropped, not kept.
	c := &capped{buf: nil, left: 0}
	if n, err := c.Write([]byte("more")); n != 4 || err != nil {
		t.Errorf("a write beyond the bound: %d, %v", n, err)
	}
}
