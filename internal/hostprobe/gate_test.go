package hostprobe

import (
	"errors"
	"io/fs"
	"testing"
)

// TestNoMountBelowASharedMountThroughALink: the mount table lists real
// paths. A state directory reached through a link that points into a shared
// mount is below that mount, and the gate must see it there; looking the
// lexical path up would stop at the private root above the link.
func TestNoMountBelowASharedMountThroughALink(t *testing.T) {
	const table = "25 1 8:1 / / rw,relatime master:1 - ext4 /dev/sda1 rw\n" +
		"40 25 8:17 / /data rw,relatime shared:7 - xfs /dev/sdb1 rw\n" +
		"41 25 8:18 / /srv rw,relatime - xfs /dev/sdc1 rw\n"
	for _, tc := range []struct {
		name     string
		resolved string
		runs     bool
		says     string
	}{
		{"the link leads into a shared mount", "/data/sm/state", false, "the mount at /data, which holds the state directory, is shared"},
		{"the link leads into a private mount", "/srv/sm/state", true, ""},
		{"the link leads nowhere known", "/elsewhere/state", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.files["proc/self/mountinfo"] = file(table)
			f.resolved = map[string]string{stateDir: tc.resolved}
			r := f.run(t)
			mounted := f.overlayCalls.Load() + f.tmpfsCalls.Load()
			if tc.runs {
				want(t, r, CheckOverlay, Yes)
				if mounted != 2 {
					t.Errorf("%d trials mounted, want 2", mounted)
				}
				return
			}
			want(t, r, CheckOverlay, Unknown, tc.says)
			want(t, r, CheckTmpfsUpper, Unknown, tc.says)
			if mounted != 0 {
				t.Errorf("%d trials mounted below a shared mount reached through a link", mounted)
			}
		})
	}
}

// TestStateDirectoryThatCannotBeResolved: a state directory whose real path
// cannot be found is not mounted below.
func TestStateDirectoryThatCannotBeResolved(t *testing.T) {
	f := newFake()
	o := f.options()
	o.host.EvalSymlinks = func(path string) (string, error) {
		return "", &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrPermission}
	}
	r := runOptions(t, o)
	want(t, r, CheckOverlay, Unknown, "the real path of the state directory could not be found")
	want(t, r, CheckTmpfsUpper, Unknown, "the real path of the state directory could not be found")
	if n := f.overlayCalls.Load() + f.tmpfsCalls.Load(); n != 0 {
		t.Errorf("%d trials mounted where the state directory could not be resolved", n)
	}
}

// TestRealState: the part of the path that exists is resolved, the rest is
// kept as written.
func TestRealState(t *testing.T) {
	f := newFake()
	existing := map[string]string{"/var/lib": "/data/lib", "/data/lib": "/data/lib"}
	o := f.options()
	o.host.EvalSymlinks = func(path string) (string, error) {
		if target, ok := existing[path]; ok {
			return target, nil
		}
		return "", &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
	}
	got, err := newProbe(o).realState()
	if err != nil || got != "/data/lib/sandmeter/state" {
		t.Errorf("realState() = %q, %v, want /data/lib/sandmeter/state", got, err)
	}

	o.host.EvalSymlinks = func(path string) (string, error) {
		return "", &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
	}
	if got, err := newProbe(o).realState(); err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("realState() with nothing there = %q, %v, want an error", got, err)
	}
}

// TestStatementOfAPrivateNamespaceIsShownByTheTable: where the probe cannot
// read the namespace of process 1, the caller's statement that it made its
// own namespace with every mount a slave stands in for the comparison. The
// statement can be checked against the mount table, and a table in which
// any mount still shares its events refuses it, whichever mount that is:
// the state directory's own mount is looked at separately.
func TestStatementOfAPrivateNamespaceIsShownByTheTable(t *testing.T) {
	const slaves = "25 1 8:1 / / rw,relatime master:1 - ext4 /dev/sda1 rw\n" +
		"30 25 0:26 / /sys/fs/cgroup rw,nosuid master:5 - cgroup2 cgroup2 rw\n"
	trials := []CheckID{CheckOverlay, CheckTmpfsUpper, CheckUsernsLimit}
	for _, tc := range []struct {
		name  string
		table string // empty: the table cannot be read
		told  bool
		runs  bool
		says  string
	}{
		{"every mount a slave", slaves, true, true, ""},
		{"a shared mount that does not hold the state directory", slaves + "41 25 8:18 / /srv rw shared:9 - xfs /dev/sdc1 rw\n", true, false, "the mount at /srv is still shared"},
		{"a shared mount under /sys", slaves + "42 30 0:27 / /sys/fs/cgroup/x rw shared:3 - cgroup2 cgroup2 rw\n", true, false, "the mount at /sys/fs/cgroup/x is still shared"},
		{"the state directory's mount is shared", "25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n", true, false, "is still shared"},
		{"the table cannot be read", "", true, false, "mount table that would show"},
		// Without the statement the namespaces are compared; a shared mount
		// away from the state directory does not matter there, because the
		// namespace is the caller's own and only mounts below the state
		// directory are made.
		{"no statement, namespaces readable and different, a shared mount elsewhere", slaves + "41 25 8:18 / /srv rw shared:9 - xfs /dev/sdc1 rw\n", false, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			if tc.table == "" {
				f.without("proc/self/mountinfo")
			} else {
				f.files["proc/self/mountinfo"] = file(tc.table)
			}
			o := f.options()
			o.PrivateMountNamespace = tc.told
			if tc.told {
				delete(f.links, "/proc/1/ns/mnt")
			}
			r := runOptions(t, o)
			calls := f.overlayCalls.Load() + f.tmpfsCalls.Load() + f.trialCalls.Load()
			if tc.runs {
				for _, id := range trials {
					want(t, r, id, Yes)
				}
				return
			}
			for _, id := range trials {
				want(t, r, id, Unknown, tc.says)
			}
			if calls != 0 {
				t.Errorf("%d trials ran on a statement that the mount table contradicts", calls)
			}
		})
	}
}

// TestNoMountBelowAPathOthersCanChange: the trials mount below the state
// directory as root, unmount by path and remove what is there. A parent that
// another user can write could be swapped for a link in between, so every
// directory from the root down must be root's alone, and nothing is created
// otherwise.
func TestNoMountBelowAPathOthersCanChange(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(f *fake, o *Options)
		runs   bool
		says   string
	}{
		{"every directory is root's", func(f *fake, o *Options) {}, true, ""},
		{"a parent can be written by its group", func(f *fake, o *Options) {
			f.stats["/var/lib"] = FileStat{Mode: fs.ModeDir | 0o775}
		}, false, "needs a root-only state path: /var/lib can be written by its group or by others (mode 0775)"},
		{"a parent belongs to a user", func(f *fake, o *Options) {
			f.stats["/var"] = FileStat{Mode: fs.ModeDir | 0o755, UID: 1000}
		}, false, "needs a root-only state path: /var belongs to uid 1000"},
		{"the home can be written by others", func(f *fake, o *Options) {
			f.stats["/var/lib/sandmeter"] = FileStat{Mode: fs.ModeDir | 0o777}
		}, false, "needs a root-only state path: /var/lib/sandmeter can be written"},
		{"the state directory belongs to a user", func(f *fake, o *Options) {
			f.stats["/var/lib/sandmeter/state"] = FileStat{Mode: fs.ModeDir | 0o700, UID: 997}
		}, false, "needs a root-only state path: /var/lib/sandmeter/state belongs to uid 997"},
		{"a parent cannot be examined", func(f *fake, o *Options) {
			lstat := o.host.Lstat
			o.host.Lstat = func(path string) (FileStat, error) {
				if path == "/var/lib" {
					return FileStat{}, &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrPermission}
				}
				return lstat(path)
			}
		}, false, "the path of the state directory could not be examined"},
		{"a parent that others can write, but the trials are forced", func(f *fake, o *Options) {
			f.stats["/var/lib"] = FileStat{Mode: fs.ModeDir | 0o777}
			o.Trials = trialsForced
		}, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			o := f.options()
			tc.change(f, &o)
			r := runOptions(t, o)
			mounted := f.overlayCalls.Load() + f.tmpfsCalls.Load()
			if tc.runs {
				want(t, r, CheckOverlay, Yes)
				want(t, r, CheckTmpfsUpper, Yes)
				if mounted != 2 {
					t.Errorf("%d trials mounted, want 2", mounted)
				}
				return
			}
			for _, id := range []CheckID{CheckOverlay, CheckTmpfsUpper} {
				c := want(t, r, id, Unknown, tc.says)
				if c.Fix == "" {
					t.Errorf("%s: a refusal with no fix line", id)
				}
			}
			if mounted != 0 {
				t.Errorf("%d trials mounted below a path that others can change", mounted)
			}
		})
	}
}
