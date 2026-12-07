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
	o.Host.EvalSymlinks = func(path string) (string, error) {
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
	o.Host.EvalSymlinks = func(path string) (string, error) {
		if target, ok := existing[path]; ok {
			return target, nil
		}
		return "", &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
	}
	got, err := newProbe(o).realState()
	if err != nil || got != "/data/lib/sandmeter/state" {
		t.Errorf("realState() = %q, %v, want /data/lib/sandmeter/state", got, err)
	}

	o.Host.EvalSymlinks = func(path string) (string, error) {
		return "", &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
	}
	if got, err := newProbe(o).realState(); err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("realState() with nothing there = %q, %v, want an error", got, err)
	}
}
