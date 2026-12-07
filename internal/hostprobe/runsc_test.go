package hostprobe

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/policy"
)

func TestRunsc(t *testing.T) {
	f := newFake()
	r := f.run(t)
	want(t, r, CheckRunsc, Yes, "release-20261019.0", goodRunsc)
	if f.commandCalls.Load() != 1 {
		t.Errorf("runsc was run %d times", f.commandCalls.Load())
	}

	link := FileStat{Mode: fs.ModeSymlink | 0o777}
	for _, tc := range []struct {
		name   string
		change func(f *fake, o *Options)
		says   string
		// ran is true when the refusal comes after runsc was run. Every
		// other case must refuse without running the file.
		ran bool
	}{
		{"a relative path", func(f *fake, o *Options) { o.RunscPath = "bin/runsc" }, "not an absolute, clean path", false},
		{"a bare name", func(f *fake, o *Options) { o.RunscPath = "runsc" }, "never looked for along PATH", false},
		{"a path that is not clean", func(f *fake, o *Options) { o.RunscPath = "/usr/local/bin/../bin/runsc" }, "not an absolute, clean path", false},
		{"no path", func(f *fake, o *Options) { o.RunscPath = "" }, "no runsc path was given", false},
		{"not installed", func(f *fake, o *Options) { delete(f.stats, goodRunsc) }, "runsc is not installed at /usr/local/bin/runsc", false},
		{"a group-writable directory above it", func(f *fake, o *Options) {
			f.stats["/usr/local/bin"] = FileStat{Mode: fs.ModeDir | 0o775}
		}, "/usr/local/bin can be written by its group or by others (mode 0775)", false},
		{"a directory above it that a user owns", func(f *fake, o *Options) {
			f.stats["/usr/local"] = FileStat{Mode: fs.ModeDir | 0o755, UID: 1000}
		}, "/usr/local belongs to uid 1000", false},
		{"a symbolic link", func(f *fake, o *Options) {
			f.stats[goodRunsc] = link
			f.links[goodRunsc] = "/home/alice/runsc"
		}, "/usr/local/bin/runsc is a symbolic link", false},
		{"not owned by root", func(f *fake, o *Options) {
			f.stats[goodRunsc] = FileStat{Mode: 0o755, UID: 1000}
		}, "/usr/local/bin/runsc belongs to uid 1000", false},
		{"world-writable", func(f *fake, o *Options) {
			f.stats[goodRunsc] = FileStat{Mode: 0o757}
		}, "can be written by its group or by others (mode 0757)", false},
		{"not executable", func(f *fake, o *Options) {
			f.stats[goodRunsc] = FileStat{Mode: 0o644}
		}, "is not executable", false},
		{"a directory", func(f *fake, o *Options) {
			f.stats[goodRunsc] = rootDir
		}, "is not a regular file", false},
		{"a release that is too old", func(f *fake, o *Options) {
			f.runscOut = "runsc version release-20250101.0\nspec: 1.1.0\n"
		}, "is release-20250101.0, older than release-20261019.0", true},
		{"an older release of the same day", func(f *fake, o *Options) {
			o.RunscMinimum = "20261019.2"
			f.runscOut = "runsc version release-20261019.1\n"
		}, "older than release-20261019.2", true},
		{"a version that is not a release", func(f *fake, o *Options) {
			f.runscOut = "runsc version v1.2.3\n"
		}, `printed "v1.2.3", which is not a runsc release`, true},
		{"output that is not runsc's", func(f *fake, o *Options) {
			f.runscOut = "Usage: something else\n"
		}, "which is not a runsc release", true},
		{"no output", func(f *fake, o *Options) { f.runscOut = "" }, "which is not a runsc release", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			o := f.options()
			tc.change(f, &o)
			r := runOptions(t, o)
			c := want(t, r, CheckRunsc, No, tc.says)
			if c.Fix == "" {
				t.Error("no fix line")
			}
			if ran := f.commandCalls.Load() == 1; ran != tc.ran {
				t.Errorf("runsc was run %d times, want run: %v", f.commandCalls.Load(), tc.ran)
			}
			// It is a problem of the gVisor backend and of no other.
			if ps := r.Problems(policy.BackendGVisor); len(ps) != 1 || ps[0].ID != string(CheckRunsc) {
				t.Errorf("problems of gvisor: %+v", ps)
			}
			if ps := r.Problems(policy.BackendNative); len(ps) != 0 {
				t.Errorf("problems of native: %+v", ps)
			}
		})
	}
}

func TestRunscNewerAndBranchReleases(t *testing.T) {
	for out, wantOutcome := range map[string]Outcome{
		"runsc version release-20270104.0\n":            Yes,
		"runsc version release-20261019.1\n":            Yes,
		"runsc version release-20261019.0-12-gabcdef\n": Yes,
		"runsc version release-20261018.9\n":            No,
	} {
		f := newFake()
		f.runscOut = out
		want(t, f.run(t), CheckRunsc, wantOutcome)
	}
}

func TestRunscOnlyWhenEnabled(t *testing.T) {
	f := newFake()
	o := f.options()
	o.Backends = []string{policy.BackendNative}
	delete(f.stats, goodRunsc)
	r := runOptions(t, o)
	want(t, r, CheckRunsc, Unknown, "the gvisor backend is not enabled")
	if f.commandCalls.Load() != 0 {
		t.Error("runsc was run for a backend that is not enabled")
	}
	if ps := r.Problems(policy.BackendNative); len(ps) != 0 {
		t.Errorf("problems of native: %+v", ps)
	}

	// Without an oldest accepted release every release would pass: the
	// check does not.
	o = newFake().options()
	o.RunscMinimum = ""
	want(t, runOptions(t, o), CheckRunsc, Unknown, "no oldest accepted release")
}

func TestRunscThatCannotBeExaminedOrRun(t *testing.T) {
	f := newFake()
	o := f.options()
	lstat := o.host.Lstat
	o.host.Lstat = func(path string) (FileStat, error) {
		if path == goodRunsc {
			return FileStat{}, &fs.PathError{Op: "lstat", Path: path, Err: unix.EIO}
		}
		return lstat(path)
	}
	want(t, runOptions(t, o), CheckRunsc, Unknown, "could not be examined")

	o = f.options()
	o.host.Command = func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("exec format error")
	}
	want(t, runOptions(t, o), CheckRunsc, No, "--version failed: exec format error")
}

// TestRunscThatDoesNotAnswer: a runtime that hangs holds up nobody. This
// test runs under the real deadline of a check.
func TestRunscThatDoesNotAnswer(t *testing.T) {
	f := newFake()
	o := f.options()
	o.timeout = 0 // CheckTimeout
	var path string
	var args []string
	o.host.Command = func(ctx context.Context, p string, a ...string) ([]byte, error) {
		path, args = p, a
		select {
		case <-time.After(6 * time.Second):
			return []byte("runsc version release-20261019.0\n"), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	start := time.Now()
	r := runOptions(t, o)
	took := time.Since(start)
	if took < CheckTimeout || took > CheckTimeout+time.Second {
		t.Errorf("the run took %v with a runsc that sleeps 6 s, want about %v", took, CheckTimeout)
	}
	c := want(t, r, CheckRunsc, No, "timed out", "2s")
	if c.Fix == "" {
		t.Error("no fix line")
	}
	if path != goodRunsc || len(args) != 1 || args[0] != "--version" {
		t.Errorf("ran %s %v", path, args)
	}
	// The other checks were not waited for.
	want(t, r, CheckKernel, Yes)
}

func TestParseRunscRelease(t *testing.T) {
	for in, wantRelease := range map[string]release{
		"release-20261019.0":  {20261019, 0},
		"20261019.0":          {20261019, 0},
		"release-20240102.12": {20240102, 12},
	} {
		if got, ok := parseRunscRelease(in); !ok || got != wantRelease {
			t.Errorf("%q: %v, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "release-", "v1.2.3", "2026101.0", "20261019", "20261019.", "release-2026x019.0", "release-20261019.x"} {
		if got, ok := parseRunscRelease(in); ok {
			t.Errorf("%q was read as %v", in, got)
		}
	}
	if !(release{20261019, 0}).less(release{20261019, 1}) || (release{20261020, 0}).less(release{20261019, 9}) {
		t.Error("releases are not ordered by day, then number")
	}
	if got := (release{20261019, 0}).String(); !strings.HasPrefix(got, "release-20261019.0") {
		t.Errorf("a release prints as %q", got)
	}
}
