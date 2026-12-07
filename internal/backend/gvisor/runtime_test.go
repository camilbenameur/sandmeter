//go:build linux

package gvisor

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseRelease(t *testing.T) {
	for _, tc := range []struct {
		in     string
		suffix bool
		want   release
		ok     bool
	}{
		{"release-20261012.0", false, release{20261012, 0}, true},
		{"20261012.3", false, release{20261012, 3}, true},
		{"release-20261012.0-12-gabcdef", true, release{20261012, 0}, true},
		{"release-20261012.0-12-gabcdef", false, release{}, false},
		{"HEAD-abcdef", true, release{}, false},
		{"release-2026101.0", true, release{}, false},
		{"release-20261012", true, release{}, false},
		{"release-20261012.", true, release{}, false},
		{"release-20261012.x", true, release{}, false},
		{"", true, release{}, false},
	} {
		got, err := parseRelease(tc.in, tc.suffix)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("parseRelease(%q, %v) = %v, %v; want %v ok=%v", tc.in, tc.suffix, got, err, tc.want, tc.ok)
		}
	}
	if !(release{20261012, 0}).less(release{20261012, 1}) || (release{20261013, 0}).less(release{20261012, 9}) {
		t.Error("releases do not order by day, then by number")
	}
	if got := (release{20261012, 0}).String(); got != "release-20261012.0" {
		t.Errorf("String: %s", got)
	}
}

func TestParseVersionOutput(t *testing.T) {
	r, text, err := parseVersionOutput("runsc version release-20261019.0\nspec: 1.1.0\n")
	if err != nil || r != (release{20261019, 0}) || text != "release-20261019.0" {
		t.Errorf("a release: %v %q %v", r, text, err)
	}
	for _, bad := range []string{"", "runsc version HEAD-abc123\n", "usage: runsc\n", "runsc version \n", "version release-20261019.0"} {
		if _, _, err := parseVersionOutput(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestTrustRunscRefusesWhatSomebodyElseCouldReplace(t *testing.T) {
	const path = "/opt/gvisor/bin/runsc"
	ok := func() trustedFS { return trustedFS{regular: map[string]bool{path: true}} }
	if err := trustRunsc(ok(), path); err != nil {
		t.Fatalf("a root-owned file in root-owned directories: %v", err)
	}
	for name, tc := range map[string]struct {
		path string
		fs   func() trustedFS
		want string
	}{
		"a relative path": {"runsc", ok, "not an absolute"},
		"an unclean path": {"/opt/gvisor/../gvisor/bin/runsc", ok, "not an absolute"},
		"a group-writable directory": {path, func() trustedFS {
			f := ok()
			f.meta = map[string]fileMeta{"/opt/gvisor": {Mode: os.ModeDir | 0o775}}
			return f
		}, "/opt/gvisor is writable by its group"},
		"a directory writable by others": {path, func() trustedFS {
			f := ok()
			f.meta = map[string]fileMeta{"/opt": {Mode: os.ModeDir | 0o757}}
			return f
		}, "/opt is writable"},
		"a directory of another user": {path, func() trustedFS {
			f := ok()
			f.meta = map[string]fileMeta{"/opt/gvisor/bin": {Mode: os.ModeDir | 0o755, UID: 1000}}
			return f
		}, "/opt/gvisor/bin belongs to uid 1000"},
		"a file of another user": {path, func() trustedFS {
			f := ok()
			f.meta = map[string]fileMeta{path: {Mode: 0o755, UID: 1000}}
			return f
		}, path + " belongs to uid 1000"},
		"a writable file": {path, func() trustedFS {
			f := ok()
			f.meta = map[string]fileMeta{path: {Mode: 0o775}}
			return f
		}, path + " is writable by its group"},
		"a file that is not executable": {path, func() trustedFS {
			f := ok()
			f.meta = map[string]fileMeta{path: {Mode: 0o644}}
			return f
		}, "not executable"},
		"a directory": {path, func() trustedFS {
			f := ok()
			f.meta = map[string]fileMeta{path: {Mode: os.ModeDir | 0o755}}
			return f
		}, "not a regular file"},
		"a link through a directory of another user": {"/opt/link/bin/runsc", func() trustedFS {
			f := ok()
			f.links = map[string]string{"/opt/link/bin/runsc": path}
			f.meta = map[string]fileMeta{"/opt/link": {Mode: os.ModeSymlink | 0o777, UID: 1000}}
			return f
		}, "/opt/link belongs to uid 1000"},
	} {
		err := trustRunsc(tc.fs(), tc.path)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error that says %q", name, err, tc.want)
		}
	}
}

func TestTheRealFileSystemIsRead(t *testing.T) {
	// The test's own directory belongs to the user running it and sits under
	// a directory that everybody can write: unless that user is root, the
	// walk must refuse it and name what it found.
	path := fakeRunsc(t, versionLine("release-20261019.0"), scriptBodies{})
	err := trustRunsc(osFS{}, path)
	if os.Geteuid() == 0 {
		return
	}
	if err == nil || !(strings.Contains(err.Error(), "belongs to uid") || strings.Contains(err.Error(), "is writable by")) {
		t.Errorf("a file of an ordinary user was trusted: %v", err)
	}
}

func TestInspectReadsTheRelease(t *testing.T) {
	min := release{20261012, 0}
	for name, tc := range map[string]struct {
		version string
		body    string
		want    string // empty: usable
	}{
		"the minimum":         {versionLine("release-20261012.0"), "", ""},
		"a later release":     {versionLine("release-20270105.2"), "", ""},
		"a release below":     {versionLine("release-20261011.9"), "", "older than release-20261012.0"},
		"a development build": {"echo 'runsc version HEAD-1a2b3c'", "", "not a release"},
		"garbage":             {"echo 'hello'", "", "not a runsc version line"},
		"nothing":             {"true", "", "not a runsc version line"},
		"a failure":           {"echo broken >&2; exit 3", "", "failed"},
	} {
		path := fakeRunsc(t, tc.version, scriptBodies{})
		rt, err := inspect(context.Background(), trustedFS{regular: map[string]bool{path: true}}, runHelper, path, min)
		if tc.want == "" {
			if err != nil || !rt.Usable() || rt.Path != path || rt.Release == "" {
				t.Errorf("%s: %v %+v", name, err, rt)
			}
			continue
		}
		if err == nil || rt.Usable() || !strings.Contains(rt.Problem, tc.want) || rt.Fix == "" {
			t.Errorf("%s: %v %+v, want a problem that says %q and a remedy", name, err, rt, tc.want)
		}
	}
}

func TestInspectGivesUpOnARunscThatDoesNotAnswer(t *testing.T) {
	path := fakeRunsc(t, "sleep 30", scriptBodies{})
	quick := func(ctx context.Context, _ time.Duration, p string, args ...string) ([]byte, error) {
		return runHelper(ctx, 200*time.Millisecond, p, args...)
	}
	started := time.Now()
	rt, err := inspect(context.Background(), trustedFS{regular: map[string]bool{path: true}}, quick, path, release{20261012, 0})
	if err == nil || rt.Usable() || !strings.Contains(rt.Problem, "did not end within") {
		t.Fatalf("%v %+v", err, rt)
	}
	if time.Since(started) > 5*time.Second {
		t.Errorf("the version took %v to give up", time.Since(started))
	}
}

func TestInspectRefusesAnUntrustedFile(t *testing.T) {
	_, err := inspect(context.Background(), trustedFS{meta: map[string]fileMeta{"/usr/local/bin/runsc": {Mode: 0o755, UID: 1000}}, regular: map[string]bool{"/usr/local/bin/runsc": true}}, runHelper, "/usr/local/bin/runsc", release{20261012, 0})
	if err == nil || !strings.Contains(err.Error(), "cannot be trusted") {
		t.Errorf("%v", err)
	}
	if _, err := inspect(context.Background(), osFS{}, runHelper, "/nonexistent/runsc", release{20261012, 0}); err == nil || !strings.Contains(err.Error(), "is not installed") {
		t.Errorf("%v", err)
	}
}

func TestAHelperHasItsOwnProcessGroupAndAFixedEnvironment(t *testing.T) {
	path := fakeRunsc(t, `echo "$$ $(cut -d' ' -f5 /proc/$$/stat) $SANDMETER_SECRET"`, scriptBodies{})
	t.Setenv("SANDMETER_SECRET", "leaked")
	out, err := runHelper(context.Background(), 5*time.Second, path, "--version")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(out))
	if len(f) != 2 || f[0] != f[1] {
		t.Errorf("output %q: want the helper to lead its own group, and no secret from the environment", out)
	}
}
