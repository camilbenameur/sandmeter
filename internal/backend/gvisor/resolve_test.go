//go:build linux

package gvisor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// rootTree makes a small root: /bin/ls, /usr/bin/env, a link /bin/sh to
// /usr/bin/env through an absolute link, a link that tries to leave the root,
// a file that is not executable and a directory named like a command.
func rootTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"bin", "usr/bin", "work", "etc", "sbin/dir"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(rel string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(root, rel), []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("bin/ls", 0o755)
	write("usr/bin/env", 0o755)
	write("bin/plain", 0o644)
	write("work/run.sh", 0o755)
	write("etc/passwd", 0o644)
	for link, target := range map[string]string{
		"bin/sh":    "/usr/bin/env",
		"bin/out":   "../../../../../../etc/hostname",
		"bin/loop":  "loop",
		"bin/gone":  "/nowhere",
		"bin/dirln": "/sbin",
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestResolveCommand(t *testing.T) {
	root := rootTree(t)
	path := []string{"PATH=/usr/local/bin:/bin:/usr/bin"}
	for name, tc := range map[string]struct {
		argv0, workdir string
		env            []string
		code           int // 0: found
		in             string
	}{
		"a program on the path":               {"ls", "/", path, 0, ""},
		"the last entry of the path":          {"env", "/", path, 0, ""},
		"through an absolute link":            {"sh", "/", path, 0, ""},
		"an absolute name":                    {"/bin/ls", "/", nil, 0, ""},
		"a name relative to the dir":          {"./run.sh", "/work", nil, 0, ""},
		"a relative name with a slash":        {"bin/ls", "/", nil, 0, ""},
		"the default path":                    {"ls", "/", nil, 0, ""},
		"an empty entry is the dir":           {"run.sh", "/work", []string{"PATH=:/bin"}, 0, ""},
		"missing":                             {"nope", "/", path, sandbox.ExitNotFound, "command not found"},
		"missing by absolute name":            {"/bin/nope", "/", path, sandbox.ExitNotFound, "command not found"},
		"a dangling link":                     {"gone", "/", path, sandbox.ExitNotFound, "command not found"},
		"a link that loops":                   {"loop", "/", path, sandbox.ExitNotFound, "command not found"},
		"not executable":                      {"plain", "/", path, sandbox.ExitNotExecutable, "not executable"},
		"a directory":                         {"/sbin/dir", "/", path, sandbox.ExitNotExecutable, "directory"},
		"the working directory is gone":       {"ls", "/missing", path, sandbox.ExitNotFound, "working directory"},
		"the working directory is a file":     {"ls", "/etc/passwd", path, sandbox.ExitNotExecutable, "not a directory"},
		"the working directory behind a link": {"ls", "/bin/dirln", path, 0, ""},
		"a path that leaves the root":         {"/bin/out", "/", path, sandbox.ExitNotFound, "command not found"},
		"a name that climbs":                  {"../../../../etc/passwd", "/work", path, sandbox.ExitNotExecutable, "not executable"},
	} {
		fail, err := resolveCommand(root, tc.argv0, tc.workdir, tc.env)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		switch {
		case tc.code == 0 && fail != nil:
			t.Errorf("%s: %+v, want it found", name, *fail)
		case tc.code != 0 && (fail == nil || fail.Code != tc.code || !strings.Contains(fail.Msg, tc.in)):
			t.Errorf("%s: %+v, want %d mentioning %q", name, fail, tc.code, tc.in)
		}
	}
}

// A link in the tree that points at the host's files is read as pointing at
// the root's: the host's file is never looked at.
func TestResolveNeverLeavesTheRoot(t *testing.T) {
	root := t.TempDir()
	host := t.TempDir()
	if err := os.WriteFile(filepath.Join(host, "tool"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(host, "tool"), filepath.Join(root, "bin", "tool")); err != nil {
		t.Fatal(err)
	}
	fail, err := resolveCommand(root, "tool", "/", []string{"PATH=/bin"})
	if err != nil || fail == nil || fail.Code != sandbox.ExitNotFound {
		t.Errorf("a link to a host file: %+v, %v, want the command not found", fail, err)
	}
}

func TestResolveSearchPath(t *testing.T) {
	if got := searchPath([]string{"A=1", "PATH=/x", "PATH=/y"}); got != "/y" {
		t.Errorf("last wins: %q", got)
	}
	if got := searchPath([]string{"A=1"}); got != defaultPath {
		t.Errorf("default: %q", got)
	}
	if got := searchPath([]string{"PATH="}); got != "" {
		t.Errorf("an empty PATH is empty: %q", got)
	}
}

func TestResolveNeedsARoot(t *testing.T) {
	if _, err := resolveCommand(filepath.Join(t.TempDir(), "missing"), "ls", "/", nil); err == nil {
		t.Error("no error for a root that is not there")
	}
}
