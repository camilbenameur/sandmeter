package workspace

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// goTool returns the go command, or ends the test: where nothing says the
// run is a continuous-integration run a missing tool is a skip, and where it
// does it is a failure, so that the check cannot go quiet.
func goTool(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("go")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("the go command is not on the path in a CI run: %v", err)
		}
		t.Skipf("the go command is not on the path: %v", err)
	}
	return path
}

// moduleRoot returns the directory of go.mod above the test's directory.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the test directory")
		}
		dir = parent
	}
}

// TestImportGraph keeps the package light: the client side runs inside the
// unprivileged binary, and nothing of the engine, a backend, the server, the
// image store, the layers, cgroups or the registry client may come in with
// it.
func TestImportGraph(t *testing.T) {
	goBin := goTool(t)
	out, err := exec.Command(goBin, "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, out)
	}
	forbidden := []string{
		"/internal/engine",
		"/internal/backend",
		"/internal/serve",
		"/internal/image",
		"/internal/layers",
		"/internal/cgroup",
		"github.com/google/go-containerregistry",
	}
	for _, pkg := range strings.Fields(string(out)) {
		for _, f := range forbidden {
			if strings.Contains(pkg, f) {
				t.Errorf("internal/workspace depends on %s", pkg)
			}
		}
	}
}

// TestClientFilesBuildWithoutTheRootFiles copies the files of the client side
// (every file that is not a test and not named *_root.go) into a package of
// their own and builds it. A client file that starts to use something the root
// side defines would break the unprivileged binary, which does not carry the
// root side; this is where it shows.
func TestClientFilesBuildWithoutTheRootFiles(t *testing.T) {
	goBin := goTool(t)
	root := moduleRoot(t)
	// A directory that starts with an underscore is left out of ./..., so
	// nothing else that walks the module meets the copy.
	copyDir, err := os.MkdirTemp(root, "_clientcheck-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(copyDir) })
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	copied := 0
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || strings.HasSuffix(name, "_root.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(copyDir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
		copied++
	}
	if copied < 5 {
		t.Fatalf("only %d client files were found", copied)
	}
	cmd := exec.Command(goBin, "build", "./"+filepath.Base(copyDir))
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the client files do not build without the root files: %v\n%s", err, out)
	}
}
