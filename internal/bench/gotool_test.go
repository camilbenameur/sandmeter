package bench

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// goTool finds the go command that builds the helper standing in for the
// image's shell. The root tests run under sudo, which may replace PATH with
// its own secure_path and so hide the go of the runner. The go command that
// built the test binary is the next place to look: its tree is named by the
// GOROOT variable when it is set, and by the binary itself otherwise (the
// tests run on the machine that built them, a minute later).
func goTool() (string, error) {
	if path, err := exec.LookPath("go"); err == nil {
		return path, nil
	}
	roots := []string{os.Getenv("GOROOT")}
	roots = append(roots, runtime.GOROOT()) //nolint:staticcheck // the test binary runs where it was built, which is the case the deprecation note excludes
	for _, root := range roots {
		if root == "" {
			continue
		}
		path := filepath.Join(root, "bin", "go")
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path, nil
		}
	}
	return "", errors.New("no go command on PATH, in $GOROOT or in the tree that built this test")
}

func TestGoToolIsFoundWithoutPATH(t *testing.T) {
	_, haveGo := exec.LookPath("go")
	t.Setenv("PATH", t.TempDir())
	path, err := goTool()
	if err != nil {
		if haveGo != nil {
			t.Skipf("no go tree on this machine: %v", err)
		}
		t.Fatal(err)
	}
	if !filepath.IsAbs(path) {
		t.Fatalf("%q: want the path of the tool, not a name to look up on a PATH that sudo may have replaced", path)
	}
}
