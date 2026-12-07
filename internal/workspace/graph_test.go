package workspace

import (
	"os/exec"
	"strings"
	"testing"
)

// TestImportGraph keeps the package light: the client side runs inside the
// unprivileged binary, and nothing of the engine, a backend, the server, the
// image store, the layers, cgroups or the registry client may come in with
// it.
func TestImportGraph(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Skipf("go list is not available here: %v\n%s", err, out)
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
