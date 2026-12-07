//go:build integration && linux

package bench

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// runTests is what TestMain runs: under the integration tag, the tests go
// through testhost.Main, so that a runner that said what it must be able to
// run fails when no test got past its prerequisites.
func runTests(m *testing.M) int { return testhost.Main(m) }

// These tests run the baseline as root, the way the benchmark does, and need
// the prerequisites of Require. They run on throwaway CI machines only.

// sandboxIDBase and sandboxIDCount are the host ids that root of the
// baseline child is mapped to, as the sandboxes' own are.
const (
	sandboxIDBase  = 100000
	sandboxIDCount = 65536
)

// staticRoot builds a directory that holds one static program as /bin/sh,
// owned by the ids of the sandbox, and removes it when the test ends. It
// is made outside t.TempDir, whose directories only their owner may search:
// the child runs as an unprivileged id of the host.
func staticRoot(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Fatalf("the go tool is needed to build the helper that stands in for the image's shell: %v", err)
	}
	root, err := os.MkdirTemp("", "bench-static-root-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	for _, dir := range []string{root, filepath.Join(root, "bin")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	build := exec.Command("go", "build", "-o", filepath.Join(root, "bin", "sh"), "./testdata/fakesh")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the helper: %v\n%s", err, out)
	}
	// Owned by the ids of the sandbox, as an extracted image layer is: the
	// child creates /workspace in its root.
	if err := filepath.Walk(root, func(path string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(path, sandboxIDBase, sandboxIDBase)
	}); err != nil {
		t.Fatal(err)
	}
	return root
}

// checkRootProof is what the benchmark's invariant asks of a run as root:
// seen from the host, the child that ran the script was an id of the
// sandbox range, and its uid map was not the identity map.
func checkRootProof(t *testing.T, run BaselineRun) {
	t.Helper()
	if run.Proof.HostUID == 0 || run.Proof.HostGID == 0 {
		t.Errorf("the baseline child was uid %d gid %d on the host: image code ran as root of the host", run.Proof.HostUID, run.Proof.HostGID)
	}
	if run.Proof.HostUID != sandboxIDBase || run.Proof.HostGID != sandboxIDBase {
		t.Errorf("the baseline child was uid %d gid %d on the host, want the sandbox id %d", run.Proof.HostUID, run.Proof.HostGID, sandboxIDBase)
	}
	fields := strings.Fields(run.Proof.UIDMap)
	if len(fields) != 3 || fields[0] != "0" || fields[1] != "100000" || fields[2] != "65536" {
		t.Errorf("uid map %q, want \"0 100000 65536\": root inside mapped to the sandbox range, not the identity map", run.Proof.UIDMap)
	}
	if run.Wall <= 0 {
		t.Errorf("wall time %v", run.Wall)
	}
}

// TestBaselineAsRootNeverRunsImageCodeAsHostRoot runs the baseline from a
// root process on a static root directory: the shell of the image is root
// inside its namespace and an id of the sandbox range on the host.
func TestBaselineAsRootNeverRunsImageCodeAsHostRoot(t *testing.T) {
	testhost.Require(t, testhost.Root)
	root := staticRoot(t)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := &Baseline{Root: root, IDBase: sandboxIDBase, IDCount: sandboxIDCount}
	run, err := b.Run(ctx, "the script")
	if err != nil {
		t.Fatalf("run the baseline as root: %v", err)
	}
	if out := string(run.Output); !strings.Contains(out, "uid=0 gid=0") || !strings.Contains(out, "args=-c|the script") {
		t.Errorf("the shell reports %q, want root inside, handed the script", out)
	}
	checkRootProof(t, run)

	// Without an id base the baseline refuses to map root to root, and runs
	// nothing.
	if _, err := (&Baseline{Root: root}).Run(ctx, "the script"); err == nil || !strings.Contains(err.Error(), "refusing to map root of the child to root of the host") {
		t.Errorf("a baseline with no id base: %v", err)
	}
}

// TestBaselineMountsItsRootFromLayersAsRoot is the real path of the
// benchmark: an overlay of the image's layers mounted inside the child's user
// namespace, with a writable layer made on the host.
func TestBaselineMountsItsRootFromLayersAsRoot(t *testing.T) {
	testhost.Require(t, testhost.Root, testhost.Overlay)
	layer := staticRoot(t)
	scratch, err := os.MkdirTemp("", "bench-scratch-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(scratch) })
	b, err := NewBaseline([]string{layer}, sandboxIDBase, sandboxIDCount, scratch, 1<<20)
	if err != nil {
		t.Fatalf("prepare the baseline: %v", err)
	}
	defer func() {
		if err := b.Close(); err != nil {
			t.Errorf("close the baseline: %v", err)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	run, err := b.Run(ctx, "the script")
	if err != nil {
		t.Fatalf("run the baseline from layers as root: %v", err)
	}
	if out := string(run.Output); !strings.Contains(out, "uid=0 gid=0") || !strings.Contains(out, "workspace=true") {
		t.Errorf("the shell reports %q, want root inside a root that has /workspace", out)
	}
	checkRootProof(t, run)
}
