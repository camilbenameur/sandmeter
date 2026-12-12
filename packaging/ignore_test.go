package packaging

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The test files of this package hold the files a release is made of to
// what the documents and the scripts assume about them, one file per
// subject. None of the tests needs a privilege, and none builds a release:
// that is packaging/ci/snapshot.sh, which a job runs on every push. This
// file holds the helpers they share and the test of the ignore file.

// root is the repository root, seen from this package.
const root = ".."

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// result is what a command left behind.
type result struct {
	code   int
	stdout string
	stderr string
}

// run starts a command in dir with exactly the given environment and
// reports how it ended. A command that cannot be started fails the test.
func run(t *testing.T, dir string, env []string, name string, args ...string) result {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	r := result{stdout: stdout.String(), stderr: stderr.String()}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		r.code = exit.ExitCode()
	default:
		t.Fatalf("%s %v: %v", name, args, err)
	}
	return r
}

// TestIgnoreFileCoversWhatAQuickStartWrites: a build in the repository
// root and the reports a first run writes there must not show up as files
// to commit, and the directory of published results must.
func TestIgnoreFileCoversWhatAQuickStartWrites(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	if r := run(t, root, os.Environ(), git, "rev-parse", "--git-dir"); r.code != 0 {
		t.Skip("this copy of the source is not a git checkout")
	}
	ignored := func(path string) bool {
		// --no-index judges the path by the ignore rules alone, whether or
		// not a file of that name is tracked.
		r := run(t, root, os.Environ(), git, "check-ignore", "--quiet", "--no-index", path)
		if r.code > 1 {
			t.Fatalf("git check-ignore %s: status %d: %s", path, r.code, r.stderr)
		}
		return r.code == 0
	}
	for _, path := range []string{
		"sandmeter", "sandmeterd", "sandmeter-probe", "sandmeter-lab",
		"bin/sandmeter", "dist/checksums.txt", "out/report.json",
		"receipt.test", "internal/engine/engine.test", "coverage.out", "coverage.html",
		"escape.json", "escape-native.json", "bench.json", "bench-gvisor.json",
		"eval.json", "eval-native.json", "eval.jsonl",
	} {
		if !ignored(path) {
			t.Errorf("%s is not ignored: after a quick start, \"git add .\" would stage it", path)
		}
	}
	for _, path := range []string{
		// The commands live in directories named like their binaries.
		"cmd/sandmeter/main.go", "cmd/sandmeterd/main.go", "cmd/sandmeter-probe/main.go", "cmd/sandmeter-lab/main.go",
		"skill/sandmeter/SKILL.md",
		// A result that is not committed backs no claim.
		"docs/results/escape.json", "docs/results/bench.json", "docs/results/eval.json",
		"docs/eval-native.json", "internal/escape/expected.json",
		"THIRD_PARTY_NOTICES", "packaging/ci/expected-files.txt",
	} {
		if ignored(path) {
			t.Errorf("%s is ignored and must not be", path)
		}
	}
	// No rule for one tool's private directory: that belongs in a
	// developer's own exclude file.
	for _, line := range strings.Split(read(t, ".gitignore"), "\n") {
		if strings.HasPrefix(strings.TrimPrefix(line, "/"), ".") {
			t.Errorf("the ignore file names the dot directory %q", line)
		}
	}
}
