package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestReleaseReady: the three things that stop a release, each alone.
func TestReleaseReady(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	// A repository of its own, laid out like this one where the script
	// looks: the script must not judge the tree the tests run in.
	repo := t.TempDir()
	for _, dir := range []string{"packaging/ci", "scripts/ci"} {
		if err := os.MkdirAll(filepath.Join(repo, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"ci/release-ready.sh", "release-notes.sh"} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "packaging", name), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.org", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.org")
	git := func(args ...string) {
		t.Helper()
		if r := run(t, repo, env, "git", args...); r.code != 0 {
			t.Fatalf("git %v: %s", args, r.stderr)
		}
	}
	commit := func(pending, changelog string) {
		t.Helper()
		pendingFile := filepath.Join(repo, "scripts/ci/pending.txt")
		if pending == "absent" {
			os.Remove(pendingFile)
		} else {
			write(t, pendingFile, pending)
		}
		write(t, filepath.Join(repo, "CHANGELOG.md"), changelog)
		git("add", "--all")
		git("commit", "--quiet", "--allow-empty", "--message", "state")
	}
	ready := func(args ...string) result {
		return run(t, repo, env, filepath.Join(repo, "packaging/ci/release-ready.sh"), args...)
	}
	git("init", "--quiet")
	const notes = "# Changelog\n\n## [Unreleased]\n\n- Next.\n\n## [0.1.0] - 2026-12-01\n\n- First.\n"
	const none = "# Every gate is enforced.\n\n"

	commit(none, notes)
	if r := ready("v0.1.0"); r.code != 0 {
		t.Fatalf("a clean tree with notes and no pending gate: status %d\n%s", r.code, r.stderr)
	}
	// A version without notes.
	if r := ready("v0.2.0"); r.code != 1 || !strings.Contains(r.stderr, "no notes for v0.2.0") {
		t.Errorf("no notes: status %d\n%s", r.code, r.stderr)
	}
	// Not a version.
	for _, version := range []string{"Unreleased", "main", "0.1.0"} {
		if r := ready(version); r.code != 1 {
			t.Errorf("%q was accepted as a version to release", version)
		}
	}
	// A tag is a version when the signer check of verify-release.sh would
	// accept the workflow run it starts: one more or one fewer tag than
	// that and a release would be built, signed and drafted, then fail
	// the check of its own signature.
	pattern, _ := signerPattern(t)
	signer := regexp.MustCompile(pattern)
	for _, tag := range []string{
		"v0.1.0", "v0.2.0-rc.1", "v1.12.3", "v10.20.30-beta-2",
		"v1.2.3+x", "v0.1.0+build1", "v1.2.3.4", "v1x.2y.3z", "v1.2", "v1", "v1.2.3-", "v1.2.3-rc_1", "v1.2.3 ", "vv1.2.3", "V1.2.3",
	} {
		accepted := signer.MatchString("https://github.com/camilbenameur/sandmeter/.github/workflows/release.yml@refs/tags/" + tag)
		r := ready(tag)
		refused := strings.Contains(r.stderr, "is not a version tag")
		if refused == accepted {
			t.Errorf("tag %q: the signer check accepts it = %v, release-ready.sh refuses it as a version = %v\n%s", tag, accepted, refused, r.stderr)
		}
	}
	// A dry run reports and does not fail, and may look at the next notes.
	if r := ready("--report", "v0.2.0"); r.code != 0 || !strings.Contains(r.stderr, "no notes for v0.2.0") {
		t.Errorf("--report: status %d\n%s", r.code, r.stderr)
	}
	if r := ready("--report", "Unreleased"); r.code != 0 || strings.Contains(r.stdout, "finding") {
		t.Errorf("--report Unreleased on a ready tree: status %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	// A file that is not committed.
	write(t, filepath.Join(repo, "stray"), "x\n")
	if r := ready("v0.1.0"); r.code != 1 || !strings.Contains(r.stderr, "not clean") || !strings.Contains(r.stderr, "stray") {
		t.Errorf("a dirty tree: status %d\n%s", r.code, r.stderr)
	}
	os.Remove(filepath.Join(repo, "stray"))
	// A gate that is still only reported.
	commit("# what must exist first\nquickstart\n  e2e  \n", notes)
	if r := ready("v0.1.0"); r.code != 1 || !strings.Contains(r.stderr, "2 gate(s)") || !strings.Contains(r.stderr, "quickstart") {
		t.Errorf("pending gates: status %d\n%s", r.code, r.stderr)
	}
	// No list at all: nothing says that the gates are enforced.
	commit("absent", notes)
	if r := ready("v0.1.0"); r.code != 1 || !strings.Contains(r.stderr, "pending.txt is missing") {
		t.Errorf("no pending list: status %d\n%s", r.code, r.stderr)
	}
}

// TestReleaseWorkflow holds the workflow that signs a release to the rules
// that make its signature worth something.
func TestReleaseWorkflow(t *testing.T) {
	text := read(t, ".github/workflows/release.yml")
	var code []string // the file without its comments
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, " #"); i >= 0 && !strings.Contains(line, "uses:") {
			line = line[:i]
		}
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			code = append(code, line)
		}
	}
	body := strings.Join(code, "\n")

	// Invariant: every action is pinned to a commit, with its version
	// beside it. A tag can be moved to other code; a commit cannot.
	pinned := regexp.MustCompile(`^\s*uses: [A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$`)
	uses := 0
	for _, line := range code {
		if strings.Contains(line, "uses:") {
			uses++
			if !pinned.MatchString(line) {
				t.Errorf("not pinned to a commit with its version: %q", strings.TrimSpace(line))
			}
		}
	}
	if uses < 6 {
		t.Errorf("found %d actions, want the six the release needs", uses)
	}
	// The tools the release is made with are inputs of the release.
	for _, version := range []string{"version: v2.", "cosign-release: v3.", "syft-version: v1."} {
		if !strings.Contains(body, version) {
			t.Errorf("the workflow does not fix %q", version)
		}
	}
	if strings.Contains(body, "latest") || strings.Contains(body, "~>") {
		t.Error("the workflow asks for a moving version of a tool")
	}

	// Invariant: the job that holds the signing identity runs no test and
	// no privileged command, and there is no other job.
	for _, banned := range []string{"sudo", "go test", "roottest", "escape", "ubuntu-latest", "self-hosted", "pull_request", "cache: true"} {
		if strings.Contains(body, banned) {
			t.Errorf("the release workflow contains %q", banned)
		}
	}
	if got := strings.Count(body, "runs-on:"); got != 1 {
		t.Errorf("%d jobs, want one", got)
	}
	if !strings.Contains(body, "runs-on: ubuntu-24.04\n") {
		t.Error("the job does not run on the stated runner image")
	}
	// Nothing is granted to the workflow as a whole, and the job gets the
	// three permissions a signed release needs.
	if !strings.Contains(body, "\npermissions: {}\n") {
		t.Error("the workflow grants permissions at the top level")
	}
	var granted []string
	for _, m := range regexp.MustCompile(`(?m)^      ([a-z-]+): (read|write)\s*$`).FindAllStringSubmatch(body, -1) {
		granted = append(granted, m[1]+":"+m[2])
	}
	sort.Strings(granted)
	if got, want := strings.Join(granted, " "), "attestations:write contents:write id-token:write"; got != want {
		t.Errorf("job permissions %q, want %q", got, want)
	}
	// It starts on a version tag, or by hand as a dry run.
	if !strings.Contains(body, "    tags:\n      - \"v*\"\n") || !strings.Contains(body, "  workflow_dispatch:\n") || strings.Contains(body, "branches:") {
		t.Error("the workflow must start on v* tags and by hand, and on nothing else")
	}
	// Every step belongs to one of the two modes, except the set-up.
	for _, step := range []string{
		`packaging/ci/release-ready.sh "$GITHUB_REF_NAME"`,
		`packaging/release-notes.sh "$GITHUB_REF_NAME"`,
		"args: release --clean --release-notes ",
		"subject-checksums: dist/checksums.txt",
		"packaging/verify/verify-release.sh dist",
		"packaging/ci/release-ready.sh --report Unreleased",
		"packaging/ci/snapshot.sh",
	} {
		if !strings.Contains(body, step) {
			t.Errorf("the workflow lacks the step %q", step)
		}
	}
	// A dry run signs and publishes nothing: the steps that do are for
	// tags only.
	steps := strings.Split(body, "\n      - name: ")
	for _, step := range steps[1:] {
		signs := strings.Contains(step, "args: release --clean") || strings.Contains(step, "actions/attest@")
		if signs && !strings.Contains(step, "if: github.event_name == 'push'") {
			t.Errorf("a step that signs or publishes is not limited to tags:\n%s", step)
		}
	}
	// The checkout leaves no credential behind for the steps that follow.
	if !strings.Contains(body, "persist-credentials: false") || !strings.Contains(body, "fetch-depth: 0") {
		t.Error("the checkout must take the whole history and keep no credential")
	}
}
