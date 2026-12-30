package packaging

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// TestReleaseReady: the things that stop a release, each alone.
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
	const released = "\n## [0.1.0] - 2026-12-01\n\n- First.\n"
	const notes = "# Changelog\n\n## [Unreleased]\n\n### Added\n\n- Nothing yet.\n" + released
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
	// that and a release would be built, signed and attested, then fail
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
	// Entries that wait under [Unreleased] are in this commit and in no
	// notes: the section of the version was written before them.
	commit(none, strings.Replace(notes, "- Nothing yet.\n", "- Nothing yet.\n\n### Changed\n\n- Next.\n", 1))
	if r := ready("v0.1.0"); r.code != 1 || !strings.Contains(r.stderr, "[Unreleased]") || !strings.Contains(r.stderr, "  - Next.\n") {
		t.Errorf("entries under Unreleased: status %d\n%s", r.code, r.stderr)
	}
	if r := ready("--report", "Unreleased"); r.code != 0 || strings.Contains(r.stdout, "finding") {
		t.Errorf("--report Unreleased with entries: status %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	// A changelog without that section has nothing waiting in it.
	commit(none, "# Changelog\n"+released)
	if r := ready("v0.1.0"); r.code != 0 {
		t.Errorf("no Unreleased section: status %d\n%s", r.code, r.stderr)
	}
	commit(none, notes)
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

// TestCIPassed: a commit is released only when the newest run of the
// continuous integration on it, as a commit of main, ended and succeeded.
// Everything else is a refusal, the answer nobody can read included.
func TestCIPassed(t *testing.T) {
	passed := script(t, "ci/ci-passed.sh")
	const commit = "1111111111111111111111111111111111111111"
	const other = "2222222222222222222222222222222222222222"
	runOf := func(number int, sha, branch, event, status, conclusion string) string {
		if conclusion != "null" {
			conclusion = `"` + conclusion + `"`
		}
		return fmt.Sprintf(`{"run_number": %d, "head_sha": %q, "head_branch": %q, "event": %q, "status": %q, "conclusion": %s, "html_url": "https://example.org/run/%d"}`,
			number, sha, branch, event, status, conclusion, number)
	}
	answer := func(runs ...string) string {
		return fmt.Sprintf(`{"total_count": %d, "workflow_runs": [%s]}`, len(runs), strings.Join(runs, ", "))
	}
	green := runOf(7, commit, "main", "push", "completed", "success")
	for _, c := range []struct {
		name   string
		answer string
		gh     string // what the stand-in does after it printed the answer
		code   int
		want   string // in the output
	}{
		{name: "one green push", answer: answer(green), code: 0, want: "https://example.org/run/7"},
		{name: "a green daily run", answer: answer(runOf(8, commit, "main", "schedule", "completed", "success")), code: 0},
		{name: "a green run started by hand", answer: answer(runOf(8, commit, "main", "workflow_dispatch", "completed", "success")), code: 0},
		// The order of the answer does not decide, the number of the run does.
		{name: "green after red", answer: answer(green, runOf(6, commit, "main", "push", "completed", "failure")), code: 0},
		{name: "red after green", answer: answer(green, runOf(9, commit, "main", "schedule", "completed", "failure")), code: 1, want: "https://example.org/run/9"},
		{name: "in progress after green", answer: answer(runOf(9, commit, "main", "schedule", "in_progress", "null"), green), code: 1, want: "in_progress"},
		{name: "cancelled", answer: answer(runOf(7, commit, "main", "push", "completed", "cancelled")), code: 1, want: "cancelled"},
		{name: "no run", answer: answer(), code: 1, want: "no run"},
		// A pull request run tests the merge of the branch, not this commit,
		// and a fork can name its branch "main".
		{name: "only a pull request", answer: answer(runOf(7, commit, "main", "pull_request", "completed", "success")), code: 1, want: "no run"},
		{name: "only another branch", answer: answer(runOf(7, commit, "next/x", "push", "completed", "success")), code: 1, want: "no run"},
		{name: "only another commit", answer: answer(runOf(7, other, "main", "push", "completed", "success")), code: 1, want: "no run"},
		{name: "the query fails", answer: answer(green), gh: "exit 1", code: 1, want: "cannot ask"},
		{name: "not JSON", answer: "<html>", code: 1, want: "cannot read"},
		{name: "an error object", answer: `{"message": "Not Found"}`, code: 1, want: "cannot read"},
		{name: "an empty answer", answer: "", code: 1, want: "no run"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tools := toolbox(t, "bash", "jq", "cat")
			dir := t.TempDir()
			write(t, filepath.Join(dir, "answer"), c.answer)
			stub(t, tools, "gh", `printf '%s\n' "$*" > "`+dir+`/args"; cat "`+dir+`/answer"; `+c.gh)
			env := []string{"PATH=" + tools, "GITHUB_REPOSITORY=someone/project"}
			r := run(t, ".", env, passed, commit)
			if r.code != c.code || !strings.Contains(r.stdout+r.stderr, c.want) {
				t.Errorf("status %d, want %d and %q\n%s%s", r.code, c.code, c.want, r.stdout, r.stderr)
			}
			args, _ := os.ReadFile(filepath.Join(dir, "args"))
			for _, want := range []string{"repos/someone/project/actions/workflows/ci.yml/runs?", "head_sha=" + commit, "branch=main"} {
				if !strings.Contains(string(args), want) {
					t.Errorf("the query %q lacks %q", args, want)
				}
			}
			// The release job refuses on a tag that exists and is never
			// moved: the advice is what can still be done with it.
			if c.want == "no run" {
				said := r.stderr
				if !strings.Contains(said, "head of main") || !strings.Contains(said, "release the next version") || strings.Contains(said, "tag a commit") {
					t.Errorf("no run: the advice cannot be followed for a tag that exists\n%s", said)
				}
			}
			// A dry run prints the same finding and goes on.
			if r := run(t, ".", env, passed, "--report", commit); r.code != 0 || !strings.Contains(r.stdout+r.stderr, c.want) {
				t.Errorf("--report: status %d, want 0 and %q\n%s%s", r.code, c.want, r.stdout, r.stderr)
			}
		})
	}
	// Not the full hash of a commit, or no repository to ask about: a
	// mistake of the caller, also in a dry run.
	tools := toolbox(t, "bash", "jq")
	stub(t, tools, "gh", "exit 0")
	for _, args := range [][]string{{}, {""}, {"main"}, {commit[:12]}, {commit, "extra"}, {"--report"}} {
		if r := run(t, ".", []string{"PATH=" + tools, "GITHUB_REPOSITORY=someone/project"}, passed, args...); r.code != 2 || !strings.Contains(r.stderr, "usage:") {
			t.Errorf("ci-passed.sh %q: status %d, stderr %q; want status 2 and the usage", args, r.code, r.stderr)
		}
	}
	if r := run(t, ".", []string{"PATH=" + tools}, passed, "--report", commit); r.code != 2 || !strings.Contains(r.stderr, "GITHUB_REPOSITORY") {
		t.Errorf("without GITHUB_REPOSITORY: status %d, stderr %q", r.code, r.stderr)
	}
}

// TestDraftRelease: what is published is what the signed checksum file
// lists, that file and its signature, always as a draft; a set that is not
// whole, or a release that exists already, stops it before anything is made.
func TestDraftRelease(t *testing.T) {
	draft := script(t, "ci/draft-release.sh")
	const upload = "sandmeter_0.1.0_linux_amd64.deb sandmeter_0.1.0_linux_amd64.tar.gz sandmeter_0.1.0_linux_amd64.tar.gz.sbom.json checksums.txt checksums.txt.sigstore.json"
	type attempt struct {
		tag      string
		releases string // the tags of the releases GitHub knows
		gh       string // what the stand-in does before it answers
		prepare  func(dist string)
	}
	// try runs the script and returns the arguments of "gh release create",
	// one per line, empty if it was not called.
	try := func(t *testing.T, a attempt) (r result, dist, notes, create string) {
		t.Helper()
		dist, state := t.TempDir(), t.TempDir()
		notes = filepath.Join(state, "notes.md")
		write(t, notes, "- First.\n")
		sum := strings.Repeat("0", 64)
		listed := ""
		for _, name := range strings.Fields(upload)[:3] {
			write(t, filepath.Join(dist, name), "content\n")
			listed += sum + "  " + name + "\n"
		}
		write(t, filepath.Join(dist, "checksums.txt"), listed)
		write(t, filepath.Join(dist, "checksums.txt.sigstore.json"), "{}\n")
		// The build leaves files that are not part of the release.
		write(t, filepath.Join(dist, "metadata.json"), "{}\n")
		if a.prepare != nil {
			a.prepare(dist)
		}
		write(t, filepath.Join(state, "releases"), a.releases)
		tools := toolbox(t, "bash", "awk", "grep", "cat")
		stub(t, tools, "gh", a.gh+`
case "$1 $2" in
"api "*) cat "`+state+`/releases" ;;
"release create") printf '%s\n' "$@" > "`+state+`/create" ;;
*) echo "unexpected: gh $*" >&2; exit 9 ;;
esac`)
		r = run(t, ".", []string{"PATH=" + tools, "GITHUB_REPOSITORY=someone/project"}, draft, a.tag, dist, notes)
		b, _ := os.ReadFile(filepath.Join(state, "create"))
		return r, dist, notes, string(b)
	}

	for _, c := range []struct {
		tag        string
		prerelease bool
	}{{"v0.1.0", false}, {"v0.1.0-alpha.1", true}} {
		r, dist, notes, create := try(t, attempt{tag: c.tag, releases: "v0.0.9\nv0.1.0-alpha.0\n"})
		if r.code != 0 {
			t.Fatalf("%s: status %d\n%s%s", c.tag, r.code, r.stdout, r.stderr)
		}
		want := []string{"release", "create", c.tag, "--repo", "someone/project", "--draft", "--verify-tag", "--title", c.tag, "--notes-file", notes}
		if c.prerelease {
			want = append(want, "--prerelease")
		}
		for _, name := range strings.Fields(upload) {
			want = append(want, dist+"/"+name)
		}
		if got := strings.TrimSpace(create); got != strings.Join(want, "\n") {
			t.Errorf("%s: gh was called with\n%s\nwant\n%s", c.tag, got, strings.Join(want, "\n"))
		}
	}

	remove := func(name string) func(string) {
		return func(dist string) { os.Remove(filepath.Join(dist, name)) }
	}
	for _, c := range []struct {
		name string
		attempt
		want string
	}{
		{"a listed file is missing", attempt{prepare: remove("sandmeter_0.1.0_linux_amd64.deb")}, "sandmeter_0.1.0_linux_amd64.deb"},
		{"no signature", attempt{prepare: remove("checksums.txt.sigstore.json")}, "checksums.txt.sigstore.json"},
		{"no checksum file", attempt{prepare: remove("checksums.txt")}, "checksums.txt"},
		{"a checksum file that lists nothing", attempt{prepare: func(dist string) { write(t, filepath.Join(dist, "checksums.txt"), "") }}, "lists no file"},
		// GitHub keeps two drafts of one tag side by side: a second one
		// must not appear beside what a failed upload left.
		{"a release of this tag", attempt{releases: "v0.2.0\nv0.1.0\n"}, "already has a release"},
		{"GitHub cannot be asked", attempt{gh: `[ "$1" = api ] && exit 1`}, "cannot list"},
	} {
		c.tag = "v0.1.0"
		r, _, _, create := try(t, c.attempt)
		if r.code != 1 || !strings.Contains(r.stderr, c.want) || create != "" {
			t.Errorf("%s: status %d, want 1 and %q and no release\n%s\ngh release create got %q", c.name, r.code, c.want, r.stderr, create)
		}
	}
	// An upload that fails is a failure, and says what may be left behind.
	if r, _, _, _ := try(t, attempt{tag: "v0.1.0", gh: `[ "$1" = release ] && exit 1`}); r.code != 1 || !strings.Contains(r.stderr, "draft") {
		t.Errorf("a failed upload: status %d\n%s", r.code, r.stderr)
	}
	if r := run(t, ".", os.Environ(), draft, "v0.1.0"); r.code != 2 || !strings.Contains(r.stderr, "usage:") {
		t.Errorf("without a directory: status %d, stderr %q", r.code, r.stderr)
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
	for _, version := range []string{"version: v2.", "cosign-release: v3."} {
		if !strings.Contains(body, version) {
			t.Errorf("the workflow does not fix %q", version)
		}
	}
	if strings.Contains(body, "latest") || strings.Contains(body, "~>") {
		t.Error("the workflow asks for a moving version of a tool")
	}

	// syft comes from an archive whose checksum is in this repository. The
	// action of its vendor is pinned to a commit and then runs a script it
	// takes from a tag.
	if !strings.Contains(body, "packaging/ci/install-syft.sh ") || strings.Contains(body, "anchore/") {
		t.Error("syft is not installed by packaging/ci/install-syft.sh")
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
	// three permissions a signed release needs, and the right to read the
	// result of the continuous integration.
	if !strings.Contains(body, "\npermissions: {}\n") {
		t.Error("the workflow grants permissions at the top level")
	}
	var granted []string
	for _, m := range regexp.MustCompile(`(?m)^      ([a-z-]+): (read|write)\s*$`).FindAllStringSubmatch(body, -1) {
		granted = append(granted, m[1]+":"+m[2])
	}
	sort.Strings(granted)
	if got, want := strings.Join(granted, " "), "actions:read attestations:write contents:write id-token:write"; got != want {
		t.Errorf("job permissions %q, want %q", got, want)
	}
	// It starts on a version tag, or by hand as a dry run.
	if !strings.Contains(body, "    tags:\n      - \"v*\"\n") || !strings.Contains(body, "  workflow_dispatch:\n") || strings.Contains(body, "branches:") {
		t.Error("the workflow must start on v* tags and by hand, and on nothing else")
	}
	// Every step belongs to one of the two modes, except the set-up.
	for _, step := range []string{
		`packaging/ci/ci-passed.sh "$GITHUB_SHA"`,
		`packaging/ci/ci-passed.sh --report "$GITHUB_SHA"`,
		`packaging/ci/release-ready.sh "$GITHUB_REF_NAME"`,
		`packaging/release-notes.sh "$GITHUB_REF_NAME"`,
		"args: release --clean --skip=sign,publish\n",
		"cosign sign-blob --yes --bundle dist/checksums.txt.sigstore.json dist/checksums.txt",
		"subject-checksums: dist/checksums.txt",
		"packaging/verify/verify-release.sh dist",
		`packaging/ci/draft-release.sh "$GITHUB_REF_NAME" dist "$RUNNER_TEMP/release-notes.md"`,
		"packaging/ci/release-ready.sh --report Unreleased",
		"packaging/ci/snapshot.sh",
		"packaging/ci/snapshot.sh --check-only dist",
	} {
		if !strings.Contains(body, step) {
			t.Errorf("the workflow lacks the step %q", step)
		}
	}
	// A dry run signs and publishes nothing: the steps that do are for
	// tags only.
	steps := strings.Split(body, "\n      - name: ")
	for _, step := range steps[1:] {
		signs := strings.Contains(step, "args: release --clean") || strings.Contains(step, "actions/attest@") || strings.Contains(step, "snapshot.sh --check-only") ||
			strings.Contains(step, "cosign sign-blob") || strings.Contains(step, "draft-release.sh")
		if signs && !strings.Contains(step, "if: github.event_name == 'push'") {
			t.Errorf("a step that signs or publishes is not limited to tags:\n%s", step)
		}
		// The other way round, a tag is never let through by the mode that
		// only reports.
		if strings.Contains(step, "--report") && !strings.Contains(step, "if: github.event_name == 'workflow_dispatch'") {
			t.Errorf("a step that reports without refusing is not limited to the dry run:\n%s", step)
		}
	}
	// Invariant: what can refuse a release runs on every tag, and its
	// refusal stops the job. A step that is skipped, or whose failure is
	// let through, holds nothing back. Each gate is named by its whole line,
	// so that nothing can be added to the command.
	if strings.Contains(body, "continue-on-error") {
		t.Error("a step of the release workflow may fail and let the job go on")
	}
	for _, gate := range []string{
		`          if ! git merge-base --is-ancestor "$GITHUB_SHA" origin/main; then`,
		`        run: packaging/ci/ci-passed.sh "$GITHUB_SHA"`,
		`        run: packaging/ci/release-ready.sh "$GITHUB_REF_NAME"`,
		`        run: packaging/ci/snapshot.sh --check-only dist`,
		`        run: packaging/verify/verify-release.sh dist`,
	} {
		found := 0
		for _, step := range steps[1:] {
			lines := strings.Split(step, "\n")
			if !slices.Contains(lines, gate) {
				continue
			}
			found++
			if !slices.Contains(lines, "        if: github.event_name == 'push'") {
				t.Errorf("a step that refuses a release does not run on every tag:\n%s", step)
			}
		}
		if found != 1 {
			t.Errorf("%d steps have the line %q, want one", found, gate)
		}
	}
	// Invariant: nothing is signed before it was checked, and nothing
	// leaves the machine before a user's own commands accepted it. The
	// assertions of the snapshot build run on the release build, and the
	// draft is the last thing that is made.
	order := []string{
		"args: release --clean",
		"packaging/ci/snapshot.sh --check-only dist",
		"cosign sign-blob ",
		"actions/attest@",
		"packaging/verify/verify-release.sh dist",
		"packaging/ci/draft-release.sh ",
	}
	for i, step := range order {
		if got := strings.Count(body, step); got != 1 {
			t.Errorf("%q is in the workflow %d times, want once", step, got)
		}
		if i > 0 && strings.Index(body, step) < strings.Index(body, order[i-1]) {
			t.Errorf("%q must come after %q", step, order[i-1])
		}
	}
	// The build needs no token: only the steps that ask GitHub get one.
	if strings.Contains(body, "GITHUB_TOKEN") {
		t.Error("the workflow hands GITHUB_TOKEN to a step: the build publishes nothing and needs none")
	}
	// A release is made from a commit that is on main, and a person
	// approves the run: both before anything is built.
	build := strings.Index(body, order[0])
	onMain := strings.Index(body, `merge-base --is-ancestor "$GITHUB_SHA" origin/main`)
	if onMain < 0 || onMain > build {
		t.Errorf("no check that the tagged commit is on main before the build (found at %d, build at %d)", onMain, build)
	}
	// The continuous integration passed on that commit: asked right after,
	// before any tool of the release is installed.
	green := strings.Index(body, `packaging/ci/ci-passed.sh "$GITHUB_SHA"`)
	if first := strings.Index(body, "actions/setup-go@"); green < onMain || green > first {
		t.Errorf("the result of the continuous integration is asked for at %d, want it after the check of main (%d) and before the first tool (%d)", green, onMain, first)
	}
	if !strings.Contains(body, "\n    environment: release\n") {
		t.Error("the job does not run in the protected environment \"release\"")
	}
	// The workflow says what it cannot guarantee by itself.
	if !strings.Contains(text, "tag ruleset") {
		t.Error("the workflow does not say that who may tag is decided by a repository ruleset")
	}
	// The checkout leaves no credential behind for the steps that follow.
	if !strings.Contains(body, "persist-credentials: false") || !strings.Contains(body, "fetch-depth: 0") {
		t.Error("the checkout must take the whole history and keep no credential")
	}
}

// TestSnapshotCheckOnly: the mode the release workflow uses to check what
// it built reads an existing directory and builds nothing, so it needs no
// release tool, and it refuses what it cannot check.
func TestSnapshotCheckOnly(t *testing.T) {
	snapshot := script(t, "ci/snapshot.sh")
	// A PATH with the tools the checks use and no goreleaser: a build
	// would stop at once for want of it, a check must not.
	tools := toolbox(t, "bash", "go", "dpkg-deb", "tar", "readelf", "sha256sum", "dirname", "sed", "mktemp", "rm")

	for _, args := range [][]string{{"--check-only"}, {"--check-only", filepath.Join(t.TempDir(), "absent")}, {"--check-only", t.TempDir(), "extra"}, {"build"}} {
		if r := run(t, ".", []string{"PATH=" + tools}, snapshot, args...); r.code != 2 || !strings.Contains(r.stderr, "usage:") {
			t.Errorf("snapshot.sh %v: status %d, stderr %q; want status 2 and the usage", args, r.code, r.stderr)
		}
	}
	// An empty directory is not a release: the check says so and does not
	// look for goreleaser or build anything.
	empty := t.TempDir()
	r := run(t, ".", []string{"PATH=" + tools}, snapshot, "--check-only", empty)
	if r.code != 1 || !strings.Contains(r.stderr, "cannot read the version from "+empty) || strings.Contains(r.stderr, "goreleaser") {
		t.Errorf("an empty directory: status %d, stderr %q", r.code, r.stderr)
	}
	// A build, by contrast, needs goreleaser and says so.
	if r := run(t, ".", []string{"PATH=" + tools}, snapshot); r.code != 1 || !strings.Contains(r.stderr, "goreleaser is not on PATH") {
		t.Errorf("a build without goreleaser: status %d, stderr %q", r.code, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(empty, "metadata.json")); err == nil {
		t.Error("the check wrote into the directory it was given")
	}

	// One SBOM per archive, each in the checksum file, so that the signature
	// covers it. The directories below hold no binary, so the script always
	// fails in the end: what counts is what it says about the SBOMs.
	tools = toolbox(t, "bash", "go", "dpkg-deb", "tar", "readelf", "sha256sum", "dirname", "sed", "mktemp", "rm", "grep", "find", "sort")
	const lab = "sandmeter-lab_0.1.0_linux_arm64.tar.gz.sbom.json"
	for _, c := range []struct {
		name    string
		prepare func(t *testing.T, dist string)
		want    string // "" when nothing is wrong with the SBOMs
	}{
		{"every archive has one", func(*testing.T, string) {}, ""},
		{"one is missing", func(t *testing.T, dist string) { os.Remove(filepath.Join(dist, lab)) }, lab + " is missing or empty"},
		{"one is empty", func(t *testing.T, dist string) { write(t, filepath.Join(dist, lab), "") }, lab + " is missing or empty"},
		{"one is something else", func(t *testing.T, dist string) { write(t, filepath.Join(dist, lab), "{}\n") }, lab + " is not an SPDX document"},
		{"one is not in the checksum file", func(t *testing.T, dist string) {
			b, err := os.ReadFile(filepath.Join(dist, "checksums.txt"))
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(dist, "checksums.txt"), strings.Replace(string(b), lab, "other", 1))
		}, "does not list " + lab},
	} {
		t.Run(c.name, func(t *testing.T) {
			dist := t.TempDir()
			write(t, filepath.Join(dist, "metadata.json"), `{"project_name":"sandmeter","version":"0.1.0"}`+"\n")
			listed := ""
			for _, name := range []string{"sandmeter", "sandmeter-lab"} {
				for _, arch := range []string{"amd64", "arm64"} {
					file := name + "_0.1.0_linux_" + arch + ".tar.gz.sbom.json"
					write(t, filepath.Join(dist, file), `{"spdxVersion":"SPDX-2.3"}`+"\n")
					listed += strings.Repeat("0", 64) + "  " + file + "\n"
				}
			}
			write(t, filepath.Join(dist, "checksums.txt"), listed)
			c.prepare(t, dist)
			r := run(t, ".", []string{"PATH=" + tools}, snapshot, "--check-only", dist)
			if r.code == 0 {
				t.Errorf("a directory without binaries passed:\n%s", r.stdout)
			}
			if c.want == "" && strings.Contains(r.stderr, "sbom") {
				t.Errorf("complete SBOMs were refused:\n%s", r.stderr)
			}
			if c.want != "" && (!strings.Contains(r.stderr, c.want) || strings.Count(r.stderr, "FAIL") != 1) {
				t.Errorf("want one failure that says %q, got:\n%s", c.want, r.stderr)
			}
		})
	}
}

// TestInstallSyft: the tool that writes the SBOMs is installed only from the
// archive whose checksum is committed, and by no script of its vendor.
func TestInstallSyft(t *testing.T) {
	// The release the script names has its line in the real list.
	text := read(t, "packaging/ci/install-syft.sh")
	m := regexp.MustCompile(`(?m)^SYFT_RELEASE=(\d+\.\d+\.\d+)$`).FindStringSubmatch(text)
	if m == nil {
		t.Fatal("install-syft.sh names no release")
	}
	archive := "syft_" + m[1] + "_linux_amd64.tar.gz"
	if !regexp.MustCompile(`(?m)^[0-9a-f]{64}  ` + regexp.QuoteMeta(archive) + `$`).MatchString(read(t, "packaging/ci/syft.sha256")) {
		t.Errorf("syft.sha256 has no line for %s", archive)
	}

	// A copy of the script beside a list of its own, and a stand-in for curl
	// that hands out an archive made here.
	src := t.TempDir()
	write(t, filepath.Join(src, "syft"), "#!/bin/sh\n")
	if r := run(t, src, os.Environ(), "tar", "-czf", "good.tar.gz", "syft"); r.code != 0 {
		t.Fatalf("tar: %s", r.stderr)
	}
	sum := run(t, src, os.Environ(), "sha256sum", "good.tar.gz")
	good := strings.Replace(sum.stdout, "good.tar.gz", archive, 1)
	write(t, filepath.Join(src, "altered.tar.gz"), "another archive\n")
	for _, c := range []struct {
		name string
		list string
		curl string // what the stand-in does; $out is the file to write
		code int
		want string
	}{
		{"the committed archive", good, `cat "` + src + `/good.tar.gz" > "$out"`, 0, ""},
		{"an altered archive", good, `cat "` + src + `/altered.tar.gz" > "$out"`, 1, "FAILED"},
		{"no line for this release", strings.Replace(good, m[1], "0.0.1", 1), `cat "` + src + `/good.tar.gz" > "$out"`, 1, "has no line for " + archive},
		{"the download fails", good, "exit 22", 22, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			here := t.TempDir()
			if err := os.WriteFile(filepath.Join(here, "install-syft.sh"), []byte(text), 0o755); err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(here, "syft.sha256"), c.list)
			tools := toolbox(t, "bash", "dirname", "awk", "mktemp", "mkdir", "rm", "cat", "sha256sum", "tar", "gzip", "install")
			stub(t, tools, "curl", `while [ $# -gt 1 ]; do [ "$1" = -o ] && out=$2; shift; done
case "$1" in https://github.com/anchore/syft/releases/download/v`+m[1]+`/`+archive+`) ;; *) echo "unexpected URL $1" >&2; exit 9 ;; esac
`+c.curl)
			dir := filepath.Join(t.TempDir(), "bin")
			r := run(t, ".", []string{"PATH=" + tools}, filepath.Join(here, "install-syft.sh"), dir)
			if r.code != c.code || !strings.Contains(r.stdout+r.stderr, c.want) {
				t.Errorf("status %d, want %d and %q\n%s%s", r.code, c.code, c.want, r.stdout, r.stderr)
			}
			info, err := os.Stat(filepath.Join(dir, "syft"))
			if installed := err == nil && info.Mode().Perm() == 0o755; installed != (c.code == 0) {
				t.Errorf("syft is installed = %v after status %d (%v)", installed, r.code, err)
			}
		})
	}
	if r := run(t, ".", os.Environ(), script(t, "ci/install-syft.sh")); r.code != 2 || !strings.Contains(r.stderr, "usage:") {
		t.Errorf("without a directory: status %d, stderr %q", r.code, r.stderr)
	}
}
