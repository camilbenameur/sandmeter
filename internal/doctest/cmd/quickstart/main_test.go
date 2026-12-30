package main

import (
	"bytes"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The two pages of a sound tree. Each holds one marked block, among blocks
// that are not part of the quick start.
const (
	readme = "# Tool\n" +
		"\n" +
		"```sh\n" +
		"sudo apt install ./tool.deb\n" +
		"```\n" +
		"\n" +
		"```sh quickstart:oneshot\n" +
		"# No sudo from here on.\n" +
		"tool run -- true\n" +
		"\n" +
		"tool verify <in >out\n" +
		"```\n"
	guide = "# CI\n" +
		"\n" +
		"~~~sh quickstart:ci\n" +
		"tool run --json -- make test\n" +
		"~~~\n"
)

// tree writes the documents of a repository and returns its root.
func tree(t *testing.T, documents map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range documents {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// extract runs the command on a tree and returns its status, what it said
// and the scripts it wrote.
func extract(t *testing.T, root string) (status int, stderr string, scripts map[string]string) {
	t.Helper()
	dir := t.TempDir()
	var out bytes.Buffer
	status = run(root, []string{"-o", dir}, &out)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	scripts = map[string]string{}
	for _, e := range entries {
		text, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		scripts[e.Name()] = string(text)
	}
	return status, out.String(), scripts
}

func TestEachMarkedBlockIsOneScript(t *testing.T) {
	status, stderr, scripts := extract(t, tree(t, map[string]string{
		"README.md":   readme,
		"docs/ci.md":  guide,
		"docs/mcp.md": "```json\n{}\n```\n",
	}))
	if status != statusWritten {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	want := map[string]string{
		"oneshot.sh": "# README.md:7\n# No sudo from here on.\ntool run -- true\n\ntool verify <in >out\n",
		"ci.sh":      "# docs/ci.md:3\ntool run --json -- make test\n",
	}
	if !maps.Equal(scripts, want) {
		t.Errorf("scripts = %q\nwant %q", scripts, want)
	}
}

// TestAChangedCommandIsTheOneThatRuns: the script holds what the page says
// now, so a command that was edited is the one that is tried.
func TestAChangedCommandIsTheOneThatRuns(t *testing.T) {
	root := tree(t, map[string]string{
		"README.md":  strings.Replace(readme, "tool run -- true", "tool run --new-flag -- true", 1),
		"docs/ci.md": guide,
	})
	status, stderr, scripts := extract(t, root)
	if status != statusWritten {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	if got := scripts["oneshot.sh"]; !strings.Contains(got, "\ntool run --new-flag -- true\n") || strings.Contains(got, "\ntool run -- true\n") {
		t.Errorf("oneshot.sh = %q", got)
	}
}

// TestABlockOfAnotherKind: the words after the language are for other uses
// too, and a block that has them is no quick start.
func TestABlockOfAnotherKind(t *testing.T) {
	status, stderr, scripts := extract(t, tree(t, map[string]string{"README.md": readme, "docs/ci.md": guide + "```toml policy\na = 1\n```\n"}))
	if status != statusWritten || len(scripts) != 2 {
		t.Errorf("status %d, stderr %q, scripts %q", status, stderr, scripts)
	}
}

// TestRefusals: a quick start that vanished, or that a user without root
// could not paste, is an error that names the place, and no script is
// written: the job must not run the half that is left.
func TestRefusals(t *testing.T) {
	for _, tc := range []struct {
		name          string
		readme, guide string
		want          string
	}{
		{"a block that vanished", readme, "# CI\n", `no block is marked "sh quickstart:ci"`},
		{"the commands of a block vanished", readme, "```sh quickstart:ci\n# tool run\n\n```\n", "docs/ci.md:1: quickstart:ci holds no command"},
		{"a marker without a name", readme, guide + "```sh quickstart\ntool\n```\n", `docs/ci.md:6: "sh quickstart" is not a marker`},
		{"a marker of another language", readme, guide + "```bash quickstart:more\ntool\n```\n", `docs/ci.md:6: "bash quickstart:more" is not a marker`},
		{"a name that is not one", readme, guide + "```sh quickstart:../more\ntool\n```\n", `docs/ci.md:6: "sh quickstart:../more" is not a marker`},
		{"a marker in capitals", readme, guide + "```sh QuickStart:more\ntool\n```\n", `docs/ci.md:6: "sh QuickStart:more" is not a marker`},
		{"a marker with a hyphen", readme, guide + "```sh quick-start:more\ntool\n```\n", `docs/ci.md:6: "sh quick-start:more" is not a marker`},
		{"a marker with a letter left out", readme, guide + "```sh quikstart:more\ntool\n```\n", `docs/ci.md:6: "sh quikstart:more" is not a marker`},
		{"a name used twice", readme, guide + "```sh quickstart:oneshot\ntool\n```\n", "docs/ci.md:6: quickstart:oneshot is already at README.md:7"},
		{"a fence that is not closed", strings.TrimSuffix(readme, "```\n"), guide, "README.md:7: the fence is not closed"},
		{"sudo", readme, "```sh quickstart:ci\ntool a\nsudo tool b\n```\n", "docs/ci.md:3: sudo in quickstart:ci"},
		{"sudo by its path", readme, "```sh quickstart:ci\ntool a && /usr/bin/sudo tool b\n```\n", "docs/ci.md:2: sudo in quickstart:ci"},
		{"a placeholder", readme, "```sh quickstart:ci\ntool verify receipts/<id>-1.json\n```\n", "docs/ci.md:2: <id> in quickstart:ci"},
		{"a placeholder of two words", readme, "```sh quickstart:ci\ntool verify receipts/<session id>-1.json\n```\n", "docs/ci.md:2: <session id> in quickstart:ci"},
		{"a placeholder of a path", readme, "```sh quickstart:ci\ncd <path/to/project>\n```\n", "docs/ci.md:2: <path/to/project> in quickstart:ci"},
		{"a redirection that reads as a placeholder", readme, "```sh quickstart:ci\nsort <in>out\n```\n", "a redirection takes a space: <in >out"},
		{"sudo in a comment after a command", readme, "```sh quickstart:ci\ntool # no sudo\n```\n", "docs/ci.md:2: sudo in quickstart:ci"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, stderr, scripts := extract(t, tree(t, map[string]string{"README.md": tc.readme, "docs/ci.md": tc.guide}))
			if status != statusRefused {
				t.Errorf("status %d, want %d", status, statusRefused)
			}
			if !strings.Contains(stderr, tc.want) {
				t.Errorf("stderr = %q\nwant %q in it", stderr, tc.want)
			}
			if len(scripts) != 0 {
				t.Errorf("scripts were written: %q", scripts)
			}
		})
	}
}

// TestNoQuickStartYet: documents that mark nothing are told from documents
// whose only marks are wrong, which must not read as "not written yet".
func TestNoQuickStartYet(t *testing.T) {
	for _, tc := range []struct {
		name, readme string
		status       int
		want         string
	}{
		{"no mark", "# Tool\n\n```sh\ntool\n```\n", statusUnmarked, "no block is marked as a quick start"},
		{"every mark is mistyped", "```bash quickstart:oneshot\ntool\n```\n```sh quickstart_ci\ntool\n```\n", statusRefused, `README.md:4: "sh quickstart_ci" is not a marker`},
		{"the only block is not closed", "```sh quickstart:oneshot\ntool\n", statusRefused, "README.md:1: the fence is not closed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, stderr, scripts := extract(t, tree(t, map[string]string{"README.md": tc.readme}))
			if status != tc.status || !strings.Contains(stderr, tc.want) || len(scripts) != 0 {
				t.Errorf("status %d, stderr %q, scripts %q\nwant status %d and %q", status, stderr, scripts, tc.status, tc.want)
			}
		})
	}
}

// TestAMarkedBlockThatIsNotTaken: whether a marked block is one depends, in
// these places, on what is around it. A page that has one is refused: left
// out without a word, the block would pass as one that was run.
func TestAMarkedBlockThatIsNotTaken(t *testing.T) {
	for _, tc := range []struct{ name, more, want string }{
		{"in a longer fence", "````text\n```text\n```\n```sh quickstart:more\ntool\n```\n````\n", "docs/ci.md:9: a marked block inside the block of line 6"},
		{"in a fence of the other kind", "```text\n~~~~\n~~~sh quickstart:more\ntool\n~~~\n```\n", "docs/ci.md:8: a marked block inside the block of line 6"},
		{"after a fence that a list closed", "- ```sh\n  tool\n\n```sh quickstart:more\ntool\n```\n", "docs/ci.md:9: a marked block inside the block of line 6"},
		{"indented as text", "Mark it:\n\n    ```sh quickstart:more\n    tool\n    ```\n", "docs/ci.md:8: a marked block that is quoted, or more than three spaces in"},
		{"indented with a tab", "- Try:\n\n\t```sh quickstart:more\n\ttool\n\t```\n", "docs/ci.md:8: a marked block that is quoted, or more than three spaces in"},
		{"in a quotation", "> ```sh QuickStart:more\n> tool\n> ```\n", "docs/ci.md:6: a marked block that is quoted, or more than three spaces in"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, stderr, scripts := extract(t, tree(t, map[string]string{"README.md": readme, "docs/ci.md": guide + tc.more}))
			if status != statusRefused || !strings.Contains(stderr, tc.want) || len(scripts) != 0 {
				t.Errorf("status %d, stderr %q, scripts %q\nwant status %d and %q", status, stderr, scripts, statusRefused, tc.want)
			}
		})
	}
}

// TestAMarkedBlockInAComment: the page does not show what an HTML comment
// holds, so a block that was commented out is one that vanished.
func TestAMarkedBlockInAComment(t *testing.T) {
	for _, tc := range []struct{ name, more string }{
		{"commented out", "<!--\n```sh quickstart:more\ntool\n```\n-->\n"},
		{"after other words of the comment", "  <!-- Not yet.\n\n```sh quickstart:more\ntool\n``` -->\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, stderr, scripts := extract(t, tree(t, map[string]string{"README.md": readme, "docs/ci.md": guide + tc.more}))
			if status != statusRefused || !strings.Contains(stderr, "a marked block inside the comment of line 6 is not run") || len(scripts) != 0 {
				t.Errorf("status %d, stderr %q, scripts %q", status, stderr, scripts)
			}
		})
	}
}

// TestAfterAComment: a comment that is closed, and the signs of one in code,
// hide nothing of what follows.
func TestAfterAComment(t *testing.T) {
	for _, before := range []string{
		"<!-- one line -->\n",
		"<!--\n```sh\ntool\n```\n-->\n",
		"```html\n<!--\n```\n",
		"A comment begins with `<!--`.\n",
	} {
		page := before + "```sh quickstart:ci\ntool\n```\n"
		status, stderr, scripts := extract(t, tree(t, map[string]string{"README.md": readme, "docs/ci.md": page}))
		if status != statusWritten || len(scripts) != 2 {
			t.Errorf("%q: status %d, stderr %q, scripts %q", before, status, stderr, scripts)
		}
	}
}

// TestABlockThatItsListItemEnds: the page shows such a block cut short, and
// takes the fence that was to close it for one that opens a block. What the
// reader sees is not what would run.
func TestABlockThatItsListItemEnds(t *testing.T) {
	for _, tc := range []struct{ name, more, want string }{
		{"a command", "- ```sh quickstart:more\ntool\n  ```\n", "docs/ci.md:7: less indented than the block of line 6"},
		{"the closing fence", "1. Try:\n\n   ```sh quickstart:more\n   tool\n```\n", "docs/ci.md:10: less indented than the block of line 8"},
		{"a block that is not marked", "10. ```sh\n   tool\n    ```\n", "docs/ci.md:7: less indented than the block of line 6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, stderr, scripts := extract(t, tree(t, map[string]string{"README.md": readme, "docs/ci.md": guide + tc.more}))
			if status != statusRefused || !strings.Contains(stderr, tc.want) || len(scripts) != 0 {
				t.Errorf("status %d, stderr %q, scripts %q\nwant status %d and %q", status, stderr, scripts, statusRefused, tc.want)
			}
		})
	}
}

// TestAFenceOnTheLineOfAListItem: taken for text, such a fence would turn
// the one that closes it into one that opens a block.
func TestAFenceOnTheLineOfAListItem(t *testing.T) {
	for _, item := range []string{"- ", "1. ", "10. ", "- * "} {
		in := strings.Repeat(" ", len(item))
		list := item + "```sh\n" + in + "tool a\n" + in + "```\n\n" +
			item + "```sh quickstart:more\n" + in + "tool b\n" + in + "```\n\n"
		status, stderr, scripts := extract(t, tree(t, map[string]string{"README.md": list + readme, "docs/ci.md": guide}))
		if want := "# README.md:5\ntool b\n"; status != statusWritten || len(scripts) != 3 || scripts["more.sh"] != want {
			t.Errorf("%q: status %d, stderr %q, scripts %q", item, status, stderr, scripts)
		}
	}
}

// TestABlockOfAList: a block below a list item is indented with its fence.
// Left in, the indentation would keep a here-document from ending.
func TestABlockOfAList(t *testing.T) {
	list := "1. Try it:\n\n   ```sh quickstart:ci\n   cat <<END\n     two spaces\n   END\n   ```\n"
	status, stderr, scripts := extract(t, tree(t, map[string]string{"README.md": readme, "docs/ci.md": list}))
	if want := "# docs/ci.md:3\ncat <<END\n  two spaces\nEND\n"; status != statusWritten || scripts["ci.sh"] != want {
		t.Errorf("status %d, stderr %q\nci.sh = %q\nwant    %q", status, stderr, scripts["ci.sh"], want)
	}
}

// TestCodeInASentence: a line that begins with code between runs of
// backticks opens no block, and the marked block below it is taken.
func TestCodeInASentence(t *testing.T) {
	status, stderr, scripts := extract(t, tree(t, map[string]string{"README.md": readme, "docs/ci.md": "```tool a``` is a command.\n\n```sh quickstart:ci\ntool a\n```\n"}))
	if status != statusWritten || len(scripts) != 2 {
		t.Errorf("status %d, stderr %q, scripts %q", status, stderr, scripts)
	}
}

// TestWhereABlockEnds: a block that is cut short passes for a quick start
// that works, without the commands that were lost.
func TestWhereABlockEnds(t *testing.T) {
	for _, tc := range []struct{ name, page, want string }{
		{"not at a fence further in", "```sh quickstart:ci\ncat <<END\n    ```\n    x\n    ```\nEND\ntool\n```\n", "cat <<END\n    ```\n    x\n    ```\nEND\ntool\n"},
		{"not at a fence with a word after it", "```sh quickstart:ci\ncat <<END\n```text\nEND\ntool\n```\n", "cat <<END\n```text\nEND\ntool\n"},
		{"at a fence that is a little in", "```sh quickstart:ci\ntool\n   ```\n", "tool\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, stderr, scripts := extract(t, tree(t, map[string]string{"README.md": readme, "docs/ci.md": tc.page}))
			if want := "# docs/ci.md:1\n" + tc.want; status != statusWritten || scripts["ci.sh"] != want {
				t.Errorf("status %d, stderr %q\nci.sh = %q\nwant    %q", status, stderr, scripts["ci.sh"], want)
			}
		})
	}
}

// TestRedirections: angle brackets that a shell reads as intended are no
// placeholder.
func TestRedirections(t *testing.T) {
	for _, command := range []string{"tool <in >out", "tool <in 2>err", "tool <in 2>&1", "tool <in | sort>out", "tool <in; tool>out", "cat <<END >out\nEND"} {
		page := "```sh quickstart:ci\n" + command + "\n```\n"
		if status, stderr, _ := extract(t, tree(t, map[string]string{"README.md": readme, "docs/ci.md": page})); status != statusWritten {
			t.Errorf("%q: status %d, stderr %q", command, status, stderr)
		}
	}
}

// TestCommandLine: a mistake of the caller is not a finding about the
// documents.
func TestCommandLine(t *testing.T) {
	sound := tree(t, map[string]string{"README.md": readme, "docs/ci.md": guide})
	for _, tc := range []struct {
		name string
		root string
		args []string
	}{
		{"no directory", sound, nil},
		{"an argument too many", sound, []string{"-o", t.TempDir(), "more"}},
		{"an unknown flag", sound, []string{"-x"}},
		{"a directory that does not exist", sound, []string{"-o", filepath.Join(t.TempDir(), "gone")}},
		{"not the root of the repository", t.TempDir(), []string{"-o", t.TempDir()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			if status := run(tc.root, tc.args, &stderr); status != statusFailed || stderr.Len() == 0 {
				t.Errorf("status %d, want %d; stderr %q", status, statusFailed, stderr.String())
			}
		})
	}
}

// shellOfTheJob returns the command that scripts/ci/quickstart.sh gives a
// script to.
func shellOfTheJob(t *testing.T) []string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "scripts", "ci", "quickstart.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`as-member\.sh" (sh [^"]*)"\$script"`).FindSubmatch(text)
	if m == nil {
		t.Fatal(`scripts/ci/quickstart.sh does not run as-member.sh with sh and "$script"`)
	}
	return strings.Fields(string(m[1]))
}

// TestTheScriptOfABrokenBlockFails runs the scripts with the shell and the
// flags of scripts/ci/quickstart.sh, on commands that need nothing: what the
// page says is what passes or fails. What the job makes of a script that
// fails is not tried here, because quickstart.sh only runs in the continuous
// integration.
func TestTheScriptOfABrokenBlockFails(t *testing.T) {
	shell := shellOfTheJob(t)
	const page = "```sh quickstart:oneshot\necho hello > out.txt\ngrep -q hello out.txt\nrm out.txt\n```\n"
	for _, tc := range []struct {
		name  string
		page  string
		fails bool
	}{
		{"as written", page, false},
		{"a command that no longer works", strings.Replace(page, "hello out.txt", "goodbye out.txt", 1), true},
		{"a command that does not exist", strings.Replace(page, "grep -q", "no-such-command", 1), true},
		{"a variable that is not set", strings.Replace(page, "echo hello", `echo "$NO_SUCH_VARIABLE"`, 1), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, stderr, scripts := extract(t, tree(t, map[string]string{"README.md": tc.page, "docs/ci.md": guide}))
			if status != statusWritten {
				t.Fatalf("status %d, stderr %q", status, stderr)
			}
			script := filepath.Join(t.TempDir(), "oneshot.sh")
			if err := os.WriteFile(script, []byte(scripts["oneshot.sh"]), 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(shell[0], append(shell[1:], script)...)
			cmd.Dir = t.TempDir()
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.fails {
				t.Errorf("err = %v, want a failure: %t; output %q", err, tc.fails, out)
			}
		})
	}
}

// TestTheDocumentsOfThisRepository holds the pages themselves to the rules,
// in the unit tests, from the first mark on, sound or not. The commands are
// run by the job quickstart alone, against the installed package.
func TestTheDocumentsOfThisRepository(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	status, stderr, scripts := extract(t, root)
	if status == statusUnmarked {
		t.Skip("no document marks a quick start yet")
	}
	if status != statusWritten {
		t.Fatalf("status %d:\n%s", status, stderr)
	}
	for _, name := range slices.Sorted(maps.Keys(scripts)) {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(scripts[name])
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s is not valid shell: %v: %s", name, err, out)
		}
	}
}
