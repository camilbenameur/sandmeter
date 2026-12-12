package corpus

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestEntriesAreWellFormed(t *testing.T) {
	entries := Entries()
	if len(entries) == 0 {
		t.Fatal("the corpus is empty")
	}
	toolName := regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]*$`)
	names := map[string]bool{}
	for _, e := range entries {
		if e.Name == "" || strings.TrimSpace(e.Name) != e.Name {
			t.Errorf("entry name %q", e.Name)
		}
		if names[e.Name] {
			t.Errorf("two entries are named %q", e.Name)
		}
		names[e.Name] = true
		if strings.TrimSpace(e.Script) == "" {
			t.Errorf("%s: empty script", e.Name)
		}
		if !strings.HasSuffix(e.Script, "\n") {
			t.Errorf("%s: the script does not end with a newline, which a here-document at its end needs", e.Name)
		}
		for _, tool := range e.Tools {
			if !toolName.MatchString(tool) {
				t.Errorf("%s: tool %q is not the name of a program on PATH", e.Name, tool)
			}
		}
		// A script must not reach outside its directory by an absolute
		// path, except to read what every system has.
		for _, line := range strings.Split(e.Script, "\n") {
			for _, field := range strings.Fields(line) {
				if !strings.HasPrefix(field, "/") {
					continue
				}
				if !slices.Contains([]string{"/dev/null", "/etc", "/usr/bin"}, field) {
					t.Errorf("%s: the script names %s: an entry reads only /etc and /usr/bin outside its own directory", e.Name, field)
				}
			}
		}
	}
	// The entries other tests rely on by what they exercise.
	for _, want := range []string{"pipeline", "tar", "python3", "git", "go build", "gcc", "node", "curl", "ssh"} {
		if !names[want] {
			t.Errorf("the corpus has no entry named %q", want)
		}
	}
}

func TestToolsListsEveryToolOnce(t *testing.T) {
	tools := Tools()
	seen := map[string]bool{}
	for _, tool := range tools {
		if seen[tool] {
			t.Errorf("%s is listed twice", tool)
		}
		seen[tool] = true
	}
	for _, e := range Entries() {
		for _, tool := range e.Tools {
			if !seen[tool] {
				t.Errorf("Tools() lacks %s, which the entry %q needs", tool, e.Name)
			}
		}
	}
	for _, want := range []string{"python3", "git", "go", "gcc", "node", "curl", "tar", "ssh"} {
		if !seen[want] {
			t.Errorf("Tools() lacks %s", want)
		}
	}
}

// TestScriptsParse gives every script to the shell with -n, which reads it
// and runs nothing: a script with a syntax error would otherwise fail where
// it is run, and look like a refusal by the filter.
func TestScriptsParse(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no shell on PATH")
	}
	dir := t.TempDir()
	for _, e := range Entries() {
		file := filepath.Join(dir, "script")
		if err := os.WriteFile(file, []byte(e.Script), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(sh, "-n", file).CombinedOutput(); err != nil {
			t.Errorf("%s: sh -n: %v\n%s", e.Name, err, out)
		}
	}
}
