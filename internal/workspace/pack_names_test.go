package workspace

import (
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// A name that holds an escape sequence must not reach a terminal as it is:
// the lists of Stats are shown to the user.
func TestPackQuotesNamesThatDoNotPrint(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"\x1b[2Jclear", "line\rbreak", "bidi\u202eexe", "tab\there"} {
		write(t, dir, ".env."+name, "x", 0o600)
	}
	write(t, dir, ".env.plain é", "x", 0o600)
	if err := unix.Mkfifo(filepath.Join(dir, "pipe\x1b]0;title\x07"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, _ := mustPack(t, dir, Options{})
	check := func(what, path string) {
		t.Helper()
		for _, r := range path {
			if !strconv.IsPrint(r) {
				t.Errorf("%s %q holds a character that does not print", what, path)
				return
			}
		}
	}
	for _, w := range p.Stats.Warnings {
		check("warning", w.Path)
	}
	for _, s := range p.Stats.Skipped {
		check("skip", s.Path)
	}
	if len(p.Stats.Warnings) != 5 || len(p.Stats.Skipped) != 1 {
		t.Fatalf("warnings %+v, skips %+v", p.Stats.Warnings, p.Stats.Skipped)
	}
	got := map[string]bool{}
	for _, w := range p.Stats.Warnings {
		got[w.Path] = true
	}
	for _, want := range []string{`".env.\x1b[2Jclear"`, ".env.plain é"} {
		if !got[want] {
			t.Errorf("warnings %v lack %s", got, want)
		}
	}
}
