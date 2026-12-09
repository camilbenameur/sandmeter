package workspace

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/receipt"
)

// The host deleting a file has no version to put above a whiteout, an opaque
// mark or a file of the sandbox that sits on an ancestor: nothing is hidden
// there. Only the entry at the path itself goes.
func TestSupersedeDeletedPathTouchesNoAncestor(t *testing.T) {
	upper := t.TempDir()
	ws := filepath.Join(upper, Dir)
	// The sandbox removed d with everything in it, and f/g is a file where
	// the host had a directory.
	mknodWhiteout(t, filepath.Join(ws, "d"))
	write(t, ws, "f", "a file where the host had a directory", 0o644)
	write(t, ws, "opq/sub/mine.txt", "sandbox", 0o644)
	write(t, ws, "opq/sub/theirs.txt", "sandbox", 0o644)
	write(t, ws, "plain/x/y.txt", "sandbox", 0o644)
	fa := &fakeAttrs{marks: map[string]bool{filepath.Join(ws, "opq"): true, filepath.Join(ws, "opq/sub"): true}}

	res := supersedeBoth(t, []Layer{{"upper", upper}}, nil,
		[]string{"d/x", "f/g", "opq/sub/theirs.txt", "plain/x/y.txt"}, supersedeHooks{attrs: fa})
	got := itemsOf(res)
	want := map[string]string{
		"opq/sub/theirs.txt@upper": "file " + hashOf("sandbox"),
		"plain/x/y.txt@upper":      "file " + hashOf("sandbox"),
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if !exists(filepath.Join(ws, "d")) {
		t.Error("the sandbox's deletion of d was undone because the host deleted a file in it")
	}
	if !exists(filepath.Join(ws, "f")) || !exists(filepath.Join(ws, "opq/sub/mine.txt")) {
		t.Error("an ancestor of a deleted path was touched")
	}
	if len(fa.marks) != 2 {
		t.Errorf("an opaque mark above a deleted path was cleared: %v", fa.marks)
	}
	// A path that is itself deleted by the host goes, whatever it is: a
	// whiteout or a whole subtree.
	res = supersedeBoth(t, []Layer{{"upper", upper}}, nil, []string{"d", "opq"}, supersedeHooks{attrs: fa})
	got = itemsOf(res)
	if got["d@upper"] != "whiteout " || got["opq@upper"] != "dir " || len(got) != 2 {
		t.Errorf("got %v", got)
	}
}

// A directory that the host has newly made is not the sandbox's to remove:
// the sandbox's files in a directory of the same name stay, its opaque mark
// goes so that the host's files show through, and each of the host's files
// is superseded on its own.
func TestSupersedeKeepsTheSandboxDirectoryTheHostNowHas(t *testing.T) {
	upper := t.TempDir()
	ws := filepath.Join(upper, Dir)
	write(t, ws, "out/result.txt", "the sandbox made this", 0o644)
	write(t, ws, "out/report.txt", "the sandbox's report", 0o644)
	mkdir(t, ws, "out", 0o700)
	write(t, ws, "other/mine.txt", "x", 0o644)
	mknodWhiteout(t, filepath.Join(ws, "gone"))
	write(t, ws, "asfile", "x", 0o644)
	fa := &fakeAttrs{marks: map[string]bool{filepath.Join(ws, "out"): true}}

	changed := []Change{
		{Path: "out", Type: changeset.TypeDir, Mode: 0o755},
		{Path: "out/report.txt", Type: changeset.TypeFile},
		{Path: "gone", Type: changeset.TypeDir, Mode: 0o755},
		{Path: "asfile", Type: changeset.TypeDir, Mode: 0o755},
	}
	res := supersedeBoth(t, []Layer{{"upper", upper}}, changed, nil, supersedeHooks{attrs: fa})
	checkOrder(t, res)
	got := itemsOf(res)
	want := map[string]string{
		"out@upper":            "opaque ",
		"out/report.txt@upper": "file " + hashOf("the sandbox's report"),
		"gone@upper":           "whiteout ",
		"asfile@upper":         "file " + hashOf("x"),
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if !exists(filepath.Join(ws, "out/result.txt")) {
		t.Error("a file the sandbox made in a directory the host also made was dropped")
	}
	if exists(filepath.Join(ws, "out/report.txt")) || exists(filepath.Join(ws, "gone")) || exists(filepath.Join(ws, "asfile")) {
		t.Error("something that hides what the host has is still there")
	}
	if len(fa.marks) != 0 {
		t.Errorf("the opaque mark is still set: %v", fa.marks)
	}
	if fi, err := os.Lstat(filepath.Join(ws, "out")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("the directory kept the mode it was copied up with: %v %v", fi, err)
	}
	if !exists(filepath.Join(ws, "other/mine.txt")) {
		t.Error("an unrelated path was touched")
	}
}

// A host chmod of a directory the sandbox had copied up must reach the copy,
// or the next export lists a change of mode that reverts the host's.
func TestSupersedeGivesACopiedUpDirectoryTheHostsMode(t *testing.T) {
	s := newSession(t, Options{})
	// The sandbox copied bin up, with the mode it had, and wrote in it.
	upper := t.TempDir()
	write(t, filepath.Join(upper, Dir), "bin/mine.txt", "sandbox", 0o644)
	mkdir(t, filepath.Join(upper, Dir), "bin", 0o755)
	if err := os.Chmod(filepath.Join(s.dir, "bin"), 0o750); err != nil {
		t.Fatal(err)
	}
	_, ap := s.sync()
	res := supersedeBoth(t, []Layer{{"upper", upper}}, ap.Changes, ap.Deleted, supersedeHooks{})
	if res.Total != 0 {
		t.Errorf("a mode is not an item: %+v", res.Items)
	}
	fi, err := os.Lstat(filepath.Join(upper, Dir, "bin"))
	if err != nil || fi.Mode().Perm() != 0o750 {
		t.Errorf("mode %v %v, want 0750", fi, err)
	}
	if !exists(filepath.Join(upper, Dir, "bin/mine.txt")) {
		t.Error("what the sandbox wrote in the directory was dropped")
	}
}

func TestSupersedeRefusesAChangeOfAnotherType(t *testing.T) {
	_, err := Supersede(t.Context(), []Layer{{"u", t.TempDir()}}, []Change{{Path: "a", Type: receipt.TypeOther}}, nil)
	if err == nil {
		t.Error("accepted a change that is not a file, a directory or a link")
	}
}
