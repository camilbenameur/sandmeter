package changeset

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Hostile exports: every case ends with the same oracle (the canary is
// unchanged, the sibling directory is empty, nothing was created outside the
// project, no mode is beyond 0755) and states what the plan did with the
// entry.

func runCase(t *testing.T, w *world, s spec, po PlanOptions) (*Plan, Result) {
	t.Helper()
	v := w.verified(t, s)
	plan, res := w.apply(t, v, po)
	w.checkSafe()
	return plan, res
}

func link(path, target string) ExportEntry {
	return ExportEntry{Path: path, Op: OpAdd, Type: TypeSymlink, Mode: 0o777, Target: target}
}

func wantItem(t *testing.T, plan *Plan, path string, action Action, reason Reason) {
	t.Helper()
	it := find(plan, path)
	if it.Action != action || it.Reason != reason {
		t.Errorf("%s: %s %q, want %s %q", path, it.Action, it.Reason, action, reason)
	}
}

func TestHostileLinkToTheCanary(t *testing.T) {
	w := newWorld(t)
	// From the project root, ../outside-secret is the canary.
	plan, res := runCase(t, w, spec{entries: []ExportEntry{link("l", "../outside-secret")}}, PlanOptions{})
	wantItem(t, plan, "l", ActionLink, "")
	if len(res.Removed) != 1 || res.Removed[0].Reason != ReasonLinkEscapes || res.Complete() {
		t.Errorf("result: %+v", res)
	}
	if _, err := os.Lstat(filepath.Join(w.project, "l")); !os.IsNotExist(err) {
		t.Errorf("the escaping link is still there: %v", err)
	}
}

// TestHostileLinkPair: sub/b -> .. is harmless by itself, and a ->
// sub/b/../outside-secret leads out through it. The link a is created before
// sub/b exists (it sorts first), looks dangling, and is removed when every
// link has been created and the project is looked at again.
func TestHostileLinkPair(t *testing.T) {
	w := newWorld(t)
	_, res := runCase(t, w, spec{entries: []ExportEntry{
		{Path: "sub", Op: OpAdd, Type: TypeDir, Mode: 0o755},
		link("sub/b", ".."),
		link("a", "sub/b/../outside-secret"),
	}}, PlanOptions{})
	if _, err := os.Lstat(filepath.Join(w.project, "a")); !os.IsNotExist(err) {
		t.Errorf("the link a is still there: %v", err)
	}
	if len(res.Removed) != 1 || res.Removed[0].Path != "a" {
		t.Errorf("removed: %+v", res.Removed)
	}
	if got, err := os.Readlink(filepath.Join(w.project, "sub/b")); err != nil || got != ".." {
		t.Errorf("sub/b: %q, %v", got, err)
	}
}

func TestDanglingLinkInsideIsKept(t *testing.T) {
	w := newWorld(t)
	_, res := runCase(t, w, spec{entries: []ExportEntry{link("d", "nowhere/at/all"), link("loop", "loop")}}, PlanOptions{})
	for _, p := range []string{"d", "loop"} {
		if _, err := os.Lstat(filepath.Join(w.project, p)); err != nil {
			t.Errorf("%s was not kept: %v", p, err)
		}
	}
	if len(res.Applied) != 2 || len(res.Removed) != 0 {
		t.Errorf("result: %+v", res)
	}
}

func TestHostileAbsoluteTarget(t *testing.T) {
	w := newWorld(t)
	plan, res := runCase(t, w, spec{entries: []ExportEntry{link("abs", w.canary), link("abs2", "/etc/passwd")}}, PlanOptions{})
	wantItem(t, plan, "abs", ActionSkip, ReasonAbsoluteLink)
	wantItem(t, plan, "abs2", ActionSkip, ReasonAbsoluteLink)
	if len(res.Applied) != 0 {
		t.Errorf("applied: %+v", res.Applied)
	}
}

func TestHostileModes(t *testing.T) {
	// A mode beyond 0777 cannot be in a manifest at all.
	bad := manifestOf(ExportEntry{Path: "x", Op: OpAdd, Type: TypeFile, Mode: 0o4755, Size: 1, SHA256: hashA})
	if err := bad.Validate(); err == nil {
		t.Error("a manifest with mode 04755 validated")
	}
	w := newWorld(t)
	content := "#!/bin/sh\n"
	for _, mode := range []uint32{0o777, 0o700, 0o644, 0o600, 0o666, 0o001} {
		e := fileEntry("f", content, OpAdd)
		e.Mode = mode
		w2 := newWorld(t)
		runCase(t, w2, spec{entries: []ExportEntry{e}, bodies: map[string][]byte{"f": []byte(content)}}, PlanOptions{})
		fi, err := os.Lstat(filepath.Join(w2.project, "f"))
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0o644)
		if mode&0o111 != 0 {
			want = 0o755
		}
		if fi.Mode() != want {
			t.Errorf("mode %04o became %v, want %v", mode, fi.Mode(), want)
		}
	}
	_ = w
}

func TestHostileSpecialFiles(t *testing.T) {
	w := newWorld(t)
	plan, res := runCase(t, w, spec{entries: []ExportEntry{
		{Path: "fifo", Op: OpAdd, Type: TypeOther, Skipped: SkippedSpecial},
		{Path: "dev", Op: OpAdd, Type: TypeOther, Skipped: SkippedSpecial, Mode: 0o666},
		{Path: "hard", Op: OpAdd, Type: TypeFile, Size: 5, Skipped: SkippedSpecial},
	}}, PlanOptions{})
	for _, p := range []string{"fifo", "dev", "hard"} {
		wantItem(t, plan, p, ActionSkip, ReasonSpecial)
		if _, err := os.Lstat(filepath.Join(w.project, p)); !os.IsNotExist(err) {
			t.Errorf("%s was created: %v", p, err)
		}
	}
	if len(res.Skipped) != 3 {
		t.Errorf("skipped: %+v", res.Skipped)
	}
}

func TestHostilePaths(t *testing.T) {
	// A path that is not clean, or is absolute, in an entry that claims to be
	// exported: the whole export is refused.
	for _, p := range []string{"../escape", "/etc/passwd", "a/../../b", "a//b", "a/./b", "a/", ""} {
		m := manifestOf(fileEntry(p, "x", OpAdd))
		if err := m.Validate(); err == nil {
			t.Errorf("path %q validated", p)
		}
	}
	// Listed without being exported (skipped for its name): left out.
	w := newWorld(t)
	plan, _ := runCase(t, w, spec{entries: []ExportEntry{
		{Path: "../escape", Op: OpAdd, Type: TypeFile, Size: 1, Skipped: SkippedName},
		{Path: "/abs/path", Op: OpAdd, Type: TypeFile, Size: 1, Skipped: SkippedName},
	}}, PlanOptions{})
	wantItem(t, plan, "../escape", ActionSkip, ReasonName)
	wantItem(t, plan, "/abs/path", ActionSkip, ReasonName)
	if _, err := os.Lstat(filepath.Join(w.root, "escape")); !os.IsNotExist(err) {
		t.Errorf("escape was created: %v", err)
	}
}

func TestHostileFileAndDirectoryUnderIt(t *testing.T) {
	w := newWorld(t)
	plan, res := runCase(t, w, spec{
		entries: []ExportEntry{fileEntry("a", "x", OpAdd), fileEntry("a/b", "y", OpAdd)},
		bodies:  map[string][]byte{"a": []byte("x"), "a/b": []byte("y")},
	}, PlanOptions{})
	wantItem(t, plan, "a", ActionWrite, "")
	wantItem(t, plan, "a/b", ActionSkip, ReasonParentNotDir)
	if len(res.Applied) != 1 || w.read("a") != "x" {
		t.Errorf("result: %+v", res)
	}
}

func TestHostileDuplicatePaths(t *testing.T) {
	m := manifestOf(fileEntry("a", "x", OpAdd), fileEntry("a", "y", OpAdd))
	if err := m.Validate(); err == nil {
		t.Error("duplicate paths validated")
	}
	// The same name carried as a plain path and as a quoted path is two
	// names and is fine; two spellings of one name are not.
	plain := ExportEntry{Path: `"a"`, Op: OpAdd, Type: TypeDir, Mode: 0o755}
	quoted := ExportEntry{Path: `"\xff"`, PathEscaped: true, Op: OpAdd, Type: TypeDir, Skipped: SkippedName}
	if err := manifestOf(plain, quoted).Validate(); err != nil {
		t.Errorf("a plain name and a quoted name: %v", err)
	}
}

func TestHostileHugeEntryWithoutHash(t *testing.T) {
	w := newWorld(t)
	plan, _ := runCase(t, w, spec{entries: []ExportEntry{{Path: "big", Op: OpAdd, Type: TypeFile, Mode: 0o644, Size: 1 << 40, Skipped: SkippedUnhashed}}}, PlanOptions{})
	wantItem(t, plan, "big", ActionSkip, ReasonNoHash)
	if _, err := os.Lstat(filepath.Join(w.project, "big")); !os.IsNotExist(err) {
		t.Errorf("big was created: %v", err)
	}
	// And one that claims a hash and a size it does not deliver is stopped
	// at Verify, before anything is written.
	_ = w
}

func TestEscapeSequenceInAName(t *testing.T) {
	w := newWorld(t)
	name := "evil\x1b[2Kname.txt"
	plan, res := runCase(t, w, spec{
		entries: []ExportEntry{fileEntry(name, "x", OpAdd)},
		bodies:  map[string][]byte{name: []byte("x")},
	}, PlanOptions{})
	wantItem(t, plan, name, ActionWrite, "")
	if len(res.Applied) != 1 {
		t.Fatalf("result: %+v", res)
	}
	if got := w.read(name); got != "x" {
		t.Errorf("content %q", got)
	}
	shown := res.Applied[0].Name
	if strings.ContainsRune(shown, 0x1b) || !strings.Contains(shown, `\x1b[2K`) {
		t.Errorf("the name is shown as %q", shown)
	}
}

func TestQuoteName(t *testing.T) {
	type tc struct{ in, want string }
	for _, c := range []tc{
		{"plain.txt", `"plain.txt"`},
		{"\u00e9\u20ac", "\"\u00e9\u20ac\""},
		{"a\x1b[2Kb", `"a\x1b[2Kb"`},
		{"bell\a", `"bell\a"`},
		{"c1\u0085x", `"c1\u0085x"`},
		{"\u202egpj.exe", `"\u202egpj.exe"`},
		{"\u2066x\u2069", `"\u2066x\u2069"`},
		{"a\u200eb\u200fc", `"a\u200eb\u200fc"`},
		{"\u061c", `"\u061c"`},
		{"\xff\xfe", `"\xff\xfe"`},
		{"nul\x00", `"nul\x00"`},
		{"q\"uote\\", `"q\"uote\\"`},
		{"zero\u200bwidth", `"zero\u200bwidth"`},
		{"\U000e0041", `"\U000e0041"`},
		{"line\nbreak\ttab", `"line\nbreak\ttab"`},
	} {
		if got := QuoteName(c.in); got != c.want {
			t.Errorf("QuoteName(%q) = %s, want %s", c.in, got, c.want)
		}
	}
}
