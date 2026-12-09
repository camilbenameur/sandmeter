package changeset

import (
	"fmt"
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
	// From the project root, ../outside-secret is the canary: the target
	// goes up more directories than there are above the link, and the plan
	// leaves it out before anything is created.
	plan, res := runCase(t, w, spec{entries: []ExportEntry{link("l", "../outside-secret"), link("d/l", "../../outside-secret")}}, PlanOptions{})
	wantItem(t, plan, "l", ActionSkip, ReasonLinkEscapes)
	wantItem(t, plan, "d/l", ActionSkip, ReasonLinkEscapes)
	if len(res.Skipped) != 2 || len(res.Applied) != 0 || res.Complete() {
		t.Errorf("result: %+v", res)
	}
	if _, err := os.Lstat(filepath.Join(w.project, "l")); !os.IsNotExist(err) {
		t.Errorf("the escaping link is there: %v", err)
	}
}

// TestHostileLinkPair: sub/b -> .. is harmless by itself, and a ->
// sub/b/../outside-secret leads out through it. The plan refuses a target
// with a ".." after a name, because the name may be a link to anywhere or
// not exist yet, so the second link is never made.
func TestHostileLinkPair(t *testing.T) {
	w := newWorld(t)
	plan, res := runCase(t, w, spec{entries: []ExportEntry{
		{Path: "sub", Op: OpAdd, Type: TypeDir, Mode: 0o755},
		link("sub/b", ".."),
		link("a", "sub/b/../outside-secret"),
	}}, PlanOptions{})
	wantItem(t, plan, "a", ActionSkip, ReasonLinkEscapes)
	wantItem(t, plan, "sub/b", ActionLink, "")
	if _, err := os.Lstat(filepath.Join(w.project, "a")); !os.IsNotExist(err) {
		t.Errorf("the link a is there: %v", err)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Path != "a" {
		t.Errorf("skipped: %+v", res.Skipped)
	}
	if got, err := os.Readlink(filepath.Join(w.project, "sub/b")); err != nil || got != ".." {
		t.Errorf("sub/b: %q, %v", got, err)
	}
}

// TestHostileLinkBehindAMissingName: a target that is dangling only because
// the name before its ".." does not exist (yet) is refused at once, not kept
// as dangling: the developer, a build step or the next export can create
// that name, as a directory or as a link, and the target would then lead out.
// Both spellings, a missing name and a file, and a target that goes up too
// far from a directory of its own.
func TestHostileLinkBehindAMissingName(t *testing.T) {
	w := newWorld(t)
	w.write("file", "x")
	plan, res := runCase(t, w, spec{entries: []ExportEntry{
		link("a", "missing/../../outside-secret"),
		link("b", "file/../../outside-secret"),
		link("c", "missing/../x"),
		link("d", "./missing/./.."),
		{Path: "sub", Op: OpAdd, Type: TypeDir, Mode: 0o755},
		link("sub/e", "../../outside-secret"),
	}}, PlanOptions{})
	for _, p := range []string{"a", "b", "c", "d", "sub/e"} {
		wantItem(t, plan, p, ActionSkip, ReasonLinkEscapes)
		if _, err := os.Lstat(filepath.Join(w.project, p)); !os.IsNotExist(err) {
			t.Errorf("%s was created: %v", p, err)
		}
	}
	if len(res.Removed) != 0 || len(res.Applied) != 1 {
		t.Errorf("result: %+v", res)
	}
}

// TestHostileLinkAcrossTwoApplies: one export adds a link that is dangling
// because "nodir" is not there, the next adds "nodir" as a link to the
// project directory itself, which looks harmless on its own. The first link
// must not have been kept, or it would now read the file outside.
func TestHostileLinkAcrossTwoApplies(t *testing.T) {
	w := newWorld(t)
	w.apply(t, w.verified(t, spec{entries: []ExportEntry{link("a", "nodir/../outside-secret"), link("b", "nodir/../../outside-secret")}}), PlanOptions{})
	w.apply(t, w.verified(t, spec{entries: []ExportEntry{link("nodir", ".")}}), PlanOptions{})
	for _, p := range []string{"a", "b"} {
		if _, err := os.Lstat(filepath.Join(w.project, p)); !os.IsNotExist(err) {
			t.Errorf("%s was kept: %v", p, err)
		}
		if b, err := os.ReadFile(filepath.Join(w.project, p)); err == nil {
			t.Errorf("%s reads %q", p, b)
		}
	}
	// And the host making the directory later changes nothing either.
	w.mkdir("later")
	w.apply(t, w.verified(t, spec{entries: []ExportEntry{link("c", "later/../../outside-secret")}}), PlanOptions{})
	if _, err := os.ReadFile(filepath.Join(w.project, "c")); err == nil {
		t.Error("c leads to the canary")
	}
	w.checkSafe()
}

// TestLinkStaysInside is the rule of the plan, as a table.
func TestLinkStaysInside(t *testing.T) {
	for _, c := range []struct {
		path, target string
		ok           bool
	}{
		{"l", "x", true},
		{"l", ".", true},
		{"l", "./x/y", true},
		{"l", "..", false},
		{"d/l", "..", true},
		{"d/l", "../x", true},
		{"d/l", "../..", false},
		{"d/e/l", "../../x", true},
		{"d/e/l", "../../../x", false},
		{"l", "x/..", false},
		{"d/l", "x/../y", false},
		{"d/l", "./../x", true},
		{"d/l", "x//y/", true},
		{"d/l", "../x/..", false},
	} {
		if got := linkStaysInside(c.path, c.target); got != c.ok {
			t.Errorf("link %q to %q: %v, want %v", c.path, c.target, got, c.ok)
		}
	}
}

// TestSweepRemovesALinkThroughAHostLink: the plan cannot see through the
// links the project already has. h is the developer's own link to a place
// above the project once d/zz exists; the export makes d/zz and a link a that
// goes through h. a is created first and is dangling, and is removed when
// the links have all been made and the project is looked at again.
func TestSweepRemovesALinkThroughAHostLink(t *testing.T) {
	w := newWorld(t)
	w.symlink("d/zz/..", "h")
	_, res := runCase(t, w, spec{entries: []ExportEntry{
		link("a", "h/outside-secret"),
		{Path: "d", Op: OpAdd, Type: TypeDir, Mode: 0o755},
		link("d/zz", ".."),
	}}, PlanOptions{})
	if _, err := os.Lstat(filepath.Join(w.project, "a")); !os.IsNotExist(err) {
		t.Errorf("the link a is still there: %v", err)
	}
	if len(res.Removed) != 1 || res.Removed[0].Path != "a" || res.Removed[0].Reason != ReasonLinkEscapes || res.Complete() {
		t.Errorf("removed: %+v", res.Removed)
	}
	for _, o := range res.Applied {
		if o.Path == "a" {
			t.Errorf("a is still listed as applied: %+v", res.Applied)
		}
	}
}

// TestSweepOfManyLinks removes thousands of links in one pass: the applied
// list is filtered once, not once per link.
func TestSweepOfManyLinks(t *testing.T) {
	w := newWorld(t)
	w.symlink("d/zz/..", "h")
	entries := []ExportEntry{{Path: "d", Op: OpAdd, Type: TypeDir, Mode: 0o755}, link("d/zz", "..")}
	const n = 3000
	for i := 0; i < n; i++ {
		entries = append(entries, link(fmt.Sprintf("a%05d", i), "h/outside-secret"))
	}
	entries = append(entries, link("kept", "d"))
	_, res := runCase(t, w, spec{entries: entries}, PlanOptions{})
	if len(res.Removed) != n {
		t.Errorf("removed %d links, want %d", len(res.Removed), n)
	}
	if len(res.Applied) != 3 { // d, d/zz, kept
		t.Errorf("applied: %d, want 3", len(res.Applied))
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

// TestSweepOfAReplacedLinkSaysSo: a link that replaced another one and is
// removed when the links are looked at again leaves nothing at its path; the
// old link is not put back, and the outcome says that it is gone.
func TestSweepOfAReplacedLinkSaysSo(t *testing.T) {
	w := newWorld(t)
	w.symlink("old-target", "a")
	w.symlink("d/zz/..", "h")
	imp := []ImportEntry{{Path: "a", Type: TypeSymlink, Mode: 0o777, Target: "old-target"}}
	repl := ExportEntry{Path: "a", Op: OpModify, Type: TypeSymlink, Mode: 0o777, Target: "h/outside-secret"}
	_, res := runCase(t, w, spec{imp: imp, entries: []ExportEntry{
		repl,
		{Path: "d", Op: OpAdd, Type: TypeDir, Mode: 0o755},
		link("d/zz", ".."),
	}}, PlanOptions{})
	if _, err := os.Lstat(filepath.Join(w.project, "a")); !os.IsNotExist(err) {
		t.Errorf("a is still there: %v", err)
	}
	if len(res.Removed) != 1 || !strings.Contains(res.Removed[0].Detail, "replaced link removed") {
		t.Errorf("removed: %+v", res.Removed)
	}
}

// TestSweepReportsALinkThatCannotBeRemoved: a link that leads outside the
// project through two links, and that cannot be removed because the
// directory above it is no longer writable, is reported as failed and is not
// counted as applied. The result is not complete, and no part of it claims
// that the project is as the sandbox left it.
func TestSweepReportsALinkThatCannotBeRemoved(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a directory mode does not stop root")
	}
	w := newWorld(t)
	w.mkdir("d")
	w.symlink("../..", "sub/h")
	v := w.verified(t, spec{
		imp:     []ImportEntry{{Path: "d", Type: TypeDir, Mode: 0o755}},
		entries: []ExportEntry{link("d/a1", "x1/h/outside-secret"), link("d/x1", "../sub")},
	})
	plan, err := v.Plan(w.project, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wantItem(t, plan, "d/a1", ActionLink, "")
	wantItem(t, plan, "d/x1", ActionLink, "")
	dpath := filepath.Join(w.project, "d")
	t.Cleanup(func() { os.Chmod(dpath, 0o755) })
	// The two links are made by the first two entries into d; the third
	// entry is the sweep, which finds a1 leading out.
	entered := 0
	res, err := Apply(t.Context(), plan, ApplyOptions{
		geteuid: func() int { return 1000 },
		between: func(dir *os.Root, name string) {
			if name != "d" {
				return
			}
			if entered++; entered == 3 {
				if err := os.Chmod(dpath, 0o500); err != nil {
					t.Error(err)
				}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if entered < 3 {
		t.Fatalf("the sweep did not enter d (%d entries): the test checks nothing", entered)
	}
	if len(res.Failed) != 1 || res.Failed[0].Path != "d/a1" || !strings.Contains(res.Failed[0].Detail, "still there") {
		t.Errorf("failed: %+v", res.Failed)
	}
	for _, o := range res.Applied {
		if o.Path == "d/a1" {
			t.Errorf("d/a1 is listed as applied: %+v", res.Applied)
		}
	}
	if res.Complete() {
		t.Errorf("the result is complete although a link that leads outside is in the project: %+v", res)
	}
	if got, err := os.ReadFile(filepath.Join(w.project, "d", "a1")); err != nil || string(got) != string(w.canaryB) {
		t.Fatalf("the test did not leave the escaping link in place: %q, %v", got, err)
	}
}
