package changeset

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/camilbenameur/sandmeter/receipt"
)

// ---- sensitive paths ----

// sensitiveSample returns a path that a rule of the table matches.
func sensitiveSample(r Rule) string {
	switch r.Match {
	case MatchComponent:
		return r.Pattern + "/f.txt"
	case MatchBase:
		return strings.NewReplacer("*", "x").Replace(r.Pattern)
	}
	return ""
}

func TestGateTable(t *testing.T) {
	paths := []string{".git/hooks/pre-commit", ".GIT/config", "x/y/.git", ".hg/hgrc", ".svn/entries", "a/.Git/b/c", "git~1/config", ".g\u200bit/config", ".../x", ".git ./x", ".git::$DATA/x"}
	for _, r := range Rules {
		if r.Tier == TierRefused && r.Match != MatchForm {
			paths = append(paths, sensitiveSample(r))
		}
	}
	for _, p := range paths {
		if tier, _ := Classify(p); tier != TierRefused {
			t.Errorf("Classify(%q) = %v, the test sample is not sensitive", p, tier)
			continue
		}
		w := newWorld(t)
		dir := path.Dir(p)
		if dir != "." {
			w.mkdir(dir)
		}
		s := spec{entries: []ExportEntry{fileEntry(p, "x", OpAdd)}, bodies: map[string][]byte{p: []byte("x")}}
		v := w.verified(t, s)
		plan, res := w.apply(t, v, PlanOptions{})
		wantItem(t, plan, p, ActionSkip, ReasonSensitive)
		if len(res.Applied) != 0 {
			t.Errorf("%q applied without being named", p)
		}
		if _, err := os.Lstat(filepath.Join(w.project, filepath.FromSlash(p))); !os.IsNotExist(err) {
			t.Errorf("%q was written: %v", p, err)
		}
		// Named, it is applied; naming a directory above it names it too.
		named := []string{p}
		if dir != "." {
			named = append(named, strings.Split(dir, "/")[0])
		}
		for _, n := range named {
			w2 := newWorld(t)
			if dir != "." {
				w2.mkdir(dir)
			}
			plan2, res2 := w2.apply(t, w2.verified(t, s), PlanOptions{Named: []string{n}})
			wantItem(t, plan2, p, ActionWrite, "")
			if len(res2.Applied) != 1 || w2.read(filepath.FromSlash(p)) != "x" {
				t.Errorf("%q named as %q: %+v", p, n, res2)
			}
		}
	}
}

func TestGateIsNotAPattern(t *testing.T) {
	w := newWorld(t)
	w.mkdir(".git/hooks")
	s := spec{entries: []ExportEntry{fileEntry(".git/hooks/pre-commit", "x", OpAdd)}, bodies: map[string][]byte{".git/hooks/pre-commit": []byte("x")}}
	for _, n := range []string{".git/hooks/*", ".g*", ".git/ho", ".git/hooks/pre", "hooks", ".GIT"} {
		if _, err := w.verified(t, s).Plan(w.project, PlanOptions{Named: []string{n}}); err != nil {
			t.Fatal(err)
		}
		plan, _ := w.apply(t, w.verified(t, s), PlanOptions{Named: []string{n}})
		wantItem(t, plan, ".git/hooks/pre-commit", ActionSkip, ReasonSensitive)
	}
	// Names that are not clean paths are an error, not a wide match.
	if _, err := w.verified(t, s).Plan(w.project, PlanOptions{Named: []string{"../x"}}); err == nil {
		t.Error("an unclean name was accepted")
	}
}

func TestGateSymlinkTargets(t *testing.T) {
	w := newWorld(t)
	w.mkdir("d")
	for _, target := range []string{".git/hooks", "../.git/hooks", "x/.GIT/y", "../AGENTS.md"} {
		plan, _ := w.apply(t, w.verified(t, spec{entries: []ExportEntry{link("d/l", target)}}), PlanOptions{})
		wantItem(t, plan, "d/l", ActionSkip, ReasonSensitive)
		if _, err := os.Lstat(filepath.Join(w.project, "d/l")); !os.IsNotExist(err) {
			t.Errorf("link to %q created", target)
		}
	}
	plan, res := w.apply(t, w.verified(t, spec{entries: []ExportEntry{link("d/l", ".git/hooks")}}), PlanOptions{Named: []string{"d/l"}})
	wantItem(t, plan, "d/l", ActionLink, "")
	if len(res.Applied) != 1 {
		t.Errorf("named link: %+v", res)
	}
	for _, target := range []string{"..", "../x", "./y/z", "sibling.txt", "gitignore"} {
		w2 := newWorld(t)
		w2.mkdir("d")
		plan, _ := w2.apply(t, w2.verified(t, spec{entries: []ExportEntry{link("d/l", target)}}), PlanOptions{})
		if it := find(plan, "d/l"); it.Tier != TierOrdinary {
			t.Errorf("link to %q: tier %v", target, it.Tier)
		}
	}
	w.checkSafe()
}

func TestBuildManifestsAreAppliedAndFlagged(t *testing.T) {
	w := newWorld(t)
	files := []string{"Makefile", "package.json", "go.mod", "Dockerfile", "gitignore", "my.git.txt", ".gitignore", "src.go"}
	s := spec{bodies: map[string][]byte{}}
	for _, f := range files {
		s.entries = append(s.entries, fileEntry(f, "x", OpAdd))
		s.bodies[f] = []byte("x")
	}
	v := w.verified(t, s)
	plan, res := w.apply(t, v, PlanOptions{})
	if len(res.Applied) != len(files) {
		t.Fatalf("applied %d of %d: %+v", len(res.Applied), len(files), res)
	}
	want := map[string]Tier{"Makefile": TierHighlighted, "package.json": TierHighlighted, "go.mod": TierHighlighted, "Dockerfile": TierHighlighted}
	for _, f := range files {
		if got := find(plan, f).Tier; got != want[f] {
			t.Errorf("%s: tier %v, want %v", f, got, want[f])
		}
	}
	sum, err := v.Summarize(w.project)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sum {
		if s.Tier != want[s.Path] {
			t.Errorf("summary of %s: tier %v", s.Path, s.Tier)
		}
	}
}

// ---- parents that are links ----

func parentLinkSpec(w *world) spec {
	w.mkdir(".git")
	w.write(".git/config", "[core]\n")
	w.symlink(".git", "link")
	return spec{
		imp: []ImportEntry{
			{Path: ".git", Type: TypeDir, Mode: 0o755},
			importFile(".git/config", "[core]\n"),
			{Path: "link", Type: TypeSymlink, Mode: 0o777, Target: ".git"},
		},
		entries: []ExportEntry{
			{Path: "link", Op: OpModify, Type: TypeDir, Mode: 0o755},
			{Path: "link/hooks", Op: OpAdd, Type: TypeDir, Mode: 0o755},
			fileEntry("link/hooks/x", "#!/bin/sh\n", OpAdd),
		},
		bodies: map[string][]byte{"link/hooks/x": []byte("#!/bin/sh\n")},
	}
}

func TestParentIsALink(t *testing.T) {
	for name, po := range map[string]PlanOptions{
		"the replacement is in conflict":  {},
		"the replacement is filtered out": {Only: []string{"link/hooks/x"}},
	} {
		w := newWorld(t)
		s := parentLinkSpec(w)
		plan, res := w.apply(t, w.verified(t, s), po)
		if name == "the replacement is in conflict" {
			wantItem(t, plan, "link", ActionConflict, ReasonKind)
		} else {
			wantItem(t, plan, "link", ActionSkip, ReasonNotSelected)
		}
		wantItem(t, plan, "link/hooks", ActionSkip, ReasonParentLink)
		wantItem(t, plan, "link/hooks/x", ActionSkip, ReasonParentLink)
		if len(res.Applied) != 0 {
			t.Errorf("%s: applied %+v", name, res.Applied)
		}
		if _, err := os.Lstat(filepath.Join(w.project, ".git", "hooks")); !os.IsNotExist(err) {
			t.Errorf("%s: .git was written through the link: %v", name, err)
		}
		if got, _ := os.Readlink(filepath.Join(w.project, "link")); got != ".git" {
			t.Errorf("%s: the link is now %q", name, got)
		}
		w.checkSafe()
	}
}

// TestParentIsAPlannedLink: the sandbox's own manifest holds a link and a
// path below it.
func TestParentIsAPlannedLink(t *testing.T) {
	w := newWorld(t)
	plan, res := w.apply(t, w.verified(t, spec{
		entries: []ExportEntry{link("l", "target"), fileEntry("l/x", "x", OpAdd)},
		bodies:  map[string][]byte{"l/x": []byte("x")},
	}), PlanOptions{})
	wantItem(t, plan, "l/x", ActionSkip, ReasonParentLink)
	if len(res.Applied) != 1 {
		t.Errorf("applied: %+v", res.Applied)
	}
	if _, err := os.Lstat(filepath.Join(w.project, "target")); !os.IsNotExist(err) {
		t.Errorf("something was written through the planned link: %v", err)
	}
}

// TestParentLinkSwappedAfterPlan: a directory that becomes a link between the
// plan and the apply is not entered.
func TestParentLinkSwappedAfterPlan(t *testing.T) {
	w := newWorld(t)
	w.mkdir("d")
	v := w.verified(t, spec{
		imp:     []ImportEntry{{Path: "d", Type: TypeDir, Mode: 0o755}},
		entries: []ExportEntry{fileEntry("d/f", "x", OpAdd)},
		bodies:  map[string][]byte{"d/f": []byte("x")},
	})
	plan, err := v.Plan(w.project, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wantItem(t, plan, "d/f", ActionWrite, "")
	if err := os.Remove(filepath.Join(w.project, "d")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(w.sibling, filepath.Join(w.project, "d")); err != nil {
		t.Fatal(err)
	}
	w.planted["d"] = true
	res, err := Apply(t.Context(), plan, ApplyOptions{geteuid: func() int { return 1 }})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Reason != ReasonParentLink {
		t.Errorf("result: %+v", res)
	}
	w.checkSafe()
}

// ---- base check ----

func TestBaseCheck(t *testing.T) {
	modify := func(p, content, base string) ExportEntry {
		e := fileEntry(p, content, OpModify)
		e.BaseSHA256 = sum([]byte(base))
		return e
	}
	w := newWorld(t)
	w.write("edited.txt", "edited on the host")
	w.write("same.txt", "new")
	w.write("added-on-host.txt", "host's own")
	w.write("fine.txt", "old")
	w.write("del-edited.txt", "host version")
	w.write("del-ok.txt", "bye")
	w.mkdir("dir")
	w.write("dir/a", "a")
	w.write("dir/host-new", "host's")
	s := spec{
		imp: []ImportEntry{
			importFile("edited.txt", "old"), importFile("same.txt", "old"), importFile("fine.txt", "old"),
			importFile("gone-on-host.txt", "old"), importFile("del-gone.txt", "x"), importFile("del-edited.txt", "orig"),
			importFile("del-ok.txt", "bye"),
			{Path: "dir", Type: TypeDir, Mode: 0o755}, importFile("dir/a", "a"),
		},
		entries: []ExportEntry{
			modify("edited.txt", "new", "old"),
			modify("same.txt", "new", "old"),
			modify("fine.txt", "new", "old"),
			modify("gone-on-host.txt", "new", "old"),
			fileEntry("added-on-host.txt", "sandbox's", OpAdd),
			fileEntry("fresh.txt", "x", OpAdd),
			{Path: "del-gone.txt", Op: OpDelete, Type: TypeFile, BaseSHA256: sum([]byte("x"))},
			{Path: "del-edited.txt", Op: OpDelete, Type: TypeFile, BaseSHA256: sum([]byte("orig"))},
			{Path: "del-ok.txt", Op: OpDelete, Type: TypeFile, BaseSHA256: sum([]byte("bye"))},
			{Path: "never-imported.txt", Op: OpDelete, Type: TypeFile},
			{Path: "dir", Op: OpDelete, Type: TypeDir},
			{Path: "dir/a", Op: OpDelete, Type: TypeFile, BaseSHA256: sum([]byte("a"))},
		},
		bodies: map[string][]byte{"edited.txt": []byte("new"), "same.txt": []byte("new"), "fine.txt": []byte("new"), "gone-on-host.txt": []byte("new"), "added-on-host.txt": []byte("sandbox's"), "fresh.txt": []byte("x")},
	}
	v := w.verified(t, s)
	plan, res := w.apply(t, v, PlanOptions{})
	wantItem(t, plan, "edited.txt", ActionConflict, ReasonChanged)
	wantItem(t, plan, "same.txt", ActionSkip, ReasonAlreadyApplied)
	wantItem(t, plan, "fine.txt", ActionWrite, "")
	wantItem(t, plan, "gone-on-host.txt", ActionConflict, ReasonMissing)
	wantItem(t, plan, "added-on-host.txt", ActionConflict, ReasonExists)
	wantItem(t, plan, "fresh.txt", ActionWrite, "")
	wantItem(t, plan, "del-gone.txt", ActionSkip, ReasonAlreadyAbsent)
	wantItem(t, plan, "del-edited.txt", ActionConflict, ReasonChanged)
	wantItem(t, plan, "del-ok.txt", ActionDelete, "")
	wantItem(t, plan, "never-imported.txt", ActionSkip, ReasonNotImported)
	if w.read("edited.txt") != "edited on the host" || w.read("added-on-host.txt") != "host's own" || w.read("del-edited.txt") != "host version" {
		t.Error("a file that changed on the host was overwritten or deleted")
	}
	if w.read("fine.txt") != "new" || w.read("fresh.txt") != "x" {
		t.Error("an applicable entry was not applied")
	}
	if _, err := os.Lstat(filepath.Join(w.project, "del-ok.txt")); !os.IsNotExist(err) {
		t.Error("the deletion was not applied")
	}
	if len(res.Kept) != 1 || res.Kept[0].Path != "dir" || res.Kept[0].Reason != ReasonNotEmpty {
		t.Errorf("kept: %+v", res.Kept)
	}
	if _, err := os.Stat(filepath.Join(w.project, "dir", "host-new")); err != nil {
		t.Errorf("the host's file in the kept directory: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(w.project, "dir", "a")); !os.IsNotExist(err) {
		t.Error("dir/a was not deleted")
	}
	if res.Complete() {
		t.Error("an apply with conflicts reports itself complete")
	}
	w.checkSafe()

	// Summarize states for the same cases (the project is as it was left).
	sum2, err := v.Summarize(w.project)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, s := range sum2 {
		states[s.Path] = s.State
	}
	if states["edited.txt"] != StateConflict || states["fine.txt"] != StateApplied || states["fresh.txt"] != StateApplied || states["never-imported.txt"] != StateSkipped {
		t.Errorf("states: %v", states)
	}
}

func TestSummarizeStates(t *testing.T) {
	w := newWorld(t)
	w.write("edited.txt", "edited on the host")
	w.write("fine.txt", "old")
	s := spec{
		imp: []ImportEntry{importFile("edited.txt", "old"), importFile("fine.txt", "old")},
		entries: []ExportEntry{
			func() ExportEntry {
				e := fileEntry("edited.txt", "new", OpModify)
				e.BaseSHA256 = sum([]byte("old"))
				return e
			}(),
			func() ExportEntry {
				e := fileEntry("fine.txt", "new", OpModify)
				e.BaseSHA256 = sum([]byte("old"))
				return e
			}(),
			fileEntry("fresh.txt", "x", OpAdd),
			fileEntry(".git/hooks/pre-commit", "x", OpAdd),
			{Path: "dev", Op: OpAdd, Type: TypeOther, Skipped: SkippedSpecial},
		},
		bodies: map[string][]byte{"edited.txt": []byte("new"), "fine.txt": []byte("new"), "fresh.txt": []byte("x"), ".git/hooks/pre-commit": []byte("x")},
	}
	v := w.verified(t, s)
	got, err := v.Summarize(w.project)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Summary{}
	for _, s := range got {
		by[s.Path] = s
	}
	for p, want := range map[string]string{"edited.txt": StateConflict, "fine.txt": StateApplicable, "fresh.txt": StateApplicable, "dev": StateSkipped} {
		if by[p].State != want {
			t.Errorf("%s: state %s, want %s", p, by[p].State, want)
		}
	}
	// A sensitive path is shown with its tier; its state is judged like any other.
	if h := by[".git/hooks/pre-commit"]; h.Tier != TierRefused || h.Why == "" {
		t.Errorf("the hook: %+v", h)
	}
	if by["fresh.txt"].SHA256 != sum([]byte("x")) || by["fresh.txt"].Size != 1 || by["fresh.txt"].Name != `"fresh.txt"` {
		t.Errorf("fresh.txt: %+v", by["fresh.txt"])
	}
	none, err := v.Summarize("")
	if err != nil || none[0].State != StateUnknown {
		t.Errorf("without a project: %+v, %v", none, err)
	}
}

// ---- write discipline ----

func TestWriteIsANewInode(t *testing.T) {
	w := newWorld(t)
	outside := filepath.Join(w.root, "hardlinked-outside")
	if err := os.WriteFile(outside, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(w.project, "f")); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(filepath.Join(w.project, "f"))
	e := fileEntry("f", "new", OpModify)
	e.BaseSHA256 = sum([]byte("old"))
	_, res := w.apply(t, w.verified(t, spec{imp: []ImportEntry{importFile("f", "old")}, entries: []ExportEntry{e}, bodies: map[string][]byte{"f": []byte("new")}}), PlanOptions{})
	if len(res.Applied) != 1 {
		t.Fatalf("result: %+v", res)
	}
	if got, _ := os.ReadFile(outside); string(got) != "old" {
		t.Errorf("the file outside, hard linked into the project, now holds %q", got)
	}
	after, _ := os.Stat(filepath.Join(w.project, "f"))
	if os.SameFile(before, after) || w.read("f") != "new" {
		t.Error("the project file is not a new inode with the new content")
	}
	if after.Mode() != 0o644 {
		t.Errorf("mode %v", after.Mode())
	}
}

func TestWriteReplacesALinkNotItsTarget(t *testing.T) {
	w := newWorld(t)
	w.symlink("../outside-secret", "f")
	_, res := w.apply(t, w.verified(t, spec{
		imp:     []ImportEntry{{Path: "f", Type: TypeSymlink, Mode: 0o777, Target: "../outside-secret"}},
		entries: []ExportEntry{fileEntry("f", "new", OpModify)},
		bodies:  map[string][]byte{"f": []byte("new")},
	}), PlanOptions{})
	if len(res.Applied) != 1 {
		t.Fatalf("result: %+v", res)
	}
	fi, err := os.Lstat(filepath.Join(w.project, "f"))
	if err != nil || !fi.Mode().IsRegular() || w.read("f") != "new" {
		t.Errorf("f: %v, %v", fi, err)
	}
	w.checkSafe()
}

func TestAddOverALinkIsAConflict(t *testing.T) {
	w := newWorld(t)
	w.symlink("../outside-secret", "f")
	plan, res := w.apply(t, w.verified(t, spec{
		entries: []ExportEntry{fileEntry("f", "new", OpAdd)},
		bodies:  map[string][]byte{"f": []byte("new")},
	}), PlanOptions{})
	wantItem(t, plan, "f", ActionConflict, ReasonExists)
	if len(res.Applied) != 0 {
		t.Errorf("applied: %+v", res)
	}
	w.checkSafe()
}

// TestAddNeverReplaces: a file that appears between the plan and the apply is
// not replaced by an addition.
func TestAddNeverReplaces(t *testing.T) {
	w := newWorld(t)
	v := w.verified(t, spec{entries: []ExportEntry{fileEntry("f", "sandbox", OpAdd)}, bodies: map[string][]byte{"f": []byte("sandbox")}})
	plan, err := v.Plan(w.project, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	w.write("f", "the host's, written after the plan")
	res, err := Apply(t.Context(), plan, ApplyOptions{geteuid: func() int { return 1 }})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Conflicts) != 1 || w.read("f") != "the host's, written after the plan" {
		t.Errorf("result: %+v, content %q", res, w.read("f"))
	}
	leftovers, _ := filepath.Glob(filepath.Join(w.project, ".sandmeter-apply-*"))
	if len(leftovers) != 0 {
		t.Errorf("temporary files left: %v", leftovers)
	}
}

// TestModifyRechecksBeforeTheRename: a file edited between the plan and the
// apply is kept.
func TestModifyRechecksBeforeTheRename(t *testing.T) {
	w := newWorld(t)
	w.write("f", "old")
	e := fileEntry("f", "new", OpModify)
	e.BaseSHA256 = sum([]byte("old"))
	v := w.verified(t, spec{imp: []ImportEntry{importFile("f", "old")}, entries: []ExportEntry{e}, bodies: map[string][]byte{"f": []byte("new")}})
	plan, _ := v.Plan(w.project, PlanOptions{})
	w.write("f", "edited after the plan")
	res, err := Apply(t.Context(), plan, ApplyOptions{geteuid: func() int { return 1 }})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Conflicts) != 1 || w.read("f") != "edited after the plan" {
		t.Errorf("result: %+v, content %q", res, w.read("f"))
	}
	leftovers, _ := filepath.Glob(filepath.Join(w.project, ".sandmeter-apply-*"))
	if len(leftovers) != 0 {
		t.Errorf("temporary files left: %v", leftovers)
	}
}

// TestDeleteRechecksBeforeTheUnlink: a file edited between the plan and the
// apply is not deleted.
func TestDeleteRechecksBeforeTheUnlink(t *testing.T) {
	w := newWorld(t)
	w.write("f", "old")
	v := w.verified(t, spec{imp: []ImportEntry{importFile("f", "old")}, entries: []ExportEntry{{Path: "f", Op: OpDelete, Type: TypeFile, BaseSHA256: sum([]byte("old"))}}})
	plan, _ := v.Plan(w.project, PlanOptions{})
	wantItem(t, plan, "f", ActionDelete, "")
	w.write("f", "edited after the plan")
	res, err := Apply(t.Context(), plan, ApplyOptions{geteuid: func() int { return 1 }})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Conflicts) != 1 || w.read("f") != "edited after the plan" {
		t.Errorf("result: %+v", res)
	}
}

func TestLinkReplacement(t *testing.T) {
	w := newWorld(t)
	w.symlink("old-target", "l")
	w.symlink("old-target", "esc")
	imp := []ImportEntry{
		{Path: "l", Type: TypeSymlink, Mode: 0o777, Target: "old-target"},
		{Path: "esc", Type: TypeSymlink, Mode: 0o777, Target: "old-target"},
	}
	mod := func(p, target string) ExportEntry {
		return ExportEntry{Path: p, Op: OpModify, Type: TypeSymlink, Mode: 0o777, Target: target}
	}
	// h is the developer's own link to the directory above the project.
	w.symlink("..", "h")
	_, res := w.apply(t, w.verified(t, spec{imp: imp, entries: []ExportEntry{mod("l", "new-target"), mod("esc", "h/outside-secret")}}), PlanOptions{})
	if got, _ := os.Readlink(filepath.Join(w.project, "l")); got != "new-target" {
		t.Errorf("l -> %q", got)
	}
	// The replacement that leaves the project is refused, and the old link stays.
	if got, _ := os.Readlink(filepath.Join(w.project, "esc")); got != "old-target" {
		t.Errorf("esc -> %q", got)
	}
	if len(res.Removed) != 1 || res.Removed[0].Path != "esc" {
		t.Errorf("removed: %+v", res.Removed)
	}
	w.checkSafe()
}

// TestSwappedStream: another body is written into the spool file after
// Verify. Apply stops, and the target keeps its old content.
func TestSwappedStream(t *testing.T) {
	w := newWorld(t)
	w.write("f", "old")
	e := fileEntry("f", "new1", OpModify)
	e.BaseSHA256 = sum([]byte("old"))
	b := w.build(t, spec{imp: []ImportEntry{importFile("f", "old")}, entries: []ExportEntry{e, fileEntry("g", "gggg", OpAdd)}, bodies: map[string][]byte{"f": []byte("new1"), "g": []byte("gggg")}})
	sp := NewSpool(filepath.Join(t.TempDir(), "spool"))
	saveSet(t, sp, w, b, 1)
	set, err := sp.Open(w.session, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	_, pub := testKey()
	v, err := Verify(set, pub, receipt.OriginPinned, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := v.Plan(w.project, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	streamPath := filepath.Join(SpoolSessionDir(sp.Path(), w.session), SpoolStreamFile(1))
	data, _ := os.ReadFile(streamPath)
	if !bytes.Contains(data, []byte("new1")) {
		t.Fatal("test setup: the body is not in the stream")
	}
	if err := os.WriteFile(streamPath, bytes.Replace(data, []byte("new1"), []byte("EVIL"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Apply(t.Context(), plan, ApplyOptions{geteuid: func() int { return 1 }})
	if !errors.Is(err, ErrSpoolChanged) {
		t.Fatalf("Apply: %v", err)
	}
	if w.read("f") != "old" {
		t.Errorf("f holds %q", w.read("f"))
	}
	if _, err := os.Lstat(filepath.Join(w.project, "g")); !os.IsNotExist(err) {
		t.Errorf("g was written after the stop: %v", err)
	}
	leftovers, _ := filepath.Glob(filepath.Join(w.project, ".sandmeter-apply-*"))
	if len(leftovers) != 0 {
		t.Errorf("temporary files left: %v", leftovers)
	}

	// A swap of the manifest is stopped before anything is written.
	other := w.build(t, spec{entries: []ExportEntry{fileEntry("h", "x", OpAdd)}, bodies: map[string][]byte{"h": []byte("x")}})
	if err := os.WriteFile(streamPath, other.stream, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(t.Context(), plan, ApplyOptions{geteuid: func() int { return 1 }}); !errors.Is(err, ErrSpoolChanged) {
		t.Errorf("a swapped manifest: %v", err)
	}
}

func TestRootIsRefused(t *testing.T) {
	w := newWorld(t)
	v := w.verified(t, spec{entries: []ExportEntry{fileEntry("f", "x", OpAdd)}, bodies: map[string][]byte{"f": []byte("x")}})
	plan, _ := v.Plan(w.project, PlanOptions{})
	_, err := Apply(t.Context(), plan, ApplyOptions{geteuid: func() int { return 0 }})
	if !errors.Is(err, ErrRoot) {
		t.Fatalf("Apply as root: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(w.project, "f")); !os.IsNotExist(err) {
		t.Error("something was written before the refusal")
	}
	res, err := Apply(t.Context(), plan, ApplyOptions{AllowRoot: true, geteuid: func() int { return 0 }})
	if err != nil || len(res.Applied) != 1 {
		t.Errorf("Apply with AllowRoot: %+v, %v", res, err)
	}
}

func TestApplyStopsWhenCancelled(t *testing.T) {
	w := newWorld(t)
	v := w.verified(t, spec{entries: []ExportEntry{{Path: "d", Op: OpAdd, Type: TypeDir, Mode: 0o755}}})
	plan, _ := v.Plan(w.project, PlanOptions{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Apply(ctx, plan, ApplyOptions{geteuid: func() int { return 1 }}); !errors.Is(err, context.Canceled) {
		t.Errorf("Apply: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(w.project, "d")); !os.IsNotExist(err) {
		t.Error("a directory was created after the cancel")
	}
}

func TestApplyFullChangeSet(t *testing.T) {
	w := newWorld(t)
	w.write("keep.txt", "old")
	w.write("gone.txt", "bye")
	w.mkdir("d")
	b := sampleSpec(w)
	_, res := w.apply(t, w.verified(t, b), PlanOptions{})
	if w.read("new.txt") != "hello" || w.read("keep.txt") != "new content" {
		t.Error("files not applied")
	}
	if _, err := os.Lstat(filepath.Join(w.project, "gone.txt")); !os.IsNotExist(err) {
		t.Error("gone.txt not deleted")
	}
	if got, _ := os.Readlink(filepath.Join(w.project, "ln")); got != "new.txt" {
		t.Errorf("ln -> %q", got)
	}
	if fi, err := os.Stat(filepath.Join(w.project, "dir2")); err != nil || !fi.IsDir() {
		t.Errorf("dir2: %v", err)
	}
	if len(res.Applied) != 5 || len(res.Skipped) != 1 || res.Skipped[0].Reason != ReasonSpecial {
		t.Errorf("result: %+v", res)
	}
	// Applying again leaves everything as it is, and says so.
	_, res2 := w.apply(t, w.verified(t, b), PlanOptions{})
	if len(res2.Applied) != 0 || len(res2.Conflicts) != 0 {
		t.Errorf("second apply: %+v", res2)
	}
}

func TestOnlyFilter(t *testing.T) {
	w := newWorld(t)
	w.mkdir("keep")
	s := spec{
		entries: []ExportEntry{
			{Path: "a", Op: OpAdd, Type: TypeDir, Mode: 0o755},
			fileEntry("a/x", "x", OpAdd), fileEntry("a/y", "y", OpAdd), fileEntry("b", "b", OpAdd),
		},
		bodies: map[string][]byte{"a/x": []byte("x"), "a/y": []byte("y"), "b": []byte("b")},
	}
	plan, _ := w.apply(t, w.verified(t, s), PlanOptions{Only: []string{"a/x"}})
	wantItem(t, plan, "a", ActionMkdir, "")
	wantItem(t, plan, "a/x", ActionWrite, "")
	wantItem(t, plan, "a/y", ActionSkip, ReasonNotSelected)
	wantItem(t, plan, "b", ActionSkip, ReasonNotSelected)
	if w.read("a/x") != "x" {
		t.Error("a/x not written")
	}
}

// ---- review helpers ----

func TestReadBody(t *testing.T) {
	w := newWorld(t)
	big := strings.Repeat("x", 100)
	v := w.verified(t, spec{
		entries: []ExportEntry{
			fileEntry("text.txt", "héllo\n", OpAdd), fileEntry("bin", "a\x00b", OpAdd), fileEntry("latin", "caf\xe9", OpAdd),
			fileEntry("big.txt", big, OpAdd), link("l", "text.txt"), {Path: "gone", Op: OpDelete, Type: TypeFile},
			{Path: "dev", Op: OpAdd, Type: TypeOther, Skipped: SkippedSpecial},
		},
		bodies: map[string][]byte{"text.txt": []byte("héllo\n"), "bin": []byte("a\x00b"), "latin": []byte("caf\xe9"), "big.txt": []byte(big)},
	})
	if b, err := v.ReadBody("text.txt", 0); err != nil || string(b) != "héllo\n" {
		t.Errorf("text: %q, %v", b, err)
	}
	for path, want := range map[string]error{"bin": ErrNotText, "latin": ErrNotText, "l": ErrNoBody, "gone": ErrNoBody, "dev": ErrNoBody, "absent": ErrNoBody} {
		if _, err := v.ReadBody(path, 0); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", path, err, want)
		}
	}
	if _, err := v.ReadBody("big.txt", 50); !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversized: %v", err)
	}
	if b, err := v.ReadBody("big.txt", 100); err != nil || len(b) != 100 {
		t.Errorf("at the limit: %d, %v", len(b), err)
	}
}

func TestMaterialize(t *testing.T) {
	w := newWorld(t)
	exe := fileEntry("bin/run", "#!/bin/sh\n", OpAdd)
	exe.Mode = 0o755
	v := w.verified(t, spec{
		entries: []ExportEntry{{Path: "bin", Op: OpAdd, Type: TypeDir, Mode: 0o755}, exe, fileEntry(".git/hooks/x", "h", OpAdd), link("l", "../outside-secret"), {Path: "gone", Op: OpDelete, Type: TypeFile}},
		bodies:  map[string][]byte{"bin/run": []byte("#!/bin/sh\n"), ".git/hooks/x": []byte("h")},
	})
	dir := t.TempDir()
	n, skipped, err := v.Materialize(dir, nil)
	if err != nil || n != 1 {
		t.Fatalf("Materialize = %d, %v", n, err)
	}
	// A path that a tool would obey as soon as it looked at the directory is
	// not written: the directory is for diffing, not for entering.
	if len(skipped) != 1 || skipped[0].Path != ".git/hooks/x" || skipped[0].Reason != ReasonSensitive {
		t.Errorf("skipped: %+v", skipped)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".git")); !os.IsNotExist(err) {
		t.Errorf(".git was written: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "bin/run")); string(b) != "#!/bin/sh\n" {
		t.Errorf("bin/run: %q", b)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "bin/run")); fi.Mode().Perm() != 0o755 {
		t.Errorf("mode %v", fi.Mode())
	}
	if _, err := os.Lstat(filepath.Join(dir, "l")); !os.IsNotExist(err) {
		t.Error("a link was materialized")
	}
	if _, _, err := v.Materialize(dir, nil); err == nil {
		t.Error("Materialize into a directory that is not empty")
	}
	// Named, as for the apply, the path is written.
	dir2 := t.TempDir()
	n, skipped, err = v.Materialize(dir2, []string{".git/hooks/x"})
	if err != nil || n != 2 || len(skipped) != 0 {
		t.Errorf("named: %d, %+v, %v", n, skipped, err)
	}
	if _, _, err := v.Materialize(t.TempDir(), []string{"../x"}); err == nil {
		t.Error("an unclean named path was accepted")
	}
	w.checkSafe()
}

// TestMaterializeRefusesTheTiersOfTheGate: every kind of path the gate
// refuses stays out of the tree, with .git/config (a core.fsmonitor there
// runs a command at the next "git status") first among them.
func TestMaterializeRefusesTheTiersOfTheGate(t *testing.T) {
	w := newWorld(t)
	paths := []string{".git/config", ".git/hooks/pre-commit", "sub/.git/config", ".claude/settings.json", ".envrc", ".vscode/tasks.json", ".hg/hgrc"}
	var entries []ExportEntry
	bodies := map[string][]byte{}
	for _, p := range paths {
		entries = append(entries, fileEntry(p, "x", OpAdd))
		bodies[p] = []byte("x")
	}
	entries = append(entries, fileEntry("main.go", "x", OpAdd))
	bodies["main.go"] = []byte("x")
	v := w.verified(t, spec{entries: entries, bodies: bodies})
	dir := t.TempDir()
	n, skipped, err := v.Materialize(dir, nil)
	if err != nil || n != 1 || len(skipped) != len(paths) {
		t.Fatalf("Materialize = %d, %d skipped, %v", n, len(skipped), err)
	}
	var found []string
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			found = append(found, p)
		}
		return nil
	})
	if len(found) != 1 || filepath.Base(found[0]) != "main.go" {
		t.Errorf("the tree holds %v", found)
	}
}

// ---- source rules ----

// TestNoTruncate: no file of the package opens a file with O_TRUNC, or
// writes into an inode that exists through os.WriteFile or os.Create. A file
// is always a new inode.
func TestNoTruncate(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{"O_TRUNC", "os.Create(", "os.WriteFile(", "Root.WriteFile", ".WriteFile("} {
			for i, line := range strings.Split(string(src), "\n") {
				if strings.Contains(line, banned) && !strings.HasPrefix(strings.TrimSpace(line), "//") {
					t.Errorf("%s:%d uses %s: %s", f, i+1, banned, strings.TrimSpace(line))
				}
			}
		}
	}
}

// TestImportClosure: the package links into the unprivileged client, so the
// engine, the backends, the service, the image and untar code and the
// registry client are not in its closure.
func TestImportClosure(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list: %v: %s", err, stderr.String())
	}
	for _, dep := range strings.Fields(out.String()) {
		for _, banned := range []string{"internal/engine", "internal/backend", "internal/serve", "internal/image", "internal/untar", "internal/layers", "internal/state", "internal/differ", "internal/hidden", "go-containerregistry", "netlink"} {
			if strings.Contains(dep, banned) {
				t.Errorf("the closure holds %s", dep)
			}
		}
		if strings.Contains(dep, "sandmeter/") && !strings.HasSuffix(dep, "/internal/ids") && !strings.HasSuffix(dep, "/receipt") && !strings.HasSuffix(dep, "/internal/changeset") {
			t.Errorf("the closure holds %s: only ids and receipt are expected", dep)
		}
	}
}

// TestNamingADirectoryDoesNotAuthoriseALinkToASensitivePath: a link that is
// sensitive only because of its target is let through by naming the link or
// the path it leads to, exactly, and not by naming a directory above it: the
// person who names docs has not been shown a link to .git/hooks.
func TestNamingADirectoryDoesNotAuthoriseALinkToASensitivePath(t *testing.T) {
	for _, c := range []struct {
		named string
		ok    bool
	}{
		{"docs", false},
		{".git", false},
		{"docs/x", true},
		{".git/hooks", true},
		{"docs/y", false},
	} {
		w := newWorld(t)
		w.mkdir("docs")
		v := w.verified(t, spec{entries: []ExportEntry{link("docs/x", "../.git/hooks")}})
		plan, res := w.apply(t, v, PlanOptions{Named: []string{c.named}})
		if c.ok {
			wantItem(t, plan, "docs/x", ActionLink, "")
			if len(res.Applied) != 1 {
				t.Errorf("named %q: %+v", c.named, res)
			}
		} else {
			wantItem(t, plan, "docs/x", ActionSkip, ReasonSensitive)
			if _, err := os.Lstat(filepath.Join(w.project, "docs", "x")); !os.IsNotExist(err) {
				t.Errorf("named %q: the link was created: %v", c.named, err)
			}
		}
	}
	// A link whose own path is sensitive keeps the rule of directories.
	w := newWorld(t)
	w.mkdir(".git/hooks")
	plan, _ := w.apply(t, w.verified(t, spec{entries: []ExportEntry{link(".git/hooks/l", "x")}}), PlanOptions{Named: []string{".git"}})
	wantItem(t, plan, ".git/hooks/l", ActionLink, "")
}

// TestReadBodyHasACeiling: the limit a caller passes is clamped, so that a
// huge number cannot make ReadBody hold a huge body. A body above the
// ceiling is refused whatever the caller asked for; one at the ceiling is
// returned.
func TestReadBodyHasACeiling(t *testing.T) {
	w := newWorld(t)
	over := strings.Repeat("x", MaxBodyLimit+1)
	at := strings.Repeat("y", MaxBodyLimit)
	v := w.verified(t, spec{
		entries: []ExportEntry{fileEntry("over.txt", over, OpAdd), fileEntry("at.txt", at, OpAdd)},
		bodies:  map[string][]byte{"over.txt": []byte(over), "at.txt": []byte(at)},
	})
	for _, max := range []int64{1 << 40, math.MaxInt64, MaxBodyLimit + 1} {
		if _, err := v.ReadBody("over.txt", max); !errors.Is(err, ErrTooLarge) {
			t.Errorf("max %d: %v, want ErrTooLarge", max, err)
		}
		if b, err := v.ReadBody("at.txt", max); err != nil || len(b) != MaxBodyLimit {
			t.Errorf("max %d: %d bytes, %v", max, len(b), err)
		}
	}
}

// noHardLinks plays a filesystem that refuses hard links (FUSE, SMB, vfat, or
// a kernel that restricts them).
func noHardLinks(*os.Root, string, string) error { return syscall.EPERM }

// TestAdditionWithoutHardLinksNeverReplaces: on a filesystem without hard
// links the name is claimed before the rename, so a file that a program
// creates at that name at the worst moment, just before the rename, is not
// overwritten: the name is already taken, and the creation fails.
func TestAdditionWithoutHardLinksNeverReplaces(t *testing.T) {
	w := newWorld(t)
	v := w.verified(t, spec{entries: []ExportEntry{fileEntry("f", "sandbox", OpAdd)}, bodies: map[string][]byte{"f": []byte("sandbox")}})
	plan, err := v.Plan(w.project, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	res, err := Apply(t.Context(), plan, ApplyOptions{
		geteuid: func() int { return 1 },
		link:    noHardLinks,
		beforeRename: func(dir *os.Root, name string) {
			called = true
			f, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err == nil {
				f.Write([]byte("the host's, written at the worst moment"))
				f.Close()
				t.Errorf("a file was created at a name that the apply had to hold")
			} else if !errors.Is(err, fs.ErrExist) {
				t.Errorf("creating the name: %v", err)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("the fallback was not taken: the test checks nothing")
	}
	if len(res.Applied) != 1 || w.read("f") != "sandbox" {
		t.Errorf("result: %+v, content %q", res, w.read("f"))
	}
	leftovers, _ := filepath.Glob(filepath.Join(w.project, ".sandmeter-apply-*"))
	if len(leftovers) != 0 {
		t.Errorf("temporary files left: %v", leftovers)
	}
}

// TestAdditionWithoutHardLinksSeesATakenName: a name that is taken before the
// apply, by a file or by a link, is a conflict and is left as it is.
func TestAdditionWithoutHardLinksSeesATakenName(t *testing.T) {
	w := newWorld(t)
	v := w.verified(t, spec{entries: []ExportEntry{fileEntry("f", "sandbox", OpAdd), fileEntry("g", "sandbox", OpAdd)}, bodies: map[string][]byte{"f": []byte("sandbox"), "g": []byte("sandbox")}})
	plan, err := v.Plan(w.project, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	w.write("f", "the host's")
	w.symlink(w.canary, "g")
	res, err := Apply(t.Context(), plan, ApplyOptions{geteuid: func() int { return 1 }, link: noHardLinks})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Conflicts) != 2 || len(res.Applied) != 0 || w.read("f") != "the host's" {
		t.Errorf("result: %+v", res)
	}
	if got, err := os.Readlink(filepath.Join(w.project, "g")); err != nil || got != w.canary {
		t.Errorf("the link at g: %q, %v", got, err)
	}
	leftovers, _ := filepath.Glob(filepath.Join(w.project, ".sandmeter-apply-*"))
	if len(leftovers) != 0 {
		t.Errorf("temporary files left: %v", leftovers)
	}
	w.checkSafe()
}

// TestSummarizeImportedLearnsNothingOfPathsThatWereNotImported: the sandbox
// names .env, which the import left out, and a directory the project has and
// the import did not hold. Summarize answers for them, since it is for the
// person at the terminal; SummarizeImported, for a tool that an agent drives,
// does not look at them at all, and still judges what was imported.
func TestSummarizeImportedLearnsNothingOfPathsThatWereNotImported(t *testing.T) {
	w := newWorld(t)
	w.write("kept.txt", "old")
	w.write(".env", "TOKEN=1\n")
	w.mkdir("private")
	e := fileEntry("kept.txt", "new", OpModify)
	e.BaseSHA256 = sum([]byte("old"))
	v := w.verified(t, spec{
		imp:     []ImportEntry{importFile("kept.txt", "old")},
		entries: []ExportEntry{e, fileEntry(".env", "TOKEN=1\n", OpAdd), fileEntry("private/x", "x", OpAdd), fileEntry("fresh", "x", OpAdd)},
		bodies:  map[string][]byte{"kept.txt": []byte("new"), ".env": []byte("TOKEN=1\n"), "private/x": []byte("x"), "fresh": []byte("x")},
	})
	full, err := v.Summarize(w.project)
	if err != nil {
		t.Fatal(err)
	}
	limited, err := v.SummarizeImported(w.project)
	if err != nil {
		t.Fatal(err)
	}
	state := func(list []Summary, path string) Summary {
		for _, s := range list {
			if s.Path == path {
				return s
			}
		}
		t.Fatalf("no entry %s", path)
		return Summary{}
	}
	if s := state(full, ".env"); s.State != StateApplied {
		t.Fatalf("the plain form does not show the oracle the test is about: %+v", s)
	}
	for _, p := range []string{".env", "private/x", "fresh"} {
		if s := state(limited, p); s.State != StateUnknown || s.Reason != "" {
			t.Errorf("%s: %+v", p, s)
		}
	}
	if s := state(limited, "kept.txt"); s.State != StateApplicable {
		t.Errorf("an imported path is still judged: %+v", s)
	}
	for i := range full {
		if limited[i].Path != full[i].Path || limited[i].SHA256 != full[i].SHA256 || limited[i].Size != full[i].Size {
			t.Errorf("the listing differs apart from the state: %+v and %+v", limited[i], full[i])
		}
	}
}
