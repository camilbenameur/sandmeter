package workspace

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/receipt"
)

const sessionID = "0123456789abcdef0123456789abcdef"

// recorder is an ExportSink that remembers what it was given.
type recorder struct {
	manifest changeset.Export
	begun    bool
	ended    bool
	order    []string
	bodies   map[string]string
	failBody error
}

func (r *recorder) Begin(m changeset.Export) error {
	r.begun, r.manifest, r.bodies = true, m, map[string]string{}
	return nil
}

func (r *recorder) Body(path string, size int64, rd io.Reader) error {
	if r.failBody != nil {
		return r.failBody
	}
	b, err := io.ReadAll(rd)
	if err != nil {
		return err
	}
	if int64(len(b)) != size {
		return errors.New("the body is not size bytes long")
	}
	r.order = append(r.order, path)
	r.bodies[path] = string(b)
	return nil
}

func (r *recorder) End() error { r.ended = true; return nil }

// world is an imported project and an upper layer of a session over it.
type world struct {
	t        *testing.T
	imported changeset.Import
	upper    string
	diff     receipt.DiffV2
}

func newWorld(t *testing.T) *world {
	t.Helper()
	p, _ := mustPack(t, sample(t), Options{})
	m, err := p.Manifest, error(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, imported: m, upper: t.TempDir()}
	w.diff = receipt.DiffV2{
		Base:    receipt.DiffBaseV2{Kind: receipt.BaseImage},
		Status:  receipt.DiffComplete,
		Reasons: []string{},
		Entries: []receipt.DiffEntryV2{},
		Counts:  receipt.DiffCountsV2{Exact: true},
	}
	return w
}

func (w *world) add(e receipt.DiffEntryV2) {
	if e.Xattrs == nil {
		e.Xattrs = []string{}
	}
	if !e.PathEscaped {
		e.Path, e.PathEscaped = receipt.EscapeName(e.Path)
	}
	w.diff.Entries = append(w.diff.Entries, e)
	switch e.Op {
	case receipt.OpAdd:
		w.diff.Counts.Added++
	case receipt.OpModify:
		w.diff.Counts.Modified++
	case receipt.OpDelete:
		w.diff.Counts.Deleted++
	case receipt.OpOpaque:
		w.diff.Counts.Opaque++
	}
}

// file writes a file in the upper and lists it in the diff.
func (w *world) file(rel, op, content string, mode os.FileMode) {
	w.t.Helper()
	write(w.t, filepath.Join(w.upper, Dir), rel, content, mode)
	w.add(receipt.DiffEntryV2{Path: Dir + "/" + rel, Op: op, Type: receipt.TypeFile, Mode: uint32(mode), Size: int64(len(content)), SHA256: hashOf(content), Nlink: 1})
}

func (w *world) dir(rel, op string, mode os.FileMode) {
	w.t.Helper()
	mkdir(w.t, filepath.Join(w.upper, Dir), rel, mode)
	w.add(receipt.DiffEntryV2{Path: Dir + "/" + rel, Op: op, Type: receipt.TypeDir, Mode: uint32(mode)})
}

func (w *world) link(rel, op, target string) {
	w.t.Helper()
	symlink(w.t, filepath.Join(w.upper, Dir), rel, target)
	w.add(receipt.DiffEntryV2{Path: Dir + "/" + rel, Op: op, Type: receipt.TypeSymlink, Mode: 0o777, Target: target, Nlink: 1})
}

func (w *world) whiteout(rel, typ string) {
	w.t.Helper()
	mknodWhiteout(w.t, filepath.Join(w.upper, Dir, rel))
	w.add(receipt.DiffEntryV2{Path: Dir + "/" + rel, Op: receipt.OpDelete, Type: typ})
}

func (w *world) export(opt func(*ExportInput)) (*Exported, *recorder, error) {
	w.t.Helper()
	in := ExportInput{Session: sessionID, Upper: w.upper, Diff: w.diff, Imported: w.imported}
	if opt != nil {
		opt(&in)
	}
	rec := &recorder{}
	ex, err := Export(context.Background(), in, rec)
	return ex, rec, err
}

func (w *world) mustExport(opt func(*ExportInput)) (*Exported, *recorder) {
	w.t.Helper()
	ex, rec, err := w.export(opt)
	if err != nil {
		w.t.Fatalf("Export: %v", err)
	}
	if err := ex.Manifest.Validate(); err != nil {
		w.t.Fatalf("the manifest is not valid: %v", err)
	}
	if !rec.begun || !rec.ended {
		w.t.Fatalf("sink begun %v ended %v", rec.begun, rec.ended)
	}
	return ex, rec
}

// summary lists "op type path[ skipped]" for each entry.
func summary(m changeset.Export) map[string]string {
	out := map[string]string{}
	for _, e := range m.Entries {
		name := e.Path
		if e.PathEscaped {
			name = "escaped:" + e.Path
		}
		if e.PathSHA256 != "" {
			name = "long:" + e.PathSHA256[:8]
		}
		s := e.Op + " " + e.Type
		if e.Skipped != "" {
			s += " skipped=" + e.Skipped
		}
		out[name] = s
	}
	return out
}

func wantSummary(t *testing.T, m changeset.Export, want map[string]string) {
	t.Helper()
	got := summary(m)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	for k, v := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected entry %s: %s", k, v)
		}
	}
}

func TestExportChangesAndTheirBodies(t *testing.T) {
	w := newWorld(t)
	// Copied up and not changed: left out.
	w.file("README.md", receipt.OpModify, "hello\n", 0o644)
	w.file("src/main.go", receipt.OpModify, "package main // edited\n", 0o644)
	w.file("new/file.txt", receipt.OpAdd, "brand new", 0o755)
	w.dir("new", receipt.OpAdd, 0o755)
	w.link("link", receipt.OpModify, "src/util/util.go")
	w.link("fresh", receipt.OpAdd, "README.md")
	// A mode change alone is a modification, with a body.
	w.file("bin/run.sh", receipt.OpModify, "#!/bin/sh\n", 0o644)
	// Same link, same directory mode: copied up, left out.
	w.link("dangling", receipt.OpModify, "nowhere")
	w.dir("src", receipt.OpModify, 0o755)
	w.whiteout("empty/.keep", receipt.TypeFile)
	// A deletion of a path that was never imported is absent.
	w.whiteout("never-imported.txt", receipt.TypeFile)

	ex, rec := w.mustExport(nil)
	m := ex.Manifest
	wantSummary(t, m, map[string]string{
		"src/main.go":  "modify file",
		"new":          "add dir",
		"new/file.txt": "add file",
		"link":         "modify symlink",
		"fresh":        "add symlink",
		"bin/run.sh":   "modify file",
		"empty/.keep":  "delete file",
	})
	if m.Status != changeset.StatusComplete || m.Omitted != 0 || len(m.Reasons) != 0 {
		t.Errorf("status %s reasons %v omitted %d", m.Status, m.Reasons, m.Omitted)
	}
	if m.WorkspaceManifestSHA256 != mustHash(t, w.imported) || m.Session != sessionID {
		t.Errorf("manifest header: %+v", m)
	}
	byPath := map[string]changeset.ExportEntry{}
	for _, e := range m.Entries {
		byPath[e.Path] = e
	}
	base := entryAt(t, w.imported, "src/main.go")
	if e := byPath["src/main.go"]; e.BaseSHA256 != base.SHA256 || e.SHA256 != hashOf("package main // edited\n") || e.Size != 23 {
		t.Errorf("src/main.go: %+v", e)
	}
	if e := byPath["empty/.keep"]; e.BaseSHA256 != entryAt(t, w.imported, "empty/.keep").SHA256 || e.Mode != 0o600 {
		t.Errorf("deletion: %+v", e)
	}
	if e := byPath["link"]; e.Target != "src/util/util.go" || e.BaseSHA256 != "" {
		t.Errorf("link: %+v", e)
	}
	if e := byPath["new/file.txt"]; e.Mode != 0o755 || e.BaseSHA256 != "" {
		t.Errorf("new file: %+v", e)
	}
	// Bodies come in the order of the manifest, one per regular file.
	if strings.Join(rec.order, " ") != "bin/run.sh new/file.txt src/main.go" {
		t.Errorf("bodies in the order %v", rec.order)
	}
	if rec.bodies["src/main.go"] != "package main // edited\n" || rec.bodies["new/file.txt"] != "brand new" {
		t.Errorf("bodies %v", rec.bodies)
	}
	if h, err := m.Hash(); err != nil || h != ex.ManifestSHA256 {
		t.Errorf("hash %s %v, want %s", h, err, ex.ManifestSHA256)
	}
	if rec.manifest.Session != m.Session || len(rec.manifest.Entries) != len(m.Entries) {
		t.Error("the sink was given another manifest")
	}
}

func mustHash(t *testing.T, m changeset.Import) string {
	t.Helper()
	h, err := m.Hash()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestExportDeletedAndOpaqueDirectoriesAreExpanded(t *testing.T) {
	w := newWorld(t)
	// src is deleted: itself and everything the import holds below it.
	w.whiteout("src", receipt.TypeDir)
	ex, _ := w.mustExport(nil)
	wantSummary(t, ex.Manifest, map[string]string{
		"src":              "delete dir",
		"src/main.go":      "delete file",
		"src/util":         "delete dir",
		"src/util/util.go": "delete file",
	})
	for _, e := range ex.Manifest.Entries {
		if e.Path == "src/util/util.go" && e.BaseSHA256 != entryAt(t, w.imported, e.Path).SHA256 {
			t.Errorf("the base hash of %s: %q", e.Path, e.BaseSHA256)
		}
	}

	// bin is opaque and holds a re-created run.sh (changed) and nothing else.
	w = newWorld(t)
	w.dir("src", receipt.OpOpaque, 0o755)
	w.file("src/main.go", receipt.OpAdd, "package main\n", 0o644)
	w.file("src/extra.go", receipt.OpAdd, "package main // extra\n", 0o644)
	ex, rec := w.mustExport(nil)
	wantSummary(t, ex.Manifest, map[string]string{
		// Re-created with the same content and mode: not a change.
		"src/extra.go":     "add file",
		"src/util":         "delete dir",
		"src/util/util.go": "delete file",
	})
	if len(rec.bodies) != 1 || rec.bodies["src/extra.go"] == "" {
		t.Errorf("bodies %v", rec.bodies)
	}

	// A directory replaced by a file: the paths below it are gone.
	w = newWorld(t)
	w.file("src", receipt.OpModify, "now a file", 0o644)
	ex, _ = w.mustExport(nil)
	wantSummary(t, ex.Manifest, map[string]string{
		"src":              "modify file",
		"src/main.go":      "delete file",
		"src/util":         "delete dir",
		"src/util/util.go": "delete file",
	})
}

func TestExportOpaqueDirectoryChecksTheUpperNotTheDiff(t *testing.T) {
	// The diff was cut and does not list the re-created file; the upper holds
	// it, so it is not a deletion.
	w := newWorld(t)
	w.dir("src", receipt.OpOpaque, 0o755)
	write(t, filepath.Join(w.upper, Dir), "src/main.go", "package main\n", 0o644)
	write(t, filepath.Join(w.upper, Dir), "src/util/util.go", "package util\n", 0o644)
	ex, _ := w.mustExport(nil)
	if len(ex.Manifest.Entries) != 0 {
		t.Errorf("got %v", summary(ex.Manifest))
	}
}

func TestExportDiffEntriesThatAreNotTheProject(t *testing.T) {
	w := newWorld(t)
	w.add(receipt.DiffEntryV2{Path: ".", Op: receipt.OpModify, Type: receipt.TypeDir, Mode: 0o700})
	w.add(receipt.DiffEntryV2{Path: "workspace", Op: receipt.OpModify, Type: receipt.TypeDir, Mode: 0o700})
	w.add(receipt.DiffEntryV2{Path: "etc/passwd", Op: receipt.OpModify, Type: receipt.TypeFile, Size: 1, SHA256: hashOf("x")})
	w.add(receipt.DiffEntryV2{Path: "workspace-sibling/x", Op: receipt.OpAdd, Type: receipt.TypeFile, Size: 1, SHA256: hashOf("x")})
	ex, rec := w.mustExport(nil)
	if len(ex.Manifest.Entries) != 0 || len(rec.bodies) != 0 {
		t.Errorf("got %v", summary(ex.Manifest))
	}

	// The project directory replaced by a file is refused, and the project
	// directory deleted deletes everything the import holds.
	w = newWorld(t)
	w.add(receipt.DiffEntryV2{Path: "workspace", Op: receipt.OpModify, Type: receipt.TypeFile, Size: 1, SHA256: hashOf("x")})
	if _, _, err := w.export(nil); err == nil {
		t.Error("a project directory that became a file was exported")
	}
	w = newWorld(t)
	w.add(receipt.DiffEntryV2{Path: "workspace", Op: receipt.OpDelete, Type: receipt.TypeDir})
	ex, _ = w.mustExport(nil)
	if len(ex.Manifest.Entries) != len(w.imported.Entries) {
		t.Errorf("got %d entries, the import holds %d", len(ex.Manifest.Entries), len(w.imported.Entries))
	}
	for _, e := range ex.Manifest.Entries {
		if e.Op != changeset.OpDelete {
			t.Errorf("%s: %s", e.Path, e.Op)
		}
	}
}

func TestExportSkipsWhatCannotBeExported(t *testing.T) {
	w := newWorld(t)
	root := filepath.Join(w.upper, Dir)
	// A sparse file that claims an exabyte.
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	huge := int64(1) << 60
	w.add(receipt.DiffEntryV2{Path: Dir + "/huge.img", Op: receipt.OpAdd, Type: receipt.TypeFile, Mode: 0o644, Size: huge, SHA256: hashOf("sparse")})
	// A FIFO.
	w.add(receipt.DiffEntryV2{Path: Dir + "/pipe", Op: receipt.OpAdd, Type: receipt.TypeOther, Mode: 0o644})
	// A file without a hash, for each way the diff leaves it out.
	write(t, root, "nohash", "x", 0o644)
	w.add(receipt.DiffEntryV2{Path: Dir + "/nohash", Op: receipt.OpAdd, Type: receipt.TypeFile, Mode: 0o644, Size: 1, Skipped: receipt.SkipHashBudget})
	w.add(receipt.DiffEntryV2{Path: Dir + "/unreadable", Op: receipt.OpAdd, Type: receipt.TypeFile, Mode: 0o000, Skipped: receipt.SkipUnreadable})
	// A name that is not UTF-8, and one the manifest cannot carry as a path.
	bad := Dir + "/\xe9\xff"
	text, esc := receipt.EscapeName(bad)
	w.add(receipt.DiffEntryV2{Path: text, PathEscaped: esc, Op: receipt.OpAdd, Type: receipt.TypeFile, Mode: 0o644, Size: 1, SHA256: hashOf("x")})
	w.add(receipt.DiffEntryV2{Path: Dir + "/" + strings.Repeat("n", 300), Op: receipt.OpAdd, Type: receipt.TypeFile, Mode: 0o644, Size: 1, SHA256: hashOf("x")})
	// A name longer than a path may be.
	long := strings.Repeat("d/", 2100) + "f"
	w.add(receipt.DiffEntryV2{Path: Dir + "/" + long, Op: receipt.OpAdd, Type: receipt.TypeFile, Skipped: receipt.SkipPathTooLong})
	// Links whose target cannot be carried.
	w.add(receipt.DiffEntryV2{Path: Dir + "/badtarget", Op: receipt.OpAdd, Type: receipt.TypeSymlink, Mode: 0o777, TargetEscaped: true, Target: `"\xff"`})
	w.add(receipt.DiffEntryV2{Path: Dir + "/longtarget", Op: receipt.OpAdd, Type: receipt.TypeSymlink, Mode: 0o777, Target: strings.Repeat("t", 5000)})
	// A deletion of a name that cannot be in the manifest says nothing.
	w.add(receipt.DiffEntryV2{Path: Dir + "/" + strings.Repeat("m", 300), Op: receipt.OpDelete, Type: receipt.TypeFile})

	ex, rec := w.mustExport(nil)
	_, longSum := changeset.LongName(long)
	escText, _ := receipt.EscapeName("\xe9\xff")
	wantSummary(t, ex.Manifest, map[string]string{
		"huge.img":               "add file skipped=budget",
		"pipe":                   "add other skipped=special",
		"nohash":                 "add file skipped=unhashed",
		"unreadable":             "add file skipped=unhashed",
		"escaped:" + escText:     "add file skipped=name",
		strings.Repeat("n", 300): "add file skipped=name",
		"long:" + longSum[:8]:    "add file skipped=path_too_long",
		"badtarget":              "add symlink skipped=target",
		"longtarget":             "add symlink skipped=target",
	})
	if len(rec.bodies) != 0 {
		t.Errorf("bodies %v", rec.bodies)
	}
	// The name that is not UTF-8 reads back through the contract's own rule.
	for _, e := range ex.Manifest.Entries {
		if e.PathEscaped {
			raw, err := receipt.UnescapeName(e.Path, true)
			if err != nil || raw != "\xe9\xff" {
				t.Errorf("the escaped name reads back as %q, %v", raw, err)
			}
		}
		if e.PathSHA256 != "" && (e.Path != "" || e.PathBytes != int64(len(long))) {
			t.Errorf("the long name: %+v", e)
		}
	}
}
