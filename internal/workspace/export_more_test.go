package workspace

import (
	"fmt"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/receipt"
)

// The sample project has empty/ and emptydir/, two names one of which begins
// with the other. Deleting or emptying one must not touch the other.
func TestExportDeletedDirectoryKeepsPrefixSiblings(t *testing.T) {
	w := newWorld(t)
	w.add(receipt.DiffEntryV2{Path: Dir + "/empty", Op: receipt.OpDelete, Type: receipt.TypeDir})
	ex, _ := w.mustExport(nil)
	wantSummary(t, ex.Manifest, map[string]string{
		"empty":       "delete dir",
		"empty/.keep": "delete file",
	})

	// An opaque directory: only what lies below it and is not re-created.
	w = newWorld(t)
	w.dir("empty", receipt.OpOpaque, 0o755)
	ex, _ = w.mustExport(nil)
	wantSummary(t, ex.Manifest, map[string]string{
		"empty/.keep": "delete file",
	})

	// A directory that became a file.
	w = newWorld(t)
	w.file("empty", receipt.OpModify, "a file now", 0o644)
	ex, _ = w.mustExport(nil)
	wantSummary(t, ex.Manifest, map[string]string{
		"empty":       "modify file",
		"empty/.keep": "delete file",
	})
}

// A file entry that the diff holds no hash for, and says nothing about, is
// never exported: the body could not be checked.
func TestExportSkipsAFileWithoutAHash(t *testing.T) {
	w := newWorld(t)
	write(t, w.upper+"/"+Dir, "nohash", "abc", 0o644)
	w.add(receipt.DiffEntryV2{Path: Dir + "/nohash", Op: receipt.OpAdd, Type: receipt.TypeFile, Mode: 0o644, Size: 3, Nlink: 1})
	ex, rec := w.mustExport(nil)
	wantSummary(t, ex.Manifest, map[string]string{"nohash": "add file skipped=unhashed"})
	if len(rec.order) != 0 {
		t.Errorf("a body was asked for: %v", rec.order)
	}
}

// A directory that was copied up and has the mode the project gave it is not
// a change; one whose mode differs is.
func TestExportDirectoryModes(t *testing.T) {
	w := newWorld(t)
	w.dir("src", receipt.OpModify, 0o755)
	w.dir("bin", receipt.OpModify, 0o700)
	ex, _ := w.mustExport(nil)
	wantSummary(t, ex.Manifest, map[string]string{"bin": "modify dir"})
}

// An entry the diff lists is stronger than one derived from a deleted
// directory: a file re-created below a deleted directory is a modification,
// and not a deletion.
func TestExportExplicitEntryWinsOverADerivedDeletion(t *testing.T) {
	w := newWorld(t)
	w.add(receipt.DiffEntryV2{Path: Dir + "/src", Op: receipt.OpDelete, Type: receipt.TypeDir})
	w.file("src/main.go", receipt.OpAdd, "package main // again\n", 0o644)
	ex, rec := w.mustExport(nil)
	wantSummary(t, ex.Manifest, map[string]string{
		"src":              "delete dir",
		"src/main.go":      "modify file",
		"src/util":         "delete dir",
		"src/util/util.go": "delete file",
	})
	if rec.bodies["src/main.go"] != "package main // again\n" {
		t.Errorf("bodies %v", rec.bodies)
	}
}

// The manifest is bounded in bytes, too: past the bound the entries are cut,
// and the manifest says why.
func TestExportCutsTheManifestAtItsByteBound(t *testing.T) {
	w := newWorld(t)
	long := strings.Repeat(strings.Repeat("d", 250)+"/", 15)
	const n = 8300
	for i := 0; i < n; i++ {
		w.add(receipt.DiffEntryV2{
			Path: fmt.Sprintf("%s/%s%s%05d", Dir, long, strings.Repeat("f", 200), i),
			Op:   receipt.OpAdd, Type: receipt.TypeSymlink, Mode: 0o777, Target: "t", Nlink: 1,
		})
	}
	ex, _ := w.mustExport(nil)
	m := ex.Manifest
	if m.Status != changeset.StatusTruncated || len(m.Entries) >= n || m.Omitted != int64(n-len(m.Entries)) {
		t.Fatalf("status %s, %d entries of %d, omitted %d", m.Status, len(m.Entries), n, m.Omitted)
	}
	if strings.Join(m.Reasons, ",") != receipt.DiffReasonBytes {
		t.Errorf("reasons %v", m.Reasons)
	}
	canonical, err := m.Canonical()
	if err != nil || len(canonical) > changeset.MaxManifestBytes {
		t.Errorf("the manifest is %d bytes: %v", len(canonical), err)
	}
}
