package workspace

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/receipt"
)

func TestExportBudgets(t *testing.T) {
	w := newWorld(t)
	w.file("a.txt", receipt.OpAdd, strings.Repeat("a", 100), 0o644)
	w.file("b.txt", receipt.OpAdd, strings.Repeat("b", 60), 0o644)
	w.file("c.txt", receipt.OpAdd, strings.Repeat("c", 30), 0o644)
	// The bytes: a.txt fits, b.txt does not, c.txt does. What does not fit is
	// listed and not exported.
	ex, rec := w.mustExport(func(in *ExportInput) { in.MaxBytes = 140 })
	wantSummary(t, ex.Manifest, map[string]string{
		"a.txt": "add file", "b.txt": "add file skipped=budget", "c.txt": "add file",
	})
	if len(rec.bodies) != 2 || rec.bodies["b.txt"] != "" {
		t.Errorf("bodies %v", rec.bodies)
	}
	if ex.Manifest.Status != changeset.StatusComplete {
		t.Errorf("status %s: every path is listed", ex.Manifest.Status)
	}
	// The entries: what does not fit is counted, and the manifest says so.
	ex, _ = w.mustExport(func(in *ExportInput) { in.MaxEntries = 2 })
	m := ex.Manifest
	if len(m.Entries) != 2 || m.Status != changeset.StatusTruncated || m.Omitted != 1 || strings.Join(m.Reasons, ",") != receipt.DiffReasonEntries {
		t.Errorf("status %s reasons %v omitted %d entries %d", m.Status, m.Reasons, m.Omitted, len(m.Entries))
	}
}

func TestExportSaysWhenTheDiffWasCut(t *testing.T) {
	w := newWorld(t)
	w.file("a.txt", receipt.OpAdd, "a", 0o644)
	w.diff.Status = receipt.DiffTruncated
	w.diff.Reasons = []string{receipt.DiffReasonEntries, receipt.DiffReasonHashBudget, receipt.DiffReasonDepth}
	w.diff.Counts.Added = 10
	ex, _ := w.mustExport(nil)
	m := ex.Manifest
	if m.Status != changeset.StatusTruncated || strings.Join(m.Reasons, ",") != "entries,depth" || m.Omitted != 9 {
		t.Errorf("status %s reasons %v omitted %d", m.Status, m.Reasons, m.Omitted)
	}
	// A diff that only ran out of hashing budget lists every path.
	w.diff.Reasons = []string{receipt.DiffReasonHashBudget}
	ex, _ = w.mustExport(nil)
	if ex.Manifest.Status != changeset.StatusComplete {
		t.Errorf("status %s", ex.Manifest.Status)
	}
	// A diff that failed is no basis for an export.
	w.diff.Status, w.diff.Error = receipt.DiffError, "boom"
	if _, _, err := w.export(nil); err == nil {
		t.Error("exported a diff that is an error")
	}
}

func TestExportBodyMustMatchTheSignedHash(t *testing.T) {
	w := newWorld(t)
	w.file("a.txt", receipt.OpAdd, "signed content", 0o644)
	// The upper changed after the diff, with the same size.
	if err := os.WriteFile(filepath.Join(w.upper, Dir, "a.txt"), []byte("forged content"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, rec, err := w.export(nil)
	if err == nil || !strings.Contains(err.Error(), "hash") {
		t.Fatalf("got %v", err)
	}
	if rec.ended {
		t.Error("the sink was told the export ended")
	}
	// Another size is refused before the sink sees it.
	if err := os.WriteFile(filepath.Join(w.upper, Dir, "a.txt"), []byte("longer than signed content"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec = &recorder{}
	if _, err := Export(context.Background(), ExportInput{Session: sessionID, Upper: w.upper, Diff: w.diff, Imported: w.imported}, rec); err == nil || len(rec.bodies) != 0 {
		t.Errorf("got %v, bodies %v", err, rec.bodies)
	}
}

func TestExportBodyIsReadWithoutFollowingLinks(t *testing.T) {
	outside := t.TempDir()
	write(t, outside, "secret", "outside", 0o644)
	w := newWorld(t)
	root := filepath.Join(w.upper, Dir)
	symlink(t, root, "a.txt", filepath.Join(outside, "secret"))
	w.add(receipt.DiffEntryV2{Path: Dir + "/a.txt", Op: receipt.OpAdd, Type: receipt.TypeFile, Mode: 0o644, Size: 7, SHA256: hashOf("outside")})
	rec := &recorder{}
	_, err := Export(context.Background(), ExportInput{Session: sessionID, Upper: w.upper, Diff: w.diff, Imported: w.imported}, rec)
	if err == nil || len(rec.bodies) != 0 {
		t.Fatalf("a file behind a link was read: %v %v", err, rec.bodies)
	}
	// A directory of the path that is a link is not followed either.
	w = newWorld(t)
	root = filepath.Join(w.upper, Dir)
	symlink(t, root, "d", outside)
	w.add(receipt.DiffEntryV2{Path: Dir + "/d/secret", Op: receipt.OpAdd, Type: receipt.TypeFile, Mode: 0o644, Size: 7, SHA256: hashOf("outside")})
	rec = &recorder{}
	if _, err = Export(context.Background(), ExportInput{Session: sessionID, Upper: w.upper, Diff: w.diff, Imported: w.imported}, rec); err == nil || len(rec.bodies) != 0 {
		t.Fatalf("a file behind a linked directory was read: %v %v", err, rec.bodies)
	}
	// A FIFO where the diff said a file is not opened for reading.
	w = newWorld(t)
	if err := os.MkdirAll(filepath.Join(w.upper, Dir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(w.upper, Dir, "p"), 0o644); err != nil {
		t.Skip(err)
	}
	w.add(receipt.DiffEntryV2{Path: Dir + "/p", Op: receipt.OpAdd, Type: receipt.TypeFile, Mode: 0o644, Size: 1, SHA256: hashOf("x")})
	if _, _, err = w.export(nil); err == nil {
		t.Error("a FIFO was exported as a file")
	}
}

type lazySink struct{}

func (lazySink) Begin(changeset.Export) error        { return nil }
func (lazySink) Body(string, int64, io.Reader) error { return nil }
func (lazySink) End() error                          { return nil }

func TestExportSinkFailuresStopTheExport(t *testing.T) {
	w := newWorld(t)
	w.file("a.txt", receipt.OpAdd, "a", 0o644)
	boom := errors.New("sink failed")
	in := ExportInput{Session: sessionID, Upper: w.upper, Diff: w.diff, Imported: w.imported}
	rec := &recorder{failBody: boom}
	if _, err := Export(context.Background(), in, rec); !errors.Is(err, boom) || rec.ended {
		t.Errorf("got %v, ended %v", err, rec.ended)
	}
	// A sink that does not read the body is an error, not a pass.
	if _, err := Export(context.Background(), in, lazySink{}); err == nil {
		t.Error("a sink that read nothing was accepted")
	}
	if _, err := Export(context.Background(), in, nil); err == nil {
		t.Error("no sink")
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Export(cctx, in, &recorder{}); err == nil {
		t.Error("a cancelled context was ignored")
	}
}

func TestExportIsDeterministic(t *testing.T) {
	w := newWorld(t)
	w.file("z.txt", receipt.OpAdd, "z", 0o644)
	w.file("a/b.txt", receipt.OpAdd, "b", 0o644)
	w.dir("a", receipt.OpAdd, 0o755)
	w.whiteout("README.md", receipt.TypeFile)
	one, _ := w.mustExport(nil)
	for i := 0; i < 5; i++ {
		// The order of the diff is not the order of the manifest.
		e := w.diff.Entries
		e[0], e[len(e)-1] = e[len(e)-1], e[0]
		two, _ := w.mustExport(nil)
		if one.ManifestSHA256 != two.ManifestSHA256 {
			t.Fatalf("the hash depends on the order of the diff: %s %s", one.ManifestSHA256, two.ManifestSHA256)
		}
	}
}
