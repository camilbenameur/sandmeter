package workspace

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/internal/untar"
	"github.com/camilbenameur/sandmeter/receipt"
)

// A long-lived engine calls these functions for every command of every
// session: a descriptor that one call keeps is a descriptor missing after a
// thousand commands. Each is run twenty times and the count of open
// descriptors must not move.
func TestEveryCallClosesItsDescriptors(t *testing.T) {
	const rounds = 20
	ctx := context.Background()
	measure := func(t *testing.T, name string, run func(i int)) {
		t.Helper()
		run(0) // the first call may open descriptors the runtime keeps
		// A file that is not closed is closed by the collector, some time
		// later: without it the leak stays where the count can see it.
		runtime.GC()
		old := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(old)
		before := openFiles(t)
		for i := 1; i <= rounds; i++ {
			run(i)
		}
		if after := openFiles(t); after > before {
			t.Errorf("%s: %d descriptors before and %d after %d calls", name, before, after, rounds)
		}
	}

	t.Run("Pack and Refresh", func(t *testing.T) {
		s := newSession(t, Options{stageLimit: 16, spoolMemory: 8})
		measure(t, "Pack", func(int) { mustPack(t, s.dir, Options{stageLimit: 16}) })
		measure(t, "Refresh", func(i int) {
			write(t, s.dir, "src/main.go", "package main // "+string(rune('a'+i))+"\n", 0o644)
			s.refresh()
		})
	})

	t.Run("Import and ApplyDelta", func(t *testing.T) {
		_, archive := mustPack(t, sample(t), Options{})
		measure(t, "Import", func(int) { mustImport(t, archive) })
		s := newSession(t, Options{})
		measure(t, "ApplyDelta", func(i int) {
			write(t, s.dir, "src/main.go", "package main // "+string(rune('a'+i))+"\n", 0o644)
			s.sync()
		})
	})

	t.Run("Supersede", func(t *testing.T) {
		upper := t.TempDir()
		measure(t, "Supersede", func(i int) {
			write(t, filepath.Join(upper, Dir), "d/f", "x", 0o644)
			write(t, filepath.Join(upper, Dir), "t/a/b/c", "x", 0o644)
			if _, err := unprivSupersede(ctx, []Layer{{"upper", upper}}, files("d/f", "d/g/h"), []string{"t"}); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("Export", func(t *testing.T) {
		w := newWorld(t)
		w.file("a.txt", receipt.OpAdd, "a", 0o644)
		w.add(receipt.DiffEntryV2{Path: Dir + "/src", Op: receipt.OpDelete, Type: receipt.TypeDir})
		w.dir("empty", receipt.OpOpaque, 0o755)
		measure(t, "Export", func(int) { w.mustExport(nil) })
	})
}

// The reservation is how the engine keeps its floor of free space: an import
// asks before it creates anything, and a refusal ends it with the layer
// empty.
func TestImportAsksForTheSpaceItNeeds(t *testing.T) {
	_, archive := mustPack(t, sample(t), Options{})
	var asked []int64
	layer := t.TempDir()
	_, err := Import(context.Background(), bytes.NewReader(archive), layer, ImportOptions{noSync: true, IDBase: idBase,
		Reserve: func(bytes int64, inodes int) error {
			asked = append(asked, bytes)
			return errors.New("below the floor of free space")
		}})
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("below the floor of free space")) {
		t.Fatalf("got %v", err)
	}
	if len(asked) == 0 {
		t.Error("the reservation was never asked for")
	}
	if left, _ := os.ReadDir(layer); len(left) != 0 {
		t.Errorf("the layer holds %d entries after a refused reservation", len(left))
	}
	// A reservation that is granted lets the import through.
	granted := 0
	if _, err := Import(context.Background(), bytes.NewReader(archive), t.TempDir(), ImportOptions{noSync: true, IDBase: idBase,
		Reserve: func(bytes int64, inodes int) error { granted++; return nil }}); err != nil {
		t.Fatal(err)
	}
	if granted == 0 {
		t.Error("the reservation was not asked for")
	}
}

// The extractor is given every cap of a manifest, and the work bound: the
// stream is checked before it reaches the extractor, and these are the
// second line, which holds when the first is changed.
func TestProjectOptionsCarryTheCapsOfAManifest(t *testing.T) {
	opt := projectOptions(ImportOptions{IDBase: idBase}, true, 1000, 1<<20, &collector{})
	switch {
	case !opt.Squash, !opt.RefuseHardlinks, !opt.RefuseSparse, !opt.RefuseSpecial, !opt.Replace:
		t.Errorf("a refusal or the squash is off: %+v", opt)
	case opt.Whiteouts != untar.WhiteoutLiteral:
		t.Errorf("whiteouts %v", opt.Whiteouts)
	case opt.ModeMask != 0o777 || opt.IDShift != idBase:
		t.Errorf("mode mask %o, shift %d", opt.ModeMask, opt.IDShift)
	case opt.MaxDepth != changeset.MaxDepth || opt.MaxNameLen != changeset.MaxNameBytes || opt.MaxPathLen != changeset.MaxPathBytes:
		t.Errorf("depth %d, name %d, path %d", opt.MaxDepth, opt.MaxNameLen, opt.MaxPathLen)
	case opt.MaxEntries != 1000 || opt.MaxBytes != 1<<20:
		t.Errorf("entries %d, bytes %d", opt.MaxEntries, opt.MaxBytes)
	case opt.MaxWork <= 0 || opt.MaxWork > untar.DefaultMaxWork || opt.MaxWork != 1000*changeset.MaxDepth:
		t.Errorf("work %d", opt.MaxWork)
	case opt.OnEntry == nil:
		t.Error("no callback")
	}
	if !projectOptions(ImportOptions{}, false, 1, 1, &collector{}).Sync {
		t.Error("the final sync is off")
	}
}
