package workspace

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

// heldTotals picks the totals and the hash out of the error of a delta whose
// header announced the wrong hash: the fuzz target uses them to announce the
// right one, so that a delta that is otherwise sound gets all the way
// through.
var heldTotals = regexp.MustCompile(`the layer holds (\d+) entries and (\d+) bytes with the manifest hash ([0-9a-f]{64})`)

// deltaCandidates are the paths a fuzz input may delete, in the order of
// their bytes and none below another.
var deltaCandidates = []string{"README.md", "dangling", "emptydir", "src/util"}

// FuzzApplyDelta feeds hostile delta streams to ApplyDelta over a layer that
// holds links of every kind: a link to a directory inside the project, links
// that lead out of it by a relative and by an absolute path, and a file. It
// requires that nothing outside the layer changes, that a delta which fails
// after it changed the layer says so, and that a delta that is accepted leaves
// a layer that is what its manifest says.
func FuzzApplyDelta(f *testing.F) {
	dir := sample(f)
	symlink(f, dir, "up", "../../outside")
	symlink(f, dir, "abs", "/outside")
	symlink(f, dir, "sub", "src")
	p, archive := mustPack(f, dir, Options{})

	// Seeds: a sound delta made by Refresh, and hostile ones.
	write(f, dir, "src/main.go", "package main // edited\n", 0o644)
	write(f, dir, "new/file.txt", "new\n", 0o644)
	var buf bytes.Buffer
	if _, err := Refresh(context.Background(), dir, Options{}, p.Cache, &buf); err != nil {
		f.Fatal(err)
	}
	r := bytes.NewReader(buf.Bytes())
	if _, err := ReadDeltaHeader(r); err != nil {
		f.Fatal(err)
	}
	rest, _ := io.ReadAll(r)
	f.Add(byte(0), rest)
	f.Add(byte(0), makeTar(f, te{name: "README.md", body: "new"}))
	f.Add(byte(5), makeTar(f, te{name: "sub/x", body: "x"}))
	f.Add(byte(0), makeTar(f, te{name: "up/x", body: "x"}))
	f.Add(byte(0), makeTar(f, te{name: "abs/x", body: "x"}))
	f.Add(byte(0), makeTar(f, te{name: "link/x", body: "x"}))
	f.Add(byte(0), makeTar(f, te{name: "up", typ: tar.TypeDir}, te{name: "up/x", body: "x"}))
	f.Add(byte(2), makeTar(f, te{name: "src", body: "a file now"}))
	f.Add(byte(0), makeTar(f, te{name: "d", typ: tar.TypeDir, mode: 0o7777}, te{name: "d/f", body: "x", mode: 0o6777}))
	f.Add(byte(0), makeTar(f, te{name: "../x", body: "x"}))
	f.Add(byte(0), []byte("not a tar"))

	f.Fuzz(func(t *testing.T, mask byte, data []byte) {
		parent := t.TempDir()
		outside := filepath.Join(parent, "outside")
		if err := os.Mkdir(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, outside, "canary", "outside", 0o644)
		fresh := func(name string) string {
			layer := filepath.Join(parent, name)
			if err := os.Mkdir(layer, 0o755); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { makeWalkable(layer) })
			if _, err := Import(context.Background(), bytes.NewReader(archive), layer, ImportOptions{noSync: true, IDBase: idBase}); err != nil {
				t.Fatalf("Import: %v", err)
			}
			return layer
		}
		var deleted []string
		for i, c := range deltaCandidates {
			if mask&(1<<i) != 0 {
				deleted = append(deleted, c)
			}
		}
		stream := func(hash string, entries, bytes int64) []byte {
			head, err := encodeDeltaHeader(DeltaHeader{Deleted: deleted, ManifestSHA256: hash, Entries: entries, Bytes: bytes})
			if err != nil {
				t.Fatal(err)
			}
			return append(head, data...)
		}
		opt := ImportOptions{noSync: true, IDBase: idBase, MaxEntries: 2000, MaxBytes: 1 << 20}
		outsideBefore := snapshot(t, outside)
		checkOutside := func() {
			t.Helper()
			equalTrees(t, snapshot(t, outside), outsideBefore)
			if ents, _ := os.ReadDir(parent); len(ents) > 3 {
				t.Fatalf("something was written beside the layers: %v", ents)
			}
		}

		// The first delta announces a hash nobody can have, and the error
		// says what the layer holds. A delta that fails earlier is checked
		// as it is.
		a := fresh("a")
		before := layerTree(t, a)
		_, err := ApplyDelta(context.Background(), bytes.NewReader(stream(hashOf("none"), 1000, 1<<19)), a, p.Manifest, opt)
		checkOutside()
		if err == nil {
			t.Fatal("a delta that announced a hash nobody has was accepted")
		}
		m := heldTotals.FindStringSubmatch(err.Error())
		if m == nil {
			if !errors.Is(err, ErrLayerInconsistent) {
				equalTrees(t, layerTree(t, a), before)
			}
			return
		}
		if !errors.Is(err, ErrLayerInconsistent) {
			t.Fatalf("the layer was changed and the error does not say so: %v", err)
		}
		entries, _ := strconv.ParseInt(m[1], 10, 64)
		size, _ := strconv.ParseInt(m[2], 10, 64)
		b := fresh("b")
		ap, err := ApplyDelta(context.Background(), bytes.NewReader(stream(m[3], entries, size)), b, p.Manifest, opt)
		checkOutside()
		if err != nil {
			t.Fatalf("the delta that was found sound the first time failed the second: %v", err)
		}
		t.Logf("accepted: %d changed, %d deleted", len(ap.Changed), len(ap.Deleted))
		makeWalkable(b)
		walkMode(t, filepath.Join(b, Dir))
		got := layerTree(t, b)
		equalTrees(t, manifestSnapshot(walkableManifest(ap.Manifest)), got)
		if h, herr := ap.Manifest.Hash(); herr != nil || h != ap.ManifestSHA256 || h != m[3] {
			t.Fatalf("manifest hash %s %v", h, herr)
		}
	})
}
