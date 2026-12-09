package workspace

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A delta is applied over a layer that holds links, and the extractor follows
// a link that is already in the layer. An entry must be written at the path
// it names and nowhere else, so a delta with an entry below a link of the
// layer, or below a file, is refused and changes nothing.
func TestApplyDeltaRefusesAnEntryBelowALinkOfTheLayer(t *testing.T) {
	cases := map[string]string{
		"a link to a file":        "link/x",
		"a link outside":          "abs/c",
		"a dangling link":         "dangling/y",
		"a file":                  "src/main.go/z",
		"a link, deeper":          "link/a/b/c",
		"a link below a new file": "abs/new/c",
	}
	for name, entry := range cases {
		t.Run(name, func(t *testing.T) {
			dir := sample(t)
			symlink(t, dir, "abs", "/tmp")
			s := newSessionIn(t, dir)
			before := layerTree(t, s.layer)
			hash, _ := s.manifest.Hash()
			stream := makeDelta(t,
				DeltaHeader{ManifestSHA256: hash, Entries: int64(len(s.manifest.Entries)) + 5, Bytes: 100},
				makeTar(t, te{name: entry, body: "x"}))
			_, err := ApplyDelta(context.Background(), bytes.NewReader(stream), s.layer, s.manifest, ImportOptions{noSync: true, IDBase: idBase})
			if !errors.Is(err, ErrBadStream) {
				t.Fatalf("want a refused stream, got %v", err)
			}
			if errors.Is(err, ErrLayerInconsistent) {
				t.Errorf("nothing was written, but the layer is said to be inconsistent: %v", err)
			}
			// No path other than the entry's own may change, and the entry's
			// own is refused: the layer is what it was.
			equalTrees(t, layerTree(t, s.layer), before)
			if _, err := os.Lstat(filepath.Join(s.layer, Dir, "tmp")); err == nil {
				t.Error("something was made where the link led")
			}
		})
	}
}

// A link that the delta replaces by a directory, in the same stream, may have
// entries below it: the path is a directory by then.
func TestApplyDeltaAllowsEntriesBelowWhatTheDeltaReplaced(t *testing.T) {
	s := newSession(t, Options{})
	if err := os.Remove(filepath.Join(s.dir, "link")); err != nil {
		t.Fatal(err)
	}
	write(t, s.dir, "link/x", "now a directory", 0o644)
	if err := os.Remove(filepath.Join(s.dir, "src", "main.go")); err != nil {
		t.Fatal(err)
	}
	write(t, s.dir, "src/main.go/inner", "a file became a directory", 0o644)
	d, ap := s.sync()
	if ap == nil || d.res.Empty {
		t.Fatal("no delta")
	}
}

// newSessionIn makes a session over a project the test built.
func newSessionIn(t *testing.T, dir string) *session {
	t.Helper()
	p, archive := mustPack(t, dir, Options{})
	layer, imp := mustImport(t, archive)
	return &session{t: t, dir: dir, layer: layer, cache: p.Cache, manifest: imp.Manifest, hash: imp.ManifestSHA256}
}
