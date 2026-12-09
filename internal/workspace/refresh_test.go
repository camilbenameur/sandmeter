package workspace

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/changeset"
)

// session is a project, its client-side state and the layer root made from it.
type session struct {
	t        *testing.T
	dir      string
	layer    string
	opt      Options
	cache    *Cache
	manifest changeset.Import
	hash     string
}

func newSession(t *testing.T, opt Options) *session {
	t.Helper()
	dir := sample(t)
	p, archive := mustPack(t, dir, opt)
	layer, imp := mustImport(t, archive)
	if imp.ManifestSHA256 != p.ManifestSHA256 {
		t.Fatalf("import hash %s, pack hash %s", imp.ManifestSHA256, p.ManifestSHA256)
	}
	return &session{t: t, dir: dir, layer: layer, opt: opt, cache: p.Cache, manifest: imp.Manifest, hash: imp.ManifestSHA256}
}

// delta describes what a refresh sent.
type delta struct {
	res     *RefreshResult
	raw     []byte
	header  DeltaHeader
	entries map[string]*tar.Header
	bodies  map[string]string
	names   []string
}

// refresh runs Refresh and parses the stream it wrote.
func (s *session) refresh() *delta {
	s.t.Helper()
	var buf bytes.Buffer
	res, err := Refresh(context.Background(), s.dir, s.opt, s.cache, &buf)
	if err != nil {
		s.t.Fatalf("Refresh: %v", err)
	}
	d := s.parse(res, buf.Bytes())
	s.cache = res.Cache
	return d
}

// parse reads the stream a refresh wrote.
func (s *session) parse(res *RefreshResult, raw []byte) *delta {
	s.t.Helper()
	d := &delta{res: res, raw: raw, entries: map[string]*tar.Header{}, bodies: map[string]string{}}
	if res.Empty {
		if len(raw) != 0 {
			s.t.Fatalf("an empty delta wrote %d bytes", len(raw))
		}
		return d
	}
	r := bytes.NewReader(d.raw)
	var err error
	d.header, err = ReadDeltaHeader(r)
	if err != nil {
		s.t.Fatal(err)
	}
	if d.header.ManifestSHA256 != res.ManifestSHA256 {
		s.t.Fatalf("header hash %s, result hash %s", d.header.ManifestSHA256, res.ManifestSHA256)
	}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			s.t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		d.names = append(d.names, h.Name)
		d.entries[strings.TrimSuffix(h.Name, "/")] = h
		d.bodies[strings.TrimSuffix(h.Name, "/")] = string(b)
	}
	return d
}

// apply applies a delta to the layer and checks that the layer is then what
// the client has.
func (s *session) apply(d *delta) *Applied {
	s.t.Helper()
	if d.res.Empty {
		return nil
	}
	ap, err := ApplyDelta(context.Background(), bytes.NewReader(d.raw), s.layer, s.manifest, ImportOptions{noSync: true, IDBase: idBase})
	if err != nil {
		s.t.Fatalf("ApplyDelta: %v", err)
	}
	if ap.ManifestSHA256 != d.res.ManifestSHA256 {
		s.t.Fatalf("the layer's manifest %s differs from the client's %s", ap.ManifestSHA256, d.res.ManifestSHA256)
	}
	s.manifest, s.hash = ap.Manifest, ap.ManifestSHA256
	equalTrees(s.t, layerTree(s.t, s.layer), snapshot(s.t, s.dir))
	equalTrees(s.t, manifestSnapshot(ap.Manifest), layerTree(s.t, s.layer))
	return ap
}

func (s *session) sync() (*delta, *Applied) {
	s.t.Helper()
	d := s.refresh()
	return d, s.apply(d)
}

func keys(m map[string]*tar.Header) string {
	var k []string
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return strings.Join(k, " ")
}

func TestRefreshNothingChangedIsEmpty(t *testing.T) {
	s := newSession(t, Options{})
	d, ap := s.sync()
	if !d.res.Empty || ap != nil {
		t.Fatalf("a refresh of an unchanged project: %+v", d.res)
	}
	if d.res.ManifestSHA256 != s.hash {
		t.Errorf("hash %s, want %s", d.res.ManifestSHA256, s.hash)
	}
}

func TestRefreshSendsTheMinimalDelta(t *testing.T) {
	s := newSession(t, Options{})

	t.Run("edit", func(t *testing.T) {
		write(t, s.dir, "src/main.go", "package main // edited\n", 0o644)
		d, ap := s.sync()
		if keys(d.entries) != "src/main.go" || len(d.header.Deleted) != 0 {
			t.Fatalf("delta: %s deleted %v", keys(d.entries), d.header.Deleted)
		}
		if d.bodies["src/main.go"] != "package main // edited\n" {
			t.Errorf("body %q", d.bodies["src/main.go"])
		}
		if strings.Join(ap.Changed, " ") != "src/main.go" || len(ap.Deleted) != 0 {
			t.Errorf("changed %v deleted %v", ap.Changed, ap.Deleted)
		}
	})
	t.Run("add", func(t *testing.T) {
		write(t, s.dir, "src/new/deep/file.txt", "new", 0o644)
		d, ap := s.sync()
		if keys(d.entries) != "src/new src/new/deep src/new/deep/file.txt" {
			t.Fatalf("delta: %s", keys(d.entries))
		}
		if d.res.Added != 3 || d.res.Changed != 0 {
			t.Errorf("added %d changed %d", d.res.Added, d.res.Changed)
		}
		if strings.Join(ap.Changed, " ") != "src/new src/new/deep src/new/deep/file.txt" {
			t.Errorf("changed %v", ap.Changed)
		}
	})
	t.Run("delete a file", func(t *testing.T) {
		if err := os.Remove(filepath.Join(s.dir, "README.md")); err != nil {
			t.Fatal(err)
		}
		d, ap := s.sync()
		if len(d.entries) != 0 || strings.Join(d.header.Deleted, " ") != "README.md" {
			t.Fatalf("delta: %s deleted %v", keys(d.entries), d.header.Deleted)
		}
		if strings.Join(ap.Deleted, " ") != "README.md" || len(ap.Changed) != 0 {
			t.Errorf("changed %v deleted %v", ap.Changed, ap.Deleted)
		}
	})
	t.Run("delete a directory lists the directory only", func(t *testing.T) {
		if err := os.RemoveAll(filepath.Join(s.dir, "src/util")); err != nil {
			t.Fatal(err)
		}
		d, _ := s.sync()
		if strings.Join(d.header.Deleted, " ") != "src/util" {
			t.Fatalf("deleted %v", d.header.Deleted)
		}
	})
	t.Run("chmod", func(t *testing.T) {
		if err := os.Chmod(filepath.Join(s.dir, "bin/run.sh"), 0o700); err != nil {
			t.Fatal(err)
		}
		d, ap := s.sync()
		if keys(d.entries) != "bin/run.sh" || d.bodies["bin/run.sh"] != "#!/bin/sh\n" || d.entries["bin/run.sh"].Mode != 0o700 {
			t.Fatalf("delta: %s", keys(d.entries))
		}
		if strings.Join(ap.Changed, " ") != "bin/run.sh" {
			t.Errorf("changed %v", ap.Changed)
		}
	})
	t.Run("directory mode is sent and does not drop what the sandbox wrote in it", func(t *testing.T) {
		if err := os.Chmod(filepath.Join(s.dir, "bin"), 0o750); err != nil {
			t.Fatal(err)
		}
		d, ap := s.sync()
		if keys(d.entries) != "bin" || d.entries["bin"].Typeflag != tar.TypeDir {
			t.Fatalf("delta: %s", keys(d.entries))
		}
		// It is listed, with its type and its mode, so that the sandbox's
		// copy of it is given the host's mode; Supersede keeps what the
		// sandbox wrote in it.
		if len(ap.Changes) != 1 || ap.Changes[0] != (Change{Path: "bin", Type: changeset.TypeDir, Mode: 0o750}) || strings.Join(ap.Changed, " ") != "bin" {
			t.Errorf("changes %+v, changed %v", ap.Changes, ap.Changed)
		}
	})
	t.Run("symlink retarget", func(t *testing.T) {
		os.Remove(filepath.Join(s.dir, "link"))
		symlink(t, s.dir, "link", "README.md.moved")
		d, ap := s.sync()
		if keys(d.entries) != "link" || d.entries["link"].Linkname != "README.md.moved" {
			t.Fatalf("delta: %s", keys(d.entries))
		}
		if strings.Join(ap.Changed, " ") != "link" {
			t.Errorf("changed %v", ap.Changed)
		}
	})
	t.Run("file to directory and back", func(t *testing.T) {
		os.Remove(filepath.Join(s.dir, "dangling"))
		write(t, s.dir, "dangling/inside.txt", "now a directory", 0o644)
		d, ap := s.sync()
		if keys(d.entries) != "dangling dangling/inside.txt" || len(d.header.Deleted) != 0 {
			t.Fatalf("delta: %s deleted %v", keys(d.entries), d.header.Deleted)
		}
		if strings.Join(ap.Changed, " ") != "dangling dangling/inside.txt" {
			t.Errorf("changed %v", ap.Changed)
		}
		// And back: a directory with a subtree becomes a file; the subtree
		// is not listed as deleted, the file replaces it.
		os.RemoveAll(filepath.Join(s.dir, "dangling"))
		write(t, s.dir, "dangling", "a file again", 0o644)
		d, ap = s.sync()
		if keys(d.entries) != "dangling" || len(d.header.Deleted) != 0 {
			t.Fatalf("delta: %s deleted %v", keys(d.entries), d.header.Deleted)
		}
		if strings.Join(ap.Changed, " ") != "dangling" {
			t.Errorf("changed %v", ap.Changed)
		}
	})
	t.Run("touch alone sends nothing", func(t *testing.T) {
		touchPast(t, filepath.Join(s.dir, "src/main.go"))
		d, ap := s.sync()
		if !d.res.Empty || ap != nil {
			t.Fatalf("a change of time alone gave a delta: %s %v", keys(d.entries), d.header.Deleted)
		}
	})
	t.Run("rewriting the same bytes sends nothing", func(t *testing.T) {
		b, _ := os.ReadFile(filepath.Join(s.dir, "src/main.go"))
		write(t, s.dir, "src/main.go", string(b), 0o644)
		d, _ := s.sync()
		if !d.res.Empty {
			t.Fatalf("the same content gave a delta: %s", keys(d.entries))
		}
	})
}

func TestRefreshDetectsASameSizeEditInsideTheTimeWindow(t *testing.T) {
	s := newSession(t, Options{})
	p := filepath.Join(s.dir, "src/main.go")
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	// Same size, other content, and the modification time put back: the
	// metadata a cache could rely on, bar the change time, is unchanged.
	write(t, s.dir, "src/main.go", "package xxxx\n", 0o644)
	if err := os.Chtimes(p, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	d, _ := s.sync()
	if keys(d.entries) != "src/main.go" || d.bodies["src/main.go"] != "package xxxx\n" {
		t.Fatalf("the edit was not seen: %s", keys(d.entries))
	}
}

func TestRefreshReusesTheHashOfAnOldUntouchedFile(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "old.txt", "old", 0o644)
	write(t, dir, "also-old.txt", "old", 0o644)
	// The times of a file are trusted when they are more than two seconds
	// older than the moment its hash was taken.
	time.Sleep(2200 * time.Millisecond)
	var opened []string
	opt := Options{afterOpen: func(rel string, _ int) { opened = append(opened, rel) }}
	p, _ := mustPack(t, dir, opt)
	if len(opened) != 2 {
		t.Fatalf("the pack opened %v", opened)
	}
	opened = nil
	var buf bytes.Buffer
	res, err := Refresh(context.Background(), dir, opt, p.Cache, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Empty || len(opened) != 0 {
		t.Fatalf("refresh read %v (empty: %v): an unchanged old file must not be read again", opened, res.Empty)
	}
	// An edit that keeps the size is found by the change time.
	write(t, dir, "old.txt", "new", 0o644)
	opened = nil
	res, err = Refresh(context.Background(), dir, opt, p.Cache, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if res.Empty || strings.Join(opened, " ") != "old.txt" {
		t.Fatalf("refresh read %v (empty: %v)", opened, res.Empty)
	}
}

func TestRefreshFileReplacedByADirectoryBetweenTwoWalks(t *testing.T) {
	s := newSession(t, Options{})
	// The directory appears between the walk of the pack and the next walk.
	if err := os.Remove(filepath.Join(s.dir, "README.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(s.dir, "README.md"), 0o755); err != nil {
		t.Fatal(err)
	}
	d, _ := s.sync()
	if keys(d.entries) != "README.md" || d.entries["README.md"].Typeflag != tar.TypeDir {
		t.Fatalf("delta: %s", keys(d.entries))
	}
	// A file replaced by a directory while the refresh reads it: what was
	// opened is the old file, and the next refresh sends the directory.
	s2 := newSession(t, Options{})
	write(t, s2.dir, "src/util/util.go", "package util // edited\n", 0o644)
	swapped := false
	s2.opt.afterOpen = func(rel string, _ int) {
		if rel == "src/util/util.go" && !swapped {
			swapped = true
			os.Remove(filepath.Join(s2.dir, rel))
			os.Mkdir(filepath.Join(s2.dir, rel), 0o755)
		}
	}
	d2 := s2.refresh()
	if !swapped {
		t.Fatal("the hook did not run")
	}
	// The old file that was opened is sent, or the swap was seen: the path
	// is then left out and deleted for now (or already sent as a directory).
	// Every one of them converges on the host with the next refresh.
	h := d2.entries["src/util/util.go"]
	gone := false
	for _, p := range d2.header.Deleted {
		gone = gone || p == "src/util/util.go"
	}
	if !gone && (h == nil || (h.Typeflag != tar.TypeDir && d2.bodies["src/util/util.go"] != "package util // edited\n")) {
		t.Fatalf("delta: %s deleted %v body %q", keys(d2.entries), d2.header.Deleted, d2.bodies["src/util/util.go"])
	}
	ap, err := ApplyDelta(context.Background(), bytes.NewReader(d2.raw), s2.layer, s2.manifest, ImportOptions{noSync: true, IDBase: idBase})
	if err != nil {
		t.Fatal(err)
	}
	s2.manifest = ap.Manifest
	s2.opt.afterOpen = nil
	s2.sync()
	equalTrees(t, layerTree(t, s2.layer), snapshot(t, s2.dir))
	if fi, err := os.Lstat(filepath.Join(s2.layer, Dir, "src/util/util.go")); err != nil || !fi.IsDir() {
		t.Errorf("the layer holds %v %v where the host has a directory", fi, err)
	}
}

func TestRefreshFileChangingWhileReadIsRetriedOnce(t *testing.T) {
	s := newSession(t, Options{})
	write(t, s.dir, "src/main.go", "package main // v2\n", 0o644)
	attempts := 0
	s.opt.afterOpen = func(rel string, attempt int) {
		if rel == "src/main.go" && attempt == 0 && attempts == 0 {
			attempts++
			f, _ := os.OpenFile(filepath.Join(s.dir, rel), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("// grew\n")
			f.Close()
		}
	}
	d, _ := s.sync()
	if d.bodies["src/main.go"] != "package main // v2\n// grew\n" {
		t.Errorf("body %q", d.bodies["src/main.go"])
	}
	// A file that never holds still ends the refresh without having written
	// anything.
	write(t, s.dir, "src/main.go", "package main // v3\n", 0o644)
	opens := 0
	s.opt.afterOpen = func(rel string, attempt int) {
		if rel == "src/main.go" {
			opens++
			f, _ := os.OpenFile(filepath.Join(s.dir, rel), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("x")
			f.Close()
		}
	}
	var buf bytes.Buffer
	_, err := Refresh(context.Background(), s.dir, s.opt, s.cache, &buf)
	if !errors.Is(err, ErrChanged) || !strings.Contains(err.Error(), "src/main.go") {
		t.Fatalf("got %v", err)
	}
	// Two reads of the file for each of the two walks of the refresh, and
	// no more.
	if opens != 4 {
		t.Errorf("the file was opened %d times, want 4", opens)
	}
	if buf.Len() != 0 {
		t.Errorf("a failed refresh wrote %d bytes", buf.Len())
	}
}

func TestRefreshLargeFilesAreHashedThenSent(t *testing.T) {
	s := newSession(t, Options{stageLimit: 16})
	big := strings.Repeat("0123456789", 5000)
	write(t, s.dir, "big.bin", big, 0o644)
	d, _ := s.sync()
	if d.bodies["big.bin"] != big {
		t.Fatalf("body length %d", len(d.bodies["big.bin"]))
	}
	// An edit of the large file, and a touch of it.
	write(t, s.dir, "big.bin", strings.Repeat("9876543210", 5000), 0o644)
	d, _ = s.sync()
	if keys(d.entries) != "big.bin" {
		t.Fatalf("delta: %s", keys(d.entries))
	}
	touchPast(t, filepath.Join(s.dir, "big.bin"))
	d, _ = s.sync()
	if !d.res.Empty {
		t.Fatalf("a touch of a large file sent %s", keys(d.entries))
	}
}

func TestRefreshWithoutACacheIsAnError(t *testing.T) {
	_, err := Refresh(context.Background(), t.TempDir(), Options{}, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "cache") {
		t.Errorf("got %v", err)
	}
}

func TestRefreshHonoursExcludes(t *testing.T) {
	s := newSession(t, Options{Exclude: []string{"*.log"}})
	write(t, s.dir, "noise.log", "x", 0o644)
	d, _ := s.sync()
	if !d.res.Empty {
		t.Fatalf("an excluded file gave a delta: %s", keys(d.entries))
	}
	if d.res.Stats.Excluded != 1 {
		t.Errorf("Excluded = %d", d.res.Stats.Excluded)
	}
}

// makeDelta frames a header and an archive the way Refresh does.
func makeDelta(t testing.TB, h DeltaHeader, archive []byte) []byte {
	t.Helper()
	head, err := encodeDeltaHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	return append(head, archive...)
}

func TestApplyDeltaRefusesBeforeChangingAnything(t *testing.T) {
	s := newSession(t, Options{})
	before := layerTree(t, s.layer)
	empty := makeTar(t)
	ok := hashOf("x")
	cases := []struct {
		name   string
		stream []byte
		opt    ImportOptions
		text   string
		is     error
	}{
		{"a path the project does not hold", makeDelta(t, DeltaHeader{Deleted: []string{"nothing/here"}, ManifestSHA256: ok}, empty), ImportOptions{}, "does not hold", ErrBadDelta},
		{"a path above the project", makeDelta(t, DeltaHeader{Deleted: []string{"../etc"}, ManifestSHA256: ok}, empty), ImportOptions{}, "deleted path 0", ErrBadDelta},
		{"an absolute path", makeDelta(t, DeltaHeader{Deleted: []string{"/etc"}, ManifestSHA256: ok}, empty), ImportOptions{}, "absolute", ErrBadDelta},
		{"an unclean path", makeDelta(t, DeltaHeader{Deleted: []string{"src//main.go"}, ManifestSHA256: ok}, empty), ImportOptions{}, "clean", ErrBadDelta},
		{"paths out of order", makeDelta(t, DeltaHeader{Deleted: []string{"src", "README.md"}, ManifestSHA256: ok}, empty), ImportOptions{}, "order", ErrBadDelta},
		{"a path twice", makeDelta(t, DeltaHeader{Deleted: []string{"src", "src"}, ManifestSHA256: ok}, empty), ImportOptions{}, "order", ErrBadDelta},
		{"a path below another", makeDelta(t, DeltaHeader{Deleted: []string{"src", "src/main.go"}, ManifestSHA256: ok}, empty), ImportOptions{}, "below another", ErrBadDelta},
		{"totals over the entry budget", makeDelta(t, DeltaHeader{Entries: 5, ManifestSHA256: ok}, empty), ImportOptions{MaxEntries: 4}, "budget", nil},
		{"totals over the byte budget", makeDelta(t, DeltaHeader{Bytes: 5000, ManifestSHA256: ok}, empty), ImportOptions{MaxBytes: 4999}, "budget", nil},
		{"a hash that is not a hash", makeDelta(t, DeltaHeader{ManifestSHA256: "xyz"}, empty), ImportOptions{}, "hash", ErrBadDelta},
		{"a stream that is not a delta", []byte("hello"), ImportOptions{}, "header", ErrBadDelta},
		{"a header announced larger than allowed", append([]byte{0xff, 0xff, 0xff, 0xff}, "x"...), ImportOptions{}, "more than", ErrBadDelta},
		{"a header cut short", append([]byte{0, 0, 1, 0}, "{}"...), ImportOptions{}, "header", ErrBadDelta},
		{"another format", append([]byte{0, 0, 0, 37}, []byte(`{"format":"other","deleted":[],"x":1}`)...), ImportOptions{}, "", ErrBadDelta},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.opt.IDBase = idBase
			_, err := ApplyDelta(context.Background(), bytes.NewReader(tc.stream), s.layer, s.manifest, tc.opt)
			if err == nil {
				t.Fatal("accepted")
			}
			if errors.Is(err, ErrLayerInconsistent) {
				t.Errorf("the layer is said to be inconsistent, but nothing was changed: %v", err)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("error %v does not wrap %v", err, tc.is)
			}
			if tc.text != "" && !strings.Contains(err.Error(), tc.text) {
				t.Errorf("error %q does not mention %q", err, tc.text)
			}
			equalTrees(t, layerTree(t, s.layer), before)
		})
	}
}

func TestApplyDeltaWithAWrongHashIsInconsistent(t *testing.T) {
	s := newSession(t, Options{})
	write(t, s.dir, "src/main.go", "package main // edited\n", 0o644)
	d := s.refresh()
	// The header promises a manifest the archive does not produce.
	h := d.header
	h.ManifestSHA256 = hashOf("something else")
	stream := makeDelta(t, h, d.raw[4+len(mustJSON(t, d.header)):])
	_, err := ApplyDelta(context.Background(), bytes.NewReader(stream), s.layer, s.manifest, ImportOptions{noSync: true, IDBase: idBase})
	if !errors.Is(err, ErrLayerInconsistent) {
		t.Fatalf("got %v", err)
	}
	// The totals count too.
	h = d.header
	h.Entries++
	stream = makeDelta(t, h, d.raw[4+len(mustJSON(t, d.header)):])
	_, err = ApplyDelta(context.Background(), bytes.NewReader(stream), s.layer, s.manifest, ImportOptions{noSync: true, IDBase: idBase})
	if !errors.Is(err, ErrLayerInconsistent) {
		t.Fatalf("got %v", err)
	}
}

func mustJSON(t testing.TB, h DeltaHeader) []byte {
	t.Helper()
	b, err := encodeDeltaHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	return b[4:]
}

func TestApplyDeltaFailureAfterTheFirstChangeIsInconsistent(t *testing.T) {
	s := newSession(t, Options{})
	d := s.refresh() // nothing changed: build a delta by hand
	_ = d
	// Delete a file, then send an archive that is cut short.
	m := s.manifest
	hash, err := m.Hash()
	if err != nil {
		t.Fatal(err)
	}
	stream := makeDelta(t, DeltaHeader{Deleted: []string{"README.md"}, ManifestSHA256: hash, Entries: int64(len(m.Entries)), Bytes: 100}, []byte("garbage that is not a tar archive at all, padded to be long enough to be read as a header block"+strings.Repeat(" ", 600)))
	_, err = ApplyDelta(context.Background(), bytes.NewReader(stream), s.layer, m, ImportOptions{noSync: true, IDBase: idBase})
	if !errors.Is(err, ErrLayerInconsistent) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(s.layer, Dir, "README.md")); err == nil {
		t.Error("the deletion did not happen: the test does not exercise the case")
	}
}

func TestApplyDeltaReplacesFilesWithNewInodes(t *testing.T) {
	s := newSession(t, Options{})
	target := filepath.Join(s.layer, Dir, "src/main.go")
	old, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	before := statOf(t, target)
	write(t, s.dir, "src/main.go", "package main // v2, and longer\n", 0o644)
	d, _ := s.sync()
	_ = d
	after := statOf(t, target)
	if before.Ino == after.Ino {
		t.Error("the file was written in place: it must be a new inode")
	}
	b, _ := io.ReadAll(old)
	if string(b) != "package main\n" {
		t.Errorf("a descriptor opened before the delta reads %q: the old inode was changed", b)
	}
}

func TestApplyDeltaRefusesWhatAHandMadeArchiveCannot(t *testing.T) {
	cases := map[string][]byte{
		"a hard link":                              makeTar(t, te{name: "zz", typ: tar.TypeLink, link: "README.md"}),
		"a name that leaves the project":           makeTar(t, te{name: "../outside", body: "x"}),
		"a file where its directory is not listed": makeTar(t, te{name: "README.md/child", body: "x"}),
		"an entry through a link":                  makeTar(t, te{name: "link", typ: tar.TypeSymlink, link: "src"}, te{name: "link/x", body: "x"}),
	}
	for name, archive := range cases {
		t.Run(name, func(t *testing.T) {
			s := newSession(t, Options{})
			hash, _ := s.manifest.Hash()
			stream := makeDelta(t, DeltaHeader{ManifestSHA256: hash, Entries: int64(len(s.manifest.Entries)) + 5, Bytes: 100}, archive)
			_, err := ApplyDelta(context.Background(), bytes.NewReader(stream), s.layer, s.manifest, ImportOptions{noSync: true, IDBase: idBase})
			if err == nil {
				t.Fatal("accepted")
			}
			// Nothing was written outside the project, and nothing was
			// written through the link of the project.
			ents, _ := os.ReadDir(s.layer)
			if len(ents) != 1 || ents[0].Name() != Dir {
				t.Errorf("entries beside the workspace: %v", ents)
			}
			if _, err := os.Lstat(filepath.Join(s.layer, Dir, "src", "x")); err == nil {
				t.Error("a file was written through the link")
			}
		})
	}
}

func TestMergeManifestAgainstAScan(t *testing.T) {
	// A delta that removes a directory and puts a file in its place leaves
	// no entry below it.
	s := newSession(t, Options{})
	os.RemoveAll(filepath.Join(s.dir, "src"))
	write(t, s.dir, "src", "now a file", 0o644)
	d, ap := s.sync()
	if keys(d.entries) != "src" {
		t.Fatalf("delta: %s", keys(d.entries))
	}
	for _, e := range ap.Manifest.Entries {
		if strings.HasPrefix(e.Path, "src/") {
			t.Errorf("a path below the replaced directory survived: %s", e.Path)
		}
	}
}

func TestDeltaHeaderRoundTrip(t *testing.T) {
	h := DeltaHeader{Deleted: []string{"a", "a-b", "b/c"}, ManifestSHA256: hashOf("m"), Entries: 4, Bytes: 9}
	b, err := encodeDeltaHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(b) != uint32(len(b)-4) {
		t.Error("the length prefix is wrong")
	}
	got, err := ReadDeltaHeader(bytes.NewReader(append(b, "tar bytes follow"...)))
	if err != nil {
		t.Fatal(err)
	}
	h.Format = DeltaFormat
	if strings.Join(got.Deleted, ",") != "a,a-b,b/c" || got.ManifestSHA256 != h.ManifestSHA256 || got.Entries != 4 || got.Bytes != 9 {
		t.Errorf("got %+v", got)
	}
	var generic map[string]any
	if err := json.Unmarshal(b[4:], &generic); err != nil || len(generic) != 5 {
		t.Errorf("header fields: %v %v", generic, err)
	}
}

func FuzzDeltaHeader(f *testing.F) {
	good, _ := encodeDeltaHeader(DeltaHeader{Deleted: []string{"a", "b/c"}, ManifestSHA256: hashOf("m"), Entries: 3, Bytes: 5})
	f.Add(good[4:])
	f.Add([]byte(`{"format":"sandmeter.delta/1","deleted":["../x"],"manifest_sha256":"` + hashOf("m") + `","entries":1,"bytes":1}`))
	f.Add([]byte(`{"format":"sandmeter.delta/1","deleted":["a","a/b"],"manifest_sha256":"` + hashOf("m") + `","entries":1,"bytes":1}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`[`))
	f.Add([]byte(`{"format":"sandmeter.delta/1","deleted":null,"manifest_sha256":"` + hashOf("m") + `"} extra`))
	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := ParseDeltaHeader(data)
		if err != nil {
			if !errors.Is(err, ErrBadDelta) {
				t.Fatalf("an error that is not ErrBadDelta: %v", err)
			}
			return
		}
		// What is accepted is well formed: every path passes CheckPath, the
		// order is strict and nothing lies below another.
		seen := map[string]bool{}
		for i, p := range h.Deleted {
			if err := changeset.CheckPath(p); err != nil {
				t.Fatalf("accepted the path %q: %v", p, err)
			}
			if i > 0 && h.Deleted[i-1] >= p {
				t.Fatalf("accepted unordered paths %q %q", h.Deleted[i-1], p)
			}
			for a := parentOf(p); a != ""; a = parentOf(a) {
				if seen[a] {
					t.Fatalf("accepted %q below %q", p, a)
				}
			}
			seen[p] = true
		}
		if h.Format != DeltaFormat || !isHexSHA256(h.ManifestSHA256) || h.Entries < 0 || h.Bytes < 0 {
			t.Fatalf("accepted %+v", h)
		}
		// Re-encoding what was accepted is accepted again.
		again, err := encodeDeltaHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseDeltaHeader(again[4:]); err != nil {
			t.Fatalf("a header that was accepted is not accepted again: %v", err)
		}
	})
}
