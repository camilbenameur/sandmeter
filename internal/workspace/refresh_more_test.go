package workspace

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A hash is trusted without reading the file only for a file whose stat tuple
// is the one the cache holds and whose times are older than the window.
func TestRefreshStatCacheIsTrustedOnlyWhenItMayBe(t *testing.T) {
	t.Run("files younger than the window are read again", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "a", "aaaa", 0o644)
		write(t, dir, "b", "bbbb", 0o644)
		p, _ := mustPack(t, dir, Options{})
		opens := map[string]int{}
		opt := Options{afterOpen: func(rel string, attempt int) { opens[rel]++ }}
		var buf bytes.Buffer
		res, err := Refresh(context.Background(), dir, opt, p.Cache, &buf)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Empty || opens["a"] != 1 || opens["b"] != 1 {
			t.Errorf("empty %v, opens %v: files that were written moments ago must be read again", res.Empty, opens)
		}
	})

	t.Run("old files with the same tuple are not read, and any change of the tuple is", func(t *testing.T) {
		dir := t.TempDir()
		old := time.Now().Add(-time.Hour)
		for _, f := range []string{"keep", "edited", "chmoded"} {
			write(t, dir, f, "aaaa", 0o644)
			if err := os.Chtimes(filepath.Join(dir, f), old, old); err != nil {
				t.Fatal(err)
			}
		}
		// The change time cannot be set: it is when the times were set, and
		// the hash is trusted once that is more than the window ago.
		time.Sleep(mtimeWindow + 200*time.Millisecond)
		p, _ := mustPack(t, dir, Options{})
		opens := map[string]int{}
		opt := Options{afterOpen: func(rel string, attempt int) { opens[rel]++ }}
		refresh := func() (*RefreshResult, *delta) {
			t.Helper()
			var buf bytes.Buffer
			res, err := Refresh(context.Background(), dir, opt, p.Cache, &buf)
			if err != nil {
				t.Fatal(err)
			}
			return res, parseDelta(t, res, buf.Bytes())
		}
		res, _ := refresh()
		if !res.Empty || len(opens) != 0 {
			t.Fatalf("nothing changed: empty %v, opened %v", res.Empty, opens)
		}

		// A same-size edit, with the modification time put back as touch -r
		// does: the change time moves, and the edit is found.
		if err := os.WriteFile(filepath.Join(dir, "edited"), []byte("AAAA"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(filepath.Join(dir, "edited"), old, old); err != nil {
			t.Fatal(err)
		}
		res, d := refresh()
		if res.Empty || d.bodies["edited"] != "AAAA" {
			t.Errorf("the edit was missed: empty %v, delta %s", res.Empty, keys(d.entries))
		}
		if opens["edited"] != 1 || opens["keep"] != 0 {
			t.Errorf("opens %v", opens)
		}

		// A change of mode alone is a change of the tuple, and is sent.
		if err := os.Chmod(filepath.Join(dir, "chmoded"), 0o600); err != nil {
			t.Fatal(err)
		}
		p.Cache = res.Cache
		res, d = refresh()
		if res.Empty || d.entries["chmoded"] == nil || d.entries["chmoded"].Mode != 0o600 {
			t.Errorf("the chmod was missed: empty %v, delta %s", res.Empty, keys(d.entries))
		}
	})
}

// parseDelta parses what a refresh wrote, as session.refresh does.
func parseDelta(t *testing.T, res *RefreshResult, raw []byte) *delta {
	t.Helper()
	s := &session{t: t}
	return s.parse(res, raw)
}

// A delta larger than the spool's memory goes to a file and comes back whole.
func TestRefreshSpoolsALargeDeltaToAFile(t *testing.T) {
	s := newSession(t, Options{spoolMemory: 8})
	big := strings.Repeat("0123456789", 5000)
	write(t, s.dir, "big.bin", big, 0o644)
	write(t, s.dir, "src/main.go", "package main // edited with a few more bytes\n", 0o644)
	write(t, s.dir, "new/dir/file.txt", "new\n", 0o644)
	d, ap := s.sync()
	if ap == nil || d.bodies["big.bin"] != big || d.bodies["src/main.go"] != "package main // edited with a few more bytes\n" {
		t.Fatalf("the delta that went through the spool is not the one that was made: %s", keys(d.entries))
	}
}

// A file too large to stage is hashed, and read again to be sent: it must be
// the same file the second time, and a file that is not ends the refresh
// before anything is written.
func TestRefreshLargeFileThatChangesBetweenThePasses(t *testing.T) {
	big := strings.Repeat("0123456789", 5000)
	for name, change := range map[string]func(p string){
		"its times": func(p string) {
			future := time.Now().Add(time.Hour)
			if err := os.Chtimes(p, future, future); err != nil {
				t.Error(err)
			}
		},
		"its content": func(p string) {
			if err := os.WriteFile(p, []byte(strings.Repeat("x", len(big))), 0o644); err != nil {
				t.Error(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSession(t, Options{stageLimit: 16})
			write(t, s.dir, "big.bin", big, 0o644)
			s.sync()
			write(t, s.dir, "big.bin", strings.Repeat("9876543210", 5000), 0o644)
			calls := 0
			s.opt.betweenPasses = func(rel string) {
				calls++
				change(filepath.Join(s.dir, rel))
			}
			var buf bytes.Buffer
			_, err := Refresh(context.Background(), s.dir, s.opt, s.cache, &buf)
			if !errors.Is(err, ErrChanged) || !strings.Contains(err.Error(), "big.bin") {
				t.Fatalf("got %v", err)
			}
			if buf.Len() != 0 {
				t.Errorf("a refresh that failed wrote %d bytes", buf.Len())
			}
			// The walk is tried again once, and fails the same way.
			if calls != 2 {
				t.Errorf("the hook ran %d times, want 2", calls)
			}
		})
	}
}

// Names that sort between a directory and its children: a, a-b, a.b, a0, and
// a/x. A delta that removes the directory must not take its neighbours, and
// the manifest hash is the client's at every step.
func TestDeltaWithNamesThatSortAroundADirectory(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a/x", "a/y/z", "a-b", "a.b", "a0", "a+b/y", "a b", "a1/k"} {
		write(t, dir, name, "content of "+name, 0o644)
	}
	p, archive := mustPack(t, dir, Options{})
	layer, imp := mustImport(t, archive)
	if imp.ManifestSHA256 != p.ManifestSHA256 {
		t.Fatalf("import hash %s, pack hash %s", imp.ManifestSHA256, p.ManifestSHA256)
	}
	s := &session{t: t, dir: dir, layer: layer, cache: p.Cache, manifest: imp.Manifest, hash: imp.ManifestSHA256}

	// Delete the directory a.
	if err := os.RemoveAll(filepath.Join(dir, "a")); err != nil {
		t.Fatal(err)
	}
	d, ap := s.sync()
	if strings.Join(ap.Deleted, " ") != "a" {
		t.Fatalf("deleted %v", ap.Deleted)
	}
	for _, keep := range []string{"a-b", "a.b", "a0", "a+b/y", "a b", "a1/k"} {
		if _, ok := ap.Manifest.Lookup(keep); !ok {
			t.Errorf("%s was dropped from the manifest with the directory a (delta %s)", keep, keys(d.entries))
		}
	}
	// Edit a neighbour.
	write(t, dir, "a-b", "edited", 0o644)
	s.sync()
	// Put the directory back, under a file that takes its place for a while.
	write(t, dir, "a", "a file", 0o644)
	s.sync()
	if err := os.Remove(filepath.Join(dir, "a")); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "a/x", "again", 0o644)
	s.sync()
	// The file a0 becomes a directory, and goes.
	if err := os.Remove(filepath.Join(dir, "a0")); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "a0/more", "a0 is a directory now", 0o644)
	s.sync()
	// A last delta that removes a0, which has the same neighbours.
	if err := os.RemoveAll(filepath.Join(dir, "a0")); err != nil {
		t.Fatal(err)
	}
	s.sync()
	for _, keep := range []string{"a", "a/x", "a-b", "a.b", "a+b/y", "a b", "a1/k"} {
		if _, ok := s.manifest.Lookup(keep); !ok {
			t.Errorf("%s is not in the manifest at the end", keep)
		}
	}
}
