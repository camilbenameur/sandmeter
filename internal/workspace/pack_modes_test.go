package workspace

import (
	"archive/tar"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A directory with the setgid and sticky bits, and a file with setuid, reach
// the sandbox with permission bits only, in the manifest, in the archive and
// in the layer.
func TestPackMasksSpecialModeBitsOfDirectoriesAndFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "shared"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "shared"), 0o777|os.ModeSticky|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "shared/tool", "x", 0o755)
	if err := os.Chmod(filepath.Join(dir, "shared/tool"), 0o755|os.ModeSetuid|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if st := statOf(t, filepath.Join(dir, "shared")); st.Mode&0o7000 != 0o3000 {
		t.Skipf("this file system keeps no setgid or sticky bit on a directory: %o", st.Mode)
	}
	p, archive := mustPack(t, dir, Options{})
	for _, name := range []string{"shared", "shared/tool"} {
		e := entryAt(t, p.Manifest, name)
		if e.Mode&^0o777 != 0 {
			t.Errorf("%s: manifest mode %o", name, e.Mode)
		}
	}
	if e := entryAt(t, p.Manifest, "shared"); e.Mode != 0o777 {
		t.Errorf("shared: mode %o, want 777", e.Mode)
	}
	_, hdrs, _ := readArchive(t, archive)
	for name, h := range hdrs {
		if h.Mode&^0o777 != 0 {
			t.Errorf("%s: archive mode %o", name, h.Mode)
		}
		if h.Typeflag == tar.TypeDir && name != "shared/" {
			t.Errorf("unexpected directory %s", name)
		}
	}
	layer, imp := mustImport(t, archive)
	if imp.ManifestSHA256 != p.ManifestSHA256 {
		t.Errorf("hashes differ: %s %s", imp.ManifestSHA256, p.ManifestSHA256)
	}
	for _, name := range []string{"shared", "shared/tool"} {
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(layer, Dir, name), &st); err != nil {
			t.Fatal(err)
		}
		if st.Mode&0o7000 != 0 {
			t.Errorf("%s in the layer has the mode %o", name, st.Mode)
		}
	}
	// And a refresh does not see a change in what the pack wrote.
	s := &session{t: t, dir: dir, layer: layer, cache: p.Cache, manifest: imp.Manifest, hash: imp.ManifestSHA256}
	if d := s.refresh(); !d.res.Empty {
		t.Errorf("a refresh found a change in a project that was not touched: %s", keys(d.entries))
	}
}
