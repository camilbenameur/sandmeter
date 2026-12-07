package workspace

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/changeset"
)

// idBase is the id base the tests import with. They run without privilege, so
// no owner is applied; the extractor still reports the owner it would apply,
// which is what the tests check.
const idBase = 1879048192

// write creates the file rel under dir with its parent directories.
func write(t testing.TB, dir, rel, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func symlink(t testing.TB, dir, rel, target string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

func mkdir(t testing.TB, dir, rel string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

// sample builds a small project and returns its directory.
func sample(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "README.md", "hello\n", 0o644)
	write(t, dir, "src/main.go", "package main\n", 0o644)
	write(t, dir, "src/util/util.go", "package util\n", 0o644)
	write(t, dir, "bin/run.sh", "#!/bin/sh\n", 0o755)
	write(t, dir, "empty/.keep", "", 0o600)
	mkdir(t, dir, "emptydir", 0o755)
	symlink(t, dir, "link", "src/main.go")
	symlink(t, dir, "dangling", "nowhere")
	return dir
}

func mustPack(t testing.TB, dir string, opt Options) (*Packed, []byte) {
	t.Helper()
	var buf bytes.Buffer
	p, err := Pack(context.Background(), dir, opt, &buf)
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	return p, buf.Bytes()
}

// mustImport imports the archive into a fresh layer directory and returns the
// layer directory and the result.
func mustImport(t testing.TB, archive []byte) (string, *Imported) {
	t.Helper()
	layer := t.TempDir()
	imp, err := Import(context.Background(), bytes.NewReader(archive), layer, ImportOptions{noSync: true, IDBase: idBase})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	return layer, imp
}

// snapshot describes a tree: for each path, its type, mode (permission bits),
// content hash or link target.
func snapshot(t testing.TB, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if rel == "." {
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			out[rel] = "link " + target
		case fi.IsDir():
			out[rel] = "dir " + modeText(fi.Mode().Perm())
		case fi.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			out[rel] = "file " + modeText(fi.Mode().Perm()) + " " + hex.EncodeToString(sum[:])
		default:
			out[rel] = "other " + fi.Mode().String()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func modeText(m fs.FileMode) string { return strings.TrimPrefix(m.String(), "-") }

func equalTrees(t testing.TB, got, want map[string]string) {
	t.Helper()
	var keys []string
	seen := map[string]bool{}
	for k := range got {
		keys = append(keys, k)
		seen[k] = true
	}
	for k := range want {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	bad := false
	for _, k := range keys {
		if got[k] != want[k] {
			t.Errorf("%s: got %q, want %q", k, got[k], want[k])
			bad = true
		}
	}
	if bad {
		t.FailNow()
	}
}

// layerTree returns the snapshot of layer/workspace.
func layerTree(t testing.TB, layer string) map[string]string {
	t.Helper()
	return snapshot(t, filepath.Join(layer, Dir))
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// entryAt returns the entry of a manifest at a path.
func entryAt(t testing.TB, m changeset.Import, p string) changeset.ImportEntry {
	t.Helper()
	e, ok := m.Lookup(p)
	if !ok {
		t.Fatalf("the manifest has no entry for %q", p)
	}
	return e
}

func reasonsOf(sk []Skip) map[string]string {
	out := map[string]string{}
	for _, s := range sk {
		out[s.Path] = s.Reason
	}
	return out
}

// touchPast sets the times of a path well in the past, so that a refresh
// trusts a hash taken after it.
func touchPast(t testing.TB, p string) {
	t.Helper()
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
}

func discard() io.Writer { return io.Discard }

// statOf returns the raw stat of a path without following links.
func statOf(t testing.TB, p string) syscall.Stat_t {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// mknodWhiteout creates the character device 0:0 overlayfs uses for a
// deletion. An unprivileged user may create it; a skip says where it cannot.
func mknodWhiteout(t testing.TB, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mknod(p, unix.S_IFCHR, 0); err != nil {
		t.Skipf("this host does not let an unprivileged user create a whiteout (%v)", err)
	}
}
