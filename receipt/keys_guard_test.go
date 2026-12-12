//go:build unix

package receipt

import (
	"crypto/ed25519"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUnreadablePublicKeysDoNotLetAKeyBeReplaced: "no public key" lets
// LoadOrCreateKey make a new signing key, so only a public key that is
// certainly absent counts as none. A pub directory that cannot be read
// (a mode, a file in its place) is an error that names it, and nothing is
// created.
func TestUnreadablePublicKeysDoNotLetAKeyBeReplaced(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory of mode 000")
	}
	discard := slog.New(slog.DiscardHandler)
	for name, damage := range map[string]func(t *testing.T, dir string){
		"a pub directory of mode 000": func(t *testing.T, dir string) {
			if err := os.Chmod(filepath.Join(dir, "pub"), 0); err != nil {
				t.Fatal(err)
			}
		},
		"a file in place of pub": func(t *testing.T, dir string) {
			p := filepath.Join(dir, "pub")
			if err := os.RemoveAll(p); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
	} {
		dir := keyDir(t)
		if _, _, err := CreateKey(dir); err != nil {
			t.Fatal(err)
		}
		path := KeyPath(dir)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		damage(t, dir)
		t.Cleanup(func() { os.Chmod(filepath.Join(dir, "pub"), 0o755) })

		got, err := loadOrCreateKey(path, discard)
		if err == nil || got != nil {
			t.Errorf("%s: loadOrCreateKey returned a key (%v): %v", name, got != nil, err)
			continue
		}
		if !strings.Contains(err.Error(), filepath.Join(dir, "pub")) || !strings.Contains(err.Error(), "no signing key is created") {
			t.Errorf("%s: the error does not name the directory and say that nothing was created: %v", name, err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: a signing key now exists at %s", name, path)
		}
	}

	// An unreadable sibling is refused the same way.
	dir := keyDir(t)
	sibling := filepath.Join(dir, "receipt.key.pub")
	if err := os.Symlink("loop", filepath.Join(dir, "loop")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop/x", sibling); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(filepath.Join(dir, "receipt.key"), discard); err == nil || !strings.Contains(err.Error(), sibling) {
		t.Errorf("a sibling that cannot be examined: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "receipt.key")); !errors.Is(err, fs.ErrNotExist) {
		t.Error("a signing key was created beside a sibling that could not be examined")
	}
}

// TestKeyDirectoryIsCheckedOnEveryLoad: a key directory that others can
// write is refused when its key is loaded, not only when it is created. They
// could remove the key, and with it the identity of the receipts, or put
// another key in its place.
func TestKeyDirectoryIsCheckedOnEveryLoad(t *testing.T) {
	dir := keyDir(t)
	key, _, err := CreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	// Loading works while the directory is private, and as it is made
	// readable to others.
	for _, perm := range []fs.FileMode{0o700, 0o755} {
		if err := os.Chmod(dir, perm); err != nil {
			t.Fatal(err)
		}
		if got, err := LoadKeyDir(dir); err != nil || !got.Equal(key) {
			t.Fatalf("mode %04o: LoadKeyDir: %v", perm, err)
		}
		if got, err := loadOrCreateKey(KeyPath(dir), slog.New(slog.DiscardHandler)); err != nil || !got.Equal(key) {
			t.Fatalf("mode %04o: loadOrCreateKey: %v", perm, err)
		}
	}
	// A directory that is not there is not a directory fault: the key is
	// missing, and the caller is told how to create it.
	if _, err := LoadKeyDir(filepath.Join(dir, "absent")); !errors.Is(err, ErrNoKey) || !strings.Contains(err.Error(), "CreateKey") {
		t.Errorf("a directory that is not there: %v", err)
	}
	for _, perm := range []fs.FileMode{0o775, 0o757, 0o777} {
		if err := os.Chmod(dir, perm); err != nil {
			t.Fatal(err)
		}
		before := names(t, filepath.Join(dir, "pub"))
		if _, err := LoadKeyDir(dir); err == nil || !strings.Contains(err.Error(), "group or others can write") {
			t.Errorf("mode %04o: LoadKeyDir: %v", perm, err)
		}
		if _, err := loadOrCreateKey(KeyPath(dir), slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "group or others can write") {
			t.Errorf("mode %04o: loadOrCreateKey: %v", perm, err)
		}
		// Nothing was written in the directory on the way.
		if err := os.Remove(PublicKeyPath(dir, pub)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadKeyDir(dir); err == nil {
			t.Errorf("mode %04o: LoadKeyDir took the key", perm)
		}
		if got := names(t, filepath.Join(dir, "pub")); len(got) != 0 || len(before) != 1 {
			t.Errorf("mode %04o: the pub directory held %v and now holds %v", perm, before, got)
		}
		if _, err := WritePublicKey(dir, pub); err != nil {
			t.Fatal(err)
		}
	}
}
