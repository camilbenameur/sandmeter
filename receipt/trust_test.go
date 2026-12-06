//go:build unix

package receipt

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrustDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config", "known-keys")
	trust := NewTrustDir(dir)
	if trust.Dir() != dir {
		t.Fatalf("Dir() = %s", trust.Dir())
	}
	a, _ := newKey(t)
	b, _ := newKey(t)

	// Nothing is pinned, and asking creates nothing.
	if _, _, err := trust.Lookup(KeyID(a)); !errors.Is(err, ErrNotPinned) {
		t.Errorf("Lookup in a directory that does not exist: %v", err)
	}
	if _, err := trust.Pinned("local"); !errors.Is(err, ErrNotPinned) {
		t.Errorf("Pinned in a directory that does not exist: %v", err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("looking a key up created the trust directory")
	}

	// First use: the key is pinned under its label.
	pinned, err := trust.Pin(a, "local")
	if err != nil || !pinned {
		t.Fatalf("Pin: pinned = %v, err = %v", pinned, err)
	}
	if got := mode(t, dir); got != fs.ModeDir|0o700 {
		t.Errorf("the trust directory has mode %v", got)
	}
	file := filepath.Join(dir, "local.pem")
	text, err := os.ReadFile(file)
	if err != nil || !bytes.HasPrefix(text, []byte("-----BEGIN PUBLIC KEY-----\n")) {
		t.Fatalf("the pinned key is written as %q (%v)", text, err)
	}
	if got, err := trust.Pinned("local"); err != nil || !got.Equal(a) {
		t.Errorf("Pinned: %v", err)
	}
	got, label, err := trust.Lookup(KeyID(a))
	if err != nil || !got.Equal(a) || label != "local" {
		t.Errorf("Lookup = %x, %q, %v", got, label, err)
	}
	if _, _, err := trust.Lookup(KeyID(b)); !errors.Is(err, ErrNotPinned) || !strings.Contains(err.Error(), KeyID(b)) {
		t.Errorf("Lookup of a key that is not pinned: %v", err)
	}

	// Pinning the same key again changes nothing.
	pinned, err = trust.Pin(a, "local")
	if err != nil || pinned {
		t.Errorf("Pin of the same key: pinned = %v, err = %v", pinned, err)
	}
	if after, _ := os.ReadFile(file); !bytes.Equal(after, text) {
		t.Error("pinning the same key again rewrote the file")
	}

	// Another key under the same label: the service key changed.
	pinned, err = trust.Pin(b, "local")
	if !errors.Is(err, ErrKeyChanged) || pinned || !strings.Contains(err.Error(), "the service key changed") || !strings.Contains(err.Error(), KeyID(a)) || !strings.Contains(err.Error(), KeyID(b)) || !strings.Contains(err.Error(), file) {
		t.Errorf("Pin of another key under the same label: pinned = %v, err = %v", pinned, err)
	}
	if after, _ := os.ReadFile(file); !bytes.Equal(after, text) {
		t.Fatal("the pinned key was replaced")
	}
	if got, _, err := trust.Lookup(KeyID(a)); err != nil || !got.Equal(a) {
		t.Errorf("the first key is no longer found: %v", err)
	}

	// The same key under two labels is found under the first; another label
	// holds another key.
	if _, err := trust.Pin(b, "ci-runner_2.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := trust.Pin(a, "zz-copy"); err != nil {
		t.Fatal(err)
	}
	if _, label, err := trust.Lookup(KeyID(a)); err != nil || label != "local" {
		t.Errorf("Lookup = %q, %v", label, err)
	}
	if got, label, err := trust.Lookup(KeyID(b)); err != nil || !got.Equal(b) || label != "ci-runner_2.example" {
		t.Errorf("Lookup = %q, %v", label, err)
	}

	// A key in the form the first builds wrote, dropped in by hand, counts.
	legacy := filepath.Join(dir, "by-hand.pem")
	if err := os.WriteFile(legacy, readV1(t, "key.pub"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, label, err := trust.Lookup("e3fe53e2a733fc90"); err != nil || !got.Equal(v1Key(t)) || label != "by-hand" {
		t.Errorf("Lookup of a key placed by hand = %q, %v", label, err)
	}
	// Files that are not keys of this store are not read.
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("notes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := trust.Lookup(KeyID(a)); err != nil {
		t.Errorf("Lookup beside a file that is not a key: %v", err)
	}
}

func TestTrustDirRefuses(t *testing.T) {
	a, _ := newKey(t)
	b, _ := newKey(t)

	// Labels are plain file names.
	trust := NewTrustDir(filepath.Join(t.TempDir(), "known-keys"))
	for _, label := range []string{"", ".", "..", ".hidden", "-flag", "a/b", "../escape", "a b", "café", "a\x00b", strings.Repeat("a", 65), "x.pem/..", `a\b`} {
		if _, err := trust.Pin(a, label); err == nil || !strings.Contains(err.Error(), "label") {
			t.Errorf("Pin under the label %q: %v", label, err)
		}
		if _, err := trust.Pinned(label); err == nil {
			t.Errorf("Pinned(%q) succeeded", label)
		}
	}
	if got := names(t, filepath.Dir(trust.Dir())); len(got) != 0 {
		t.Errorf("refused labels left %v behind", got)
	}
	if _, err := trust.Pin(a[:8], "local"); err == nil {
		t.Error("a key of 8 bytes was pinned")
	}
	for _, id := range []string{"", "E3FE53E2A733FC90", "e3fe53e2a733fc9", "../../../../etc/x", "e3fe53e2a733fc90aa"} {
		if _, _, err := trust.Lookup(id); err == nil || errors.Is(err, ErrNotPinned) {
			t.Errorf("Lookup(%q): %v, want a refusal of the identifier", id, err)
		}
	}

	// A directory that others can write is not a trust store.
	if _, err := trust.Pin(a, "local"); err != nil {
		t.Fatal(err)
	}
	for _, perm := range []fs.FileMode{0o770, 0o707, 0o777} {
		if err := os.Chmod(trust.Dir(), perm); err != nil {
			t.Fatal(err)
		}
		if _, _, err := trust.Lookup(KeyID(a)); err == nil || !strings.Contains(err.Error(), "group or others can write") {
			t.Errorf("mode %04o, Lookup: %v", perm, err)
		}
		if _, err := trust.Pinned("local"); err == nil || !strings.Contains(err.Error(), "group or others can write") {
			t.Errorf("mode %04o, Pinned: %v", perm, err)
		}
		if _, err := trust.Pin(b, "other"); err == nil || !strings.Contains(err.Error(), "group or others can write") {
			t.Errorf("mode %04o, Pin: %v", perm, err)
		}
	}
	if err := os.Chmod(trust.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}

	// A symbolic link is not a pinned key, wherever it points; a damaged
	// file fails every lookup instead of being skipped.
	elsewhere := filepath.Join(t.TempDir(), "b.pem")
	text, _ := MarshalPublicKey(b)
	if err := os.WriteFile(elsewhere, text, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(trust.Dir(), "linked.pem")
	if err := os.Symlink(elsewhere, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := trust.Lookup(KeyID(b)); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("Lookup through a symbolic link: %v", err)
	}
	if _, err := trust.Pinned("linked"); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("Pinned through a symbolic link: %v", err)
	}
	if _, err := trust.Pin(b, "linked"); err == nil {
		t.Error("Pin over a symbolic link succeeded")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	damaged := filepath.Join(trust.Dir(), "damaged.pem")
	if err := os.WriteFile(damaged, []byte("-----BEGIN PUBLIC KEY-----\nAAAA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := trust.Lookup(KeyID(a)); err == nil || !strings.Contains(err.Error(), damaged) {
		t.Errorf("Lookup beside a damaged key file: %v", err)
	}
	// A regular file where the directory should be.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewTrustDir(file).Lookup(KeyID(a)); err == nil || errors.Is(err, ErrNotPinned) {
		t.Errorf("Lookup in a file: %v", err)
	}
}
