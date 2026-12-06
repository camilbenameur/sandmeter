package receipt

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Errors of the trust directory. Each is wrapped with the key identifiers
// and paths involved.
var (
	// ErrKeyChanged: a label of the trust directory already holds another
	// key than the one presented under it.
	ErrKeyChanged = errors.New("the service key changed")
	// ErrNotPinned: the trust directory holds no such key.
	ErrNotPinned = errors.New("no such pinned key")
)

// TrustDir is a directory of pinned public keys, one PKIX PEM file per
// label: <dir>/<label>.pem. The caller chooses the directory; this package
// has no default.
type TrustDir struct {
	dir string
}

// NewTrustDir returns the trust directory at dir. Nothing is read or created
// until a method is called.
func NewTrustDir(dir string) TrustDir { return TrustDir{dir: dir} }

// Dir returns the path of the directory.
func (t TrustDir) Dir() string { return t.dir }

// maxLabelBytes is the longest label of a pinned key.
const maxLabelBytes = 64

// checkLabel refuses a label that is not a plain file name.
//
// Invariant: a label is 1 to 64 characters from a-z, A-Z, 0-9, dot, hyphen
// and underscore, and does not begin with a dot or a hyphen. The file of a
// label is therefore always directly inside the trust directory: no label
// holds a separator or is a dot name.
func checkLabel(label string) error {
	if label == "" || len(label) > maxLabelBytes {
		return fmt.Errorf("a key label is 1 to %d characters", maxLabelBytes)
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_':
		case (c == '.' || c == '-') && i > 0:
		default:
			return errors.New("a key label holds letters, digits, dots, hyphens and underscores only, and begins with a letter, a digit or an underscore")
		}
	}
	return nil
}

func (t TrustDir) path(label string) string { return filepath.Join(t.dir, label+".pem") }

// check refuses a trust directory that someone else could have filled.
//
// Invariant: keys are trusted only from a directory that belongs to the
// effective user and that group and others cannot write. On a system without
// Unix owners the check is not made.
func (t TrustDir) check() error {
	fi, err := os.Stat(t.dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("trust directory %s is not a directory", t.dir)
	}
	uid, ok := ownerUID(fi)
	if !ok {
		return nil
	}
	if uid != uint32(os.Geteuid()) {
		return fmt.Errorf("trust directory %s belongs to uid %d, not to the user who runs this (uid %d)", t.dir, uid, os.Geteuid())
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("trust directory %s has mode %04o: group or others can write to it (chmod 700)", t.dir, perm)
	}
	return nil
}

// Pin records pub under label. It creates the directory (mode 0700) when it
// does not exist.
//
// pinned is true when the label was free and now holds the key. Pinning the
// key a label already holds changes nothing and returns false. A label that
// holds another key is an ErrKeyChanged, and its file is left as it is: the
// caller decides what a changed key means, and a person removes the old file
// to accept the new one.
func (t TrustDir) Pin(pub ed25519.PublicKey, label string) (pinned bool, err error) {
	if err := checkLabel(label); err != nil {
		return false, fmt.Errorf("pin key: %w", err)
	}
	text, err := MarshalPublicKey(pub)
	if err != nil {
		return false, fmt.Errorf("pin key: %w", err)
	}
	if err := os.MkdirAll(t.dir, 0o700); err != nil {
		return false, fmt.Errorf("pin key: create trust directory: %w", err)
	}
	if err := t.check(); err != nil {
		return false, fmt.Errorf("pin key: %w", err)
	}
	// Invariant: a label is given to a key only if it was free, and its file
	// appears with the whole key in it. The first key seen under a label
	// stays there until a person removes it.
	err = linkNewFile(t.path(label), text, 0o644)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return false, fmt.Errorf("pin key: %w", err)
	}
	held, err := t.Pinned(label)
	if err != nil {
		return false, fmt.Errorf("pin key: %w", err)
	}
	if !held.Equal(pub) {
		return false, fmt.Errorf("%w: %s holds key %s and the key presented now is %s; if the service was given a new key on purpose, remove that file and pin again", ErrKeyChanged, t.path(label), KeyID(held), KeyID(pub))
	}
	return false, nil
}

// Pinned returns the key pinned under label, or an ErrNotPinned.
func (t TrustDir) Pinned(label string) (ed25519.PublicKey, error) {
	if err := checkLabel(label); err != nil {
		return nil, err
	}
	if err := t.check(); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w under the label %q in %s", ErrNotPinned, label, t.dir)
		}
		return nil, err
	}
	pub, err := t.read(label + ".pem")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w under the label %q in %s", ErrNotPinned, label, t.dir)
	}
	return pub, err
}

// Lookup finds a pinned key by its key identifier and returns it with the
// label it is pinned under: the first one in the order of the labels, if the
// same key is pinned twice. A key that is not there is an ErrNotPinned. A
// file of the directory that does not hold a public key is an error that
// names it, whatever key was asked for: a trust store that cannot be read in
// full is not searched in part.
func (t TrustDir) Lookup(keyID string) (pub ed25519.PublicKey, label string, err error) {
	if !isLowerHex(keyID, 16) {
		return nil, "", errors.New("a key identifier is 16 lower-case hexadecimal digits")
	}
	notFound := fmt.Errorf("%w: %s is not in %s", ErrNotPinned, keyID, t.dir)
	if err := t.check(); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "", notFound
		}
		return nil, "", err
	}
	entries, err := os.ReadDir(t.dir)
	if err != nil {
		return nil, "", fmt.Errorf("read trust directory: %w", err)
	}
	var names []string
	for _, e := range entries {
		name, isKey := strings.CutSuffix(e.Name(), ".pem")
		if isKey && checkLabel(name) == nil {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	for _, name := range names {
		k, err := t.read(name)
		if err != nil {
			return nil, "", err
		}
		if pub == nil && KeyID(k) == keyID {
			pub, label = k, strings.TrimSuffix(name, ".pem")
		}
	}
	if pub == nil {
		return nil, "", notFound
	}
	return pub, label, nil
}

// read reads one file of the directory. A symbolic link is refused: a pinned
// key is a file that was written here, by Pin or by hand.
func (t TrustDir) read(name string) (ed25519.PublicKey, error) {
	path := filepath.Join(t.dir, name)
	data, err := readKeyFile(path, false, true)
	if err != nil {
		return nil, fmt.Errorf("pinned key: %w", err)
	}
	pub, err := ParsePublicKey(data)
	if err != nil {
		return nil, fmt.Errorf("pinned key %s: %w", path, err)
	}
	return pub, nil
}
