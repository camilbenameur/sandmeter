package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// Keys on disk.
//
// A key directory holds one signing key and every public key that ever
// belonged to it:
//
//	<dir>/receipt.key        the signing key: PKCS#8, PEM, mode 0600
//	<dir>/pub/<keyid>.pem    a public key: PKIX, PEM, mode 0644
//
// Three rules hold for every function below.
//
// A key is created on purpose and atomically: CreateKey writes the whole key
// to a temporary file and gives it its name with link(2), which fails when
// the name is taken. Nobody ever reads half a key, and of several creators
// exactly one wins while the others load its key.
//
// A key is never replaced. No function overwrites a signing key or a public
// key with another one, and a signing key that is missing is an error: a new
// key made in passing would sign everything from then on under an identity
// nobody chose, and the receipts written before would have lost theirs.
//
// A public key is a file named after its key identifier, written from the
// signing key whenever it is missing. Losing it loses nothing, and a
// directory keeps the public half of every key it ever held.

// KeyFileName is the name of the signing key inside a key directory.
const KeyFileName = "receipt.key"

// publicDir is the name of the directory of public keys inside a key
// directory.
const publicDir = "pub"

// maxKeyFileBytes bounds what is read from a key file. A PEM-encoded Ed25519
// key is under 200 bytes.
const maxKeyFileBytes = 8 << 10

// Errors of key handling. Each is wrapped with the paths involved.
var (
	// ErrNoKey: there is no signing key at the path. errors.Is also matches
	// fs.ErrNotExist.
	ErrNoKey = errors.New("no signing key")
	// ErrKeyMismatch: a file that should hold one public key holds another.
	// The file is left as it is.
	ErrKeyMismatch = errors.New("the file holds another key")
)

// MissingKeyError is the error of LoadOrCreateKey when the signing key is
// gone and a public key is still there: receipts were signed with a key that
// no longer exists, and creating another one in its place would hide that.
type MissingKeyError struct {
	// Key is the path where the signing key should be.
	Key string
	// Public lists the public key files that were found.
	Public []string
}

func (e *MissingKeyError) Error() string {
	return fmt.Sprintf("the signing key %s is missing while its public key is still there (%s): restore the signing key from a backup; to start again with a new key, move the public key away first and keep it, because it is what verifies the receipts already written",
		e.Key, strings.Join(e.Public, ", "))
}

// Is makes errors.Is(err, ErrNoKey) hold for a MissingKeyError.
func (e *MissingKeyError) Is(target error) bool { return target == ErrNoKey }

// KeyPath returns the path of the signing key of a key directory.
func KeyPath(dir string) string { return filepath.Join(dir, KeyFileName) }

// PublicKeyPath returns the path of a public key inside a key directory:
// <dir>/pub/<keyid>.pem.
func PublicKeyPath(dir string, pub ed25519.PublicKey) string {
	return filepath.Join(dir, publicDir, KeyID(pub)+".pem")
}

// MarshalPublicKey returns a public key as a PKIX "PUBLIC KEY" PEM block, the
// form openssl, cosign and every other tool reads.
func MarshalPublicKey(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("encode public key: not an Ed25519 key")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("encode public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ParsePublicKey reads a public key in one of two forms: a PKIX "PUBLIC KEY"
// PEM block holding an Ed25519 key, or the form the first builds wrote, one
// line of standard base64 of the 32 raw bytes.
func ParsePublicKey(data []byte) (ed25519.PublicKey, error) {
	text := bytes.TrimSpace(data)
	if len(text) == 0 {
		return nil, errors.New("the public key is empty")
	}
	if bytes.HasPrefix(text, []byte("-----BEGIN")) {
		block, err := onePEMBlock(text, "PUBLIC KEY")
		if err != nil {
			return nil, err
		}
		k, err := x509.ParsePKIXPublicKey(block)
		if err != nil {
			return nil, fmt.Errorf("the PUBLIC KEY block does not hold a key: %w", err)
		}
		pub, ok := k.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("the public key is a %T: receipts are signed with Ed25519", k)
		}
		return pub, nil
	}
	raw, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("not a PUBLIC KEY PEM block, nor base64 of a 32-byte Ed25519 key")
	}
	return ed25519.PublicKey(raw), nil
}

// MarshalPrivateKey returns a signing key as a PKCS#8 "PRIVATE KEY" PEM
// block.
func MarshalPrivateKey(key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("encode signing key: not an Ed25519 key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode signing key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivateKey reads a signing key in one of two forms: a PKCS#8 "PRIVATE
// KEY" PEM block holding an Ed25519 key, or the form the first builds wrote,
// one line of standard base64 of the 32-byte seed. No error of this function
// repeats key material: the most it quotes of its input is the type named in
// a PEM header.
func ParsePrivateKey(data []byte) (ed25519.PrivateKey, error) {
	text := bytes.TrimSpace(data)
	if len(text) == 0 {
		return nil, errors.New("the signing key is empty")
	}
	if bytes.HasPrefix(text, []byte("-----BEGIN")) {
		block, err := onePEMBlock(text, "PRIVATE KEY")
		if err != nil {
			return nil, err
		}
		k, err := x509.ParsePKCS8PrivateKey(block)
		if err != nil {
			return nil, errors.New("the PRIVATE KEY block does not hold a PKCS#8 key")
		}
		key, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("the signing key is a %T: receipts are signed with Ed25519", k)
		}
		return key, nil
	}
	seed, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("not a PRIVATE KEY PEM block, nor base64 of a 32-byte Ed25519 seed: the file is damaged or was cut short")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// onePEMBlock returns the content of the single PEM block of the given type
// that text consists of.
func onePEMBlock(text []byte, typ string) ([]byte, error) {
	block, rest := pem.Decode(text)
	if block == nil {
		return nil, fmt.Errorf("the PEM block is damaged or was cut short (want one %s block)", typ)
	}
	if block.Type != typ {
		return nil, fmt.Errorf("the PEM block is a %q, want %q", clip(block.Type), typ)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("there is data after the %s block", typ)
	}
	return block.Bytes, nil
}

// LoadPublicKey reads a public key file in either form ParsePublicKey reads.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := readKeyFile(path, false, false)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	pub, err := ParsePublicKey(data)
	if err != nil {
		return nil, fmt.Errorf("public key %q: %w", path, err)
	}
	return pub, nil
}

// LoadKey reads the signing key at path. It never creates one.
//
// Invariant: a signing key is used only if it is a regular file, reached
// without following a symbolic link at its last component, owned by the
// effective user and closed to group and others. Anything else is refused: a
// key that another user can read is not a secret, and a key that another user
// could have written says whatever that user wants. The file is opened
// without blocking, so a FIFO or a device put in its place is refused instead
// of hanging the caller.
//
// A missing file is ErrNoKey; a file that is empty, cut short or damaged is
// an error that names it.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	data, err := readKeyFile(path, true, true)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w at %s (%w): a signing key is created once, on purpose, and never as a side effect of loading it: create it with CreateKey (the keygen command of the command line) and keep it", ErrNoKey, path, fs.ErrNotExist)
		}
		return nil, fmt.Errorf("signing key: %w", err)
	}
	key, err := ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("signing key %q: %w", path, err)
	}
	return key, nil
}

// readKeyFile reads a key file. With noFollow set a symbolic link at the last
// component is refused; with private set the rule of LoadKey applies.
func readKeyFile(path string, private, noFollow bool) ([]byte, error) {
	flags := os.O_RDONLY | openNonblock
	if noFollow {
		flags |= openNoFollow
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		if fi, lerr := os.Lstat(path); noFollow && lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%q is a symbolic link: a key kept here is a regular file", path)
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	if private {
		if !privateKeysSupported {
			return nil, errors.New("signing keys are only handled on Unix systems")
		}
		if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			return nil, fmt.Errorf("%q has mode %04o: a signing key must not be accessible to group or others (chmod 600)", path, perm)
		}
		if uid, ok := ownerUID(fi); !ok || uid != uint32(os.Geteuid()) {
			return nil, fmt.Errorf("%q belongs to uid %d, not to the user who runs this (uid %d)", path, uid, os.Geteuid())
		}
	}
	if fi.Size() > maxKeyFileBytes {
		return nil, fmt.Errorf("%q is %d bytes: too large to be a key", path, fi.Size())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if len(data) > maxKeyFileBytes {
		return nil, fmt.Errorf("%q is too large to be a key", path)
	}
	return data, nil
}

// CreateKey creates the signing key of a key directory, and the directory
// itself (mode 0700) when it does not exist. created is false when the
// directory already had a key, or when another process created one at the
// same moment: that key is then loaded and returned, and nothing is written
// over it.
//
// The public key is written beside it, as PublicKeyPath names it.
func CreateKey(dir string) (key ed25519.PrivateKey, created bool, err error) {
	key, created, err = createKeyAt(KeyPath(dir))
	if err != nil {
		return nil, false, err
	}
	if _, err := WritePublicKey(dir, key.Public().(ed25519.PublicKey)); err != nil {
		return nil, false, err
	}
	return key, created, nil
}

// LoadKeyDir loads the signing key of a key directory and writes its public
// key back to PublicKeyPath when that file is missing. It never creates a
// signing key. It refuses a directory that another user owns or can write
// before it reads or writes anything in it (see checkKeyDir).
func LoadKeyDir(dir string) (ed25519.PrivateKey, error) {
	if err := checkKeyDir(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key, err := LoadKey(KeyPath(dir))
	if err != nil {
		return nil, err
	}
	if _, err := WritePublicKey(dir, key.Public().(ed25519.PublicKey)); err != nil {
		return nil, err
	}
	return key, nil
}

// WritePublicKey makes sure a key directory holds the given public key under
// PublicKeyPath, and returns that path. A file that is already there is left
// alone when it holds this key, and is an ErrKeyMismatch when it holds
// another: a public key is never written over.
func WritePublicKey(dir string, pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", errors.New("write public key: not an Ed25519 key")
	}
	path := PublicKeyPath(dir, pub)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", fmt.Errorf("create public key directory: %w", err)
	}
	return path, writePublicFile(path, pub)
}

// writePublicFile gives path the public key pub unless it already has it.
func writePublicFile(path string, pub ed25519.PublicKey) error {
	err := holdsPublicKey(path, pub)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	text, err := MarshalPublicKey(pub)
	if err != nil {
		return err
	}
	// Invariant: the name appears with the whole key in it, or not at all,
	// and only if it was free. link(2) gives both.
	if err := linkNewFile(path, text, 0o644); err != nil {
		if errors.Is(err, fs.ErrExist) {
			// Another process wrote it meanwhile: it must hold the same key.
			return holdsPublicKey(path, pub)
		}
		return fmt.Errorf("write public key %s: %w", path, err)
	}
	return nil
}

// holdsPublicKey reports whether the file at path holds pub: nil when it
// does, an error that matches fs.ErrNotExist when there is no such file, an
// ErrKeyMismatch when it holds another key.
func holdsPublicKey(path string, pub ed25519.PublicKey) error {
	held, err := LoadPublicKey(path)
	switch {
	case err != nil && errors.Is(err, fs.ErrNotExist):
		return err
	case err != nil:
		return fmt.Errorf("%w: the file is not written over; remove it if it holds nothing", err)
	case !held.Equal(pub):
		return fmt.Errorf("public key file %s: %w (%s, and the key in use is %s): it is not written over; move it away and keep it if receipts were signed with it", path, ErrKeyMismatch, KeyID(held), KeyID(pub))
	}
	return nil
}

// checkKeyDir refuses a key directory that someone else owns or can write.
//
// Invariant: a signing key is created, loaded and kept only in a directory
// that belongs to the effective user and that group and others cannot write.
// Anyone who can write the directory can remove the key, and with it the
// identity of every later receipt, or put a key of their own in its place:
// the mode of the key file protects against neither. The check runs on every
// load as well as on creation, as the one of a trust directory runs on every
// read.
//
// The error matches fs.ErrNotExist when the directory is not there.
func checkKeyDir(dir string) error {
	if !privateKeysSupported {
		return errors.New("signing keys are only handled on Unix systems")
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("key directory: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("key directory %s is not a directory", dir)
	}
	if uid, ok := ownerUID(fi); !ok || uid != uint32(os.Geteuid()) {
		return fmt.Errorf("key directory %s belongs to uid %d, not to the user who runs this (uid %d)", dir, uid, os.Geteuid())
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("key directory %s has mode %04o: group or others can write to it (chmod 700)", dir, perm)
	}
	return nil
}

// createKeyAt creates a signing key at path unless one is there.
func createKeyAt(path string) (ed25519.PrivateKey, bool, error) {
	if !privateKeysSupported {
		return nil, false, errors.New("signing keys are only handled on Unix systems")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, fmt.Errorf("create key directory: %w", err)
	}
	// Invariant: a key is created only in a directory that belongs to the
	// effective user and that nobody else can write (see checkKeyDir).
	if err := checkKeyDir(dir); err != nil {
		return nil, false, err
	}
	if key, err := LoadKey(path); err == nil {
		return key, false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, false, fmt.Errorf("generate signing key: %w", err)
	}
	text, err := MarshalPrivateKey(key)
	if err != nil {
		return nil, false, err
	}
	if err := linkNewFile(path, text, 0o600); err != nil {
		if errors.Is(err, fs.ErrExist) {
			// Another process won. Its key is complete: the name only ever
			// appears with the whole key behind it.
			winner, err := LoadKey(path)
			return winner, false, err
		}
		return nil, false, fmt.Errorf("create signing key %s: %w", path, err)
	}
	return key, true, nil
}

// linkNewFile creates path with the given content and mode, atomically and
// only if the name is free: the content goes to a temporary file in the same
// directory, which is synced and then linked to its name. The error is
// fs.ErrExist when the name is taken. The directory is synced so that the
// name survives a crash.
func linkNewFile(path string, content []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// CreateTemp gives mode 0600: a signing key is never readable by anyone
	// else, not even before it has its name.
	_, err = tmp.Write(content)
	if err == nil && mode != 0o600 {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// LoadOrCreateKey loads the signing key at path and, on a directory that has
// never held a key, creates it. It is kept for the callers of the first
// engine, which keep the key and its public half side by side as path and
// path+".pub". New code calls CreateKey once and LoadKeyDir afterwards.
//
// It creates a key only when the directory of path holds no public key at
// all: neither path+".pub" nor a file under pub/. When the signing key is
// gone and a public key is still there, the error is a MissingKeyError that
// names both, and nothing is written. A new key is announced once, with its
// identifier, through the default logger.
//
// path+".pub" is written from the signing key whenever it is missing, and is
// never written over when it holds another key.
func LoadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	return loadOrCreateKey(path, slog.Default())
}

func loadOrCreateKey(path string, log *slog.Logger) (ed25519.PrivateKey, error) {
	sibling := path + ".pub"
	// A directory that is not there yet is made, and checked, by createKeyAt;
	// any other fault of it ends the call here.
	if err := checkKeyDir(filepath.Dir(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key, err := LoadKey(path)
	if errors.Is(err, fs.ErrNotExist) {
		public, perr := publicKeysIn(path)
		if perr != nil {
			return nil, perr
		}
		if len(public) > 0 {
			// A creator links the signing key before it writes any public
			// key, so one that is still missing now was not being created.
			if key, err = LoadKey(path); errors.Is(err, fs.ErrNotExist) {
				return nil, &MissingKeyError{Key: path, Public: public}
			}
		} else {
			var created bool
			key, created, err = createKeyAt(path)
			if created {
				log.Warn("created a new receipt signing key", "key_id", KeyID(key.Public().(ed25519.PublicKey)), "path", path, "public_key", sibling)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if err := writePublicFile(sibling, key.Public().(ed25519.PublicKey)); err != nil {
		return nil, err
	}
	return key, nil
}

// publicKeysIn lists the public key files that belong with the signing key
// at path: its sibling and the files of the pub directory.
//
// Invariant: only a public key that is certainly not there counts as none.
// A sibling or a pub directory that cannot be examined (a mode that forbids
// it, a file where the directory should be) is an error that names it,
// because "no public key" is what lets the caller create a new signing key,
// and a key must not be replaced because a look failed.
func publicKeysIn(path string) ([]string, error) {
	var found []string
	sibling := path + ".pub"
	if _, err := os.Lstat(sibling); err == nil {
		found = append(found, sibling)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("cannot tell whether a public key exists at %s, so no signing key is created: %w", sibling, err)
	}
	pubDir := filepath.Join(filepath.Dir(path), publicDir)
	entries, err := os.ReadDir(pubDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("cannot tell which public keys %s holds, so no signing key is created: %w", pubDir, err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".pem") {
			found = append(found, filepath.Join(pubDir, e.Name()))
		}
	}
	return found, nil
}
