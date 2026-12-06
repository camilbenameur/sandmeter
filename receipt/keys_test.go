//go:build unix

package receipt

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// keyDir returns a fresh directory fit to hold a key.
func keyDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// memoryDir returns a fresh directory on a file system that lives in memory
// when the host has one, and an ordinary temporary directory otherwise. The
// races these tests provoke are races for a name, which a memory file system
// decides exactly as a disk does; what it spares is a few thousand waits for
// a disk to sync.
func memoryDir(t *testing.T) string {
	t.Helper()
	if dir, err := os.MkdirTemp("/dev/shm", "sandmeter-receipt-test-"); err == nil {
		t.Cleanup(func() { os.RemoveAll(dir) })
		return dir
	}
	return t.TempDir()
}

func mode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestCreateKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "made", "on", "demand")
	key, created, err := CreateKey(dir)
	if err != nil || !created {
		t.Fatalf("created = %v, err = %v", created, err)
	}
	pub := key.Public().(ed25519.PublicKey)
	if got := mode(t, dir); got != fs.ModeDir|0o700 {
		t.Errorf("the key directory has mode %v", got)
	}
	if got := mode(t, KeyPath(dir)); got != 0o600 {
		t.Errorf("the signing key has mode %v", got)
	}
	if got := mode(t, PublicKeyPath(dir, pub)); got != 0o644 {
		t.Errorf("the public key has mode %v", got)
	}
	if got, want := PublicKeyPath(dir, pub), filepath.Join(dir, "pub", KeyID(pub)+".pem"); got != want {
		t.Errorf("PublicKeyPath = %s, want %s", got, want)
	}
	// Both files are in the forms other tools read.
	text, err := os.ReadFile(KeyPath(dir))
	if err != nil || !bytes.HasPrefix(text, []byte("-----BEGIN PRIVATE KEY-----\n")) || !bytes.HasSuffix(text, []byte("-----END PRIVATE KEY-----\n")) {
		t.Errorf("the signing key is written as %q (%v)", text[:min(len(text), 30)], err)
	}
	text, err = os.ReadFile(PublicKeyPath(dir, pub))
	if err != nil || !bytes.HasPrefix(text, []byte("-----BEGIN PUBLIC KEY-----\n")) {
		t.Errorf("the public key is written as %q (%v)", text, err)
	}
	if got, err := LoadPublicKey(PublicKeyPath(dir, pub)); err != nil || !got.Equal(pub) {
		t.Errorf("the public key file does not hold the key: %v", err)
	}
	if got := names(t, dir); len(got) != 2 {
		t.Errorf("the key directory holds %v", got)
	}

	// A second call creates nothing and returns the same key.
	again, created, err := CreateKey(dir)
	if err != nil || created || !again.Equal(key) {
		t.Errorf("a second CreateKey: created = %v, err = %v, same key = %v", created, err, again.Equal(key))
	}
	loaded, err := LoadKeyDir(dir)
	if err != nil || !loaded.Equal(key) {
		t.Errorf("LoadKeyDir: %v", err)
	}
}

// TestCreateKeyConcurrently: several creators on a fresh directory end with
// one key and no error. Before, the losers of the race could read the
// winner's file while it was still empty.
func TestCreateKeyConcurrently(t *testing.T) {
	const rounds, creators = 300, 8
	root := memoryDir(t)
	for round := 0; round < rounds; round++ {
		dir := filepath.Join(root, strconv.Itoa(round))
		var (
			wg      sync.WaitGroup
			keys    [creators]ed25519.PrivateKey
			created [creators]bool
			errs    [creators]error
			start   = make(chan struct{})
		)
		for i := 0; i < creators; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				keys[i], created[i], errs[i] = CreateKey(dir)
			}()
		}
		close(start)
		wg.Wait()
		winners := 0
		for i := 0; i < creators; i++ {
			if errs[i] != nil {
				t.Fatalf("round %d, creator %d: %v", round, i, errs[i])
			}
			if !keys[i].Equal(keys[0]) {
				t.Fatalf("round %d: creators %d and 0 hold different keys", round, i)
			}
			if created[i] {
				winners++
			}
		}
		if winners != 1 {
			t.Fatalf("round %d: %d creators say they created the key", round, winners)
		}
		if got := names(t, dir); len(got) != 2 {
			t.Fatalf("round %d: the key directory holds %v", round, got)
		}
		if got := names(t, filepath.Join(dir, "pub")); len(got) != 1 {
			t.Fatalf("round %d: the public key directory holds %v", round, got)
		}
	}
}

// TestLoadOrCreateKeyConcurrently is the same race through the entry point
// the first engine calls on every command.
func TestLoadOrCreateKeyConcurrently(t *testing.T) {
	const rounds, callers = 300, 8
	quiet := slog.New(slog.DiscardHandler)
	root := memoryDir(t)
	for round := 0; round < rounds; round++ {
		path := filepath.Join(root, strconv.Itoa(round), "receipt.key")
		var (
			wg    sync.WaitGroup
			keys  [callers]ed25519.PrivateKey
			errs  [callers]error
			start = make(chan struct{})
		)
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				keys[i], errs[i] = loadOrCreateKey(path, quiet)
			}()
		}
		close(start)
		wg.Wait()
		for i := 0; i < callers; i++ {
			if errs[i] != nil {
				t.Fatalf("round %d, caller %d: %v", round, i, errs[i])
			}
			if !keys[i].Equal(keys[0]) {
				t.Fatalf("round %d: callers %d and 0 hold different keys", round, i)
			}
		}
		if got := names(t, filepath.Dir(path)); len(got) != 2 {
			t.Fatalf("round %d: the directory holds %v", round, got)
		}
	}
}

func TestLoadKeyRefuses(t *testing.T) {
	dir := keyDir(t)
	good, _, err := CreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	pemText, err := os.ReadFile(KeyPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	seed := base64.StdEncoding.EncodeToString(good.Seed())
	write := func(name string, content []byte, perm fs.FileMode) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, perm); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(KeyPath(dir), link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "directory")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	rsaLike := "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"

	for name, c := range map[string]struct {
		path string
		want string
	}{
		"empty":                     {write("empty", nil, 0o600), "the signing key is empty"},
		"only white space":          {write("blank", []byte("\n\n"), 0o600), "the signing key is empty"},
		"a PEM block cut short":     {write("cut", pemText[:len(pemText)-20], 0o600), "damaged or was cut short"},
		"a PEM header alone":        {write("header", []byte("-----BEGIN PRIVATE KEY-----\n"), 0o600), "damaged or was cut short"},
		"half a legacy seed":        {write("half", []byte(seed[:20]+"\n"), 0o600), "damaged or was cut short"},
		"garbage":                   {write("garbage", []byte("not base64 !!"), 0o600), "damaged or was cut short"},
		"another kind of block":     {write("rsa", []byte(rsaLike), 0o600), `the PEM block is a "RSA PRIVATE KEY"`},
		"data after the block":      {write("more", append(bytes.Clone(pemText), "extra\n"...), 0o600), "data after the PRIVATE KEY block"},
		"two blocks":                {write("two", append(bytes.Clone(pemText), pemText...), 0o600), "data after the PRIVATE KEY block"},
		"readable by the group":     {write("group", pemText, 0o640), "has mode 0640"},
		"readable by everybody":     {write("world", pemText, 0o604), "has mode 0604"},
		"writable by the group":     {write("gw", pemText, 0o620), "has mode 0620"},
		"a symbolic link":           {link, "is a symbolic link"},
		"a FIFO":                    {fifo, "is not a regular file"},
		"a directory":               {sub, "is not a regular file"},
		"too large":                 {write("large", bytes.Repeat([]byte("A"), maxKeyFileBytes+1), 0o600), "too large to be a key"},
		"a public key in its place": {PublicKeyPath(dir, good.Public().(ed25519.PublicKey)), "has mode 0644"},
	} {
		_, err := LoadKey(c.path)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), c.path) {
			t.Errorf("%s: err = %v\n\twant one that names %s and says %q", name, err, c.path, c.want)
		}
		if errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: the error reads as a missing file, which a caller may answer by creating a key: %v", name, err)
		}
	}

	// A missing key is its own error, and loading creates nothing.
	missing := filepath.Join(dir, "absent", KeyFileName)
	_, err = LoadKey(missing)
	if !errors.Is(err, ErrNoKey) || !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), missing) || !strings.Contains(err.Error(), "created once, on purpose") {
		t.Errorf("a missing key: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(missing)); !errors.Is(err, fs.ErrNotExist) {
		t.Error("loading a missing key created something")
	}
	if _, err := LoadKeyDir(filepath.Join(dir, "absent")); !errors.Is(err, ErrNoKey) {
		t.Errorf("LoadKeyDir on a directory without a key: %v", err)
	}
	// No error repeats what the file held.
	if _, err := LoadKey(filepath.Join(dir, "half")); err == nil || strings.Contains(err.Error(), seed[:20]) {
		t.Errorf("the error of a damaged key repeats its content: %v", err)
	}
}

func TestKeyFormats(t *testing.T) {
	dir := keyDir(t)
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)

	// The form the first builds wrote: one line of base64 of the seed, and
	// of the raw public key.
	legacy := filepath.Join(dir, "legacy.key")
	if err := os.WriteFile(legacy, []byte(base64.StdEncoding.EncodeToString(key.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadKey(legacy); err != nil || !got.Equal(key) {
		t.Errorf("a legacy signing key: %v", err)
	}
	legacyPub := filepath.Join(dir, "legacy.pub")
	if err := os.WriteFile(legacyPub, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadPublicKey(legacyPub); err != nil || !got.Equal(pub) {
		t.Errorf("a legacy public key: %v", err)
	}

	// PEM, there and back.
	priv, err := MarshalPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParsePrivateKey(priv); err != nil || !got.Equal(key) {
		t.Errorf("a signing key through PEM: %v", err)
	}
	pubText, err := MarshalPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParsePublicKey(pubText); err != nil || !got.Equal(pub) {
		t.Errorf("a public key through PEM: %v", err)
	}
	// The PEM this package writes is, byte for byte, the PKIX file that was
	// recorded for the v1 key with another tool chain.
	want := readV1(t, "key.pub.pem")
	if got, err := MarshalPublicKey(v1Key(t)); err != nil || !bytes.Equal(got, want) {
		t.Errorf("MarshalPublicKey = %q, want %q (%v)", got, want, err)
	}

	// A well-formed PKIX key of another algorithm.
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaText := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if _, err := ParsePublicKey(ecdsaText); err == nil || !strings.Contains(err.Error(), "Ed25519") {
		t.Errorf("an ECDSA public key: %v", err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})); err == nil || !strings.Contains(err.Error(), "Ed25519") {
		t.Errorf("an ECDSA private key: %v", err)
	}

	for name, text := range map[string]string{
		"empty":           "",
		"a private key":   string(priv),
		"31 bytes":        base64.StdEncoding.EncodeToString(pub[:31]),
		"a cut PEM block": string(pubText[:len(pubText)-10]),
		"text after":      string(pubText) + "x",
		"a certificate":   "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		"URL-safe base64": base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32)),
		"an ECDSA key":    string(ecdsaText),
	} {
		if got, err := ParsePublicKey([]byte(text)); err == nil {
			t.Errorf("%s was read as the public key %x", name, got)
		}
	}
	if _, err := MarshalPublicKey(pub[:5]); err == nil {
		t.Error("a public key of 5 bytes was encoded")
	}
	if _, err := MarshalPrivateKey(key[:5]); err == nil {
		t.Error("a private key of 5 bytes was encoded")
	}
	if _, err := LoadPublicKey(filepath.Join(dir, "absent.pem")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing public key: %v", err)
	}
}

// TestPublicKeyIsRestored: the public key is derived from the signing key,
// so losing its file loses nothing.
func TestPublicKeyIsRestored(t *testing.T) {
	dir := keyDir(t)
	key, _, err := CreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := PublicKeyPath(dir, key.Public().(ed25519.PublicKey))
	before, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	for name, load := range map[string]func() (ed25519.PrivateKey, error){
		"LoadKeyDir": func() (ed25519.PrivateKey, error) { return LoadKeyDir(dir) },
		"CreateKey":  func() (ed25519.PrivateKey, error) { k, _, err := CreateKey(dir); return k, err },
	} {
		if err := os.Remove(pubPath); err != nil {
			t.Fatal(err)
		}
		if _, err := load(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if after, err := os.ReadFile(pubPath); err != nil || !bytes.Equal(after, before) {
			t.Errorf("%s did not restore the public key: %v", name, err)
		}
		// The whole pub directory gone is the same.
		if err := os.RemoveAll(filepath.Dir(pubPath)); err != nil {
			t.Fatal(err)
		}
		if _, err := load(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	// The same for the side-by-side layout of the first engine.
	path := filepath.Join(keyDir(t), "receipt.key")
	quiet := slog.New(slog.DiscardHandler)
	if _, err := loadOrCreateKey(path, quiet); err != nil {
		t.Fatal(err)
	}
	before, err = os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".pub"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(path, quiet); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile(path + ".pub"); err != nil || !bytes.Equal(after, before) {
		t.Errorf("LoadOrCreateKey did not restore the public key: %v", err)
	}
}

// logged collects log records.
type logged struct {
	mu      sync.Mutex
	records []slog.Record
}

func (l *logged) Enabled(context.Context, slog.Level) bool { return true }
func (l *logged) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.records = append(l.records, r)
	return nil
}
func (l *logged) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logged) WithGroup(string) slog.Handler      { return l }

// TestLostSigningKeyIsNotReplaced: when the signing key is gone and a public
// key is still there, nothing creates another key. Before, the next command
// made a new key without a word and wrote its public half over the old one,
// so the receipts already written could no longer be verified by anything on
// the host.
func TestLostSigningKeyIsNotReplaced(t *testing.T) {
	dir := keyDir(t)
	path := filepath.Join(dir, "receipt.key")
	var log logged
	key, err := loadOrCreateKey(path, slog.New(&log))
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)

	// A new key is announced once, with its identifier; a later load says
	// nothing.
	if len(log.records) != 1 || log.records[0].Level != slog.LevelWarn {
		t.Fatalf("creating a key logged %d records", len(log.records))
	}
	announced := ""
	log.records[0].Attrs(func(a slog.Attr) bool {
		if a.Key == "key_id" {
			announced = a.Value.String()
		}
		return true
	})
	if announced != KeyID(pub) {
		t.Errorf("the announced key id is %q, want %s", announced, KeyID(pub))
	}
	if again, err := loadOrCreateKey(path, slog.New(&log)); err != nil || !again.Equal(key) || len(log.records) != 1 {
		t.Fatalf("a second load: %v, %d records logged", err, len(log.records))
	}
	if got := mode(t, path); got != 0o600 {
		t.Errorf("the signing key has mode %v", got)
	}
	if got := mode(t, path+".pub"); got != 0o644 {
		t.Errorf("the public key has mode %v", got)
	}

	// The receipt this key signed, and its public key as it is on disk.
	env, err := Sign(sample(), key)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	_, err = loadOrCreateKey(path, slog.New(&log))
	var missing *MissingKeyError
	if !errors.As(err, &missing) || !errors.Is(err, ErrNoKey) {
		t.Fatalf("with the signing key gone: err = %v, want a MissingKeyError", err)
	}
	if missing.Key != path || len(missing.Public) != 1 || missing.Public[0] != path+".pub" || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), path+".pub") {
		t.Errorf("the error does not name both files: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Error("a new signing key was created")
	}
	if after, err := os.ReadFile(path + ".pub"); err != nil || !bytes.Equal(after, before) {
		t.Errorf("the public key file was touched: %v", err)
	}
	if got := names(t, dir); len(got) != 1 {
		t.Errorf("the directory now holds %v", got)
	}
	if len(log.records) != 1 {
		t.Errorf("%d records logged in all", len(log.records))
	}
	// The old receipt still verifies with what is on disk.
	onDisk, err := LoadPublicKey(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(env, onDisk); err != nil {
		t.Errorf("the receipt signed before the loss no longer verifies: %v", err)
	}

	// A public key of the by-identifier layout holds a new key back too, and
	// so does a public key in the form the first builds wrote.
	for name, place := range map[string]func(dir string) string{
		"pub directory": func(dir string) string {
			p, err := WritePublicKey(dir, pub)
			if err != nil {
				t.Fatal(err)
			}
			return p
		},
		"legacy sibling": func(dir string) string {
			p := filepath.Join(dir, "receipt.key.pub")
			if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return p
		},
	} {
		dir := keyDir(t)
		p := place(dir)
		_, err := loadOrCreateKey(filepath.Join(dir, "receipt.key"), slog.New(&log))
		if !errors.As(err, &missing) || len(missing.Public) != 1 || missing.Public[0] != p {
			t.Errorf("%s: err = %v", name, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "receipt.key")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: a new signing key was created", name)
		}
	}

	// Creating a key on purpose is always possible, and keeps the old public
	// key where it is.
	dir2 := keyDir(t)
	old, err := WritePublicKey(dir2, pub)
	if err != nil {
		t.Fatal(err)
	}
	fresh, created, err := CreateKey(dir2)
	if err != nil || !created {
		t.Fatalf("CreateKey beside an old public key: %v", err)
	}
	if got, err := LoadPublicKey(old); err != nil || !got.Equal(pub) {
		t.Errorf("the old public key is gone: %v", err)
	}
	if got := names(t, filepath.Join(dir2, "pub")); len(got) != 2 {
		t.Errorf("the public key directory holds %v, want the old key and the new one", got)
	}
	if fresh.Equal(key) {
		t.Error("the new key is the old one")
	}
}

// TestPublicKeyIsNeverWrittenOver: a file that holds another public key
// stays as it is, whoever asks.
func TestPublicKeyIsNeverWrittenOver(t *testing.T) {
	quiet := slog.New(slog.DiscardHandler)
	otherPub, _ := newKey(t)
	otherText, err := MarshalPublicKey(otherPub)
	if err != nil {
		t.Fatal(err)
	}

	// The sibling of the first layout.
	path := filepath.Join(keyDir(t), "receipt.key")
	key, err := loadOrCreateKey(path, quiet)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	if err := os.WriteFile(path+".pub", otherText, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = loadOrCreateKey(path, quiet)
	if !errors.Is(err, ErrKeyMismatch) || !strings.Contains(err.Error(), KeyID(otherPub)) || !strings.Contains(err.Error(), KeyID(pub)) || !strings.Contains(err.Error(), path+".pub") {
		t.Errorf("a sibling that holds another key: %v", err)
	}
	if after, err := os.ReadFile(path + ".pub"); err != nil || !bytes.Equal(after, otherText) {
		t.Error("the sibling was written over")
	}

	// A file under the name of this key's identifier that holds another key.
	dir := keyDir(t)
	p := PublicKeyPath(dir, pub)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, otherText, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := WritePublicKey(dir, pub); !errors.Is(err, ErrKeyMismatch) {
		t.Errorf("WritePublicKey over another key: %v", err)
	}
	// And one that holds nothing readable.
	if err := os.WriteFile(p, []byte("-----BEGIN PUBLIC KEY-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := WritePublicKey(dir, pub); err == nil || !strings.Contains(err.Error(), "not written over") {
		t.Errorf("WritePublicKey over a damaged file: %v", err)
	}
	if after, _ := os.ReadFile(p); string(after) != "-----BEGIN PUBLIC KEY-----\n" {
		t.Error("the damaged file was written over")
	}
	// A dangling symbolic link in the place of the file is not followed to
	// create something elsewhere.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "elsewhere")
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if _, err := WritePublicKey(dir, pub); err == nil {
		t.Error("WritePublicKey through a dangling link succeeded")
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the target of the link was created")
	}
}

func TestKeyDirectoryMustBePrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, perm := range []fs.FileMode{0o770, 0o707, 0o777, 0o720} {
		if err := os.Chmod(dir, perm); err != nil {
			t.Fatal(err)
		}
		if _, _, err := CreateKey(dir); err == nil || !strings.Contains(err.Error(), "group or others can write") {
			t.Errorf("mode %04o: CreateKey: %v", perm, err)
		}
		if _, err := loadOrCreateKey(filepath.Join(dir, "receipt.key"), slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("mode %04o: LoadOrCreateKey created a key", perm)
		}
		if got := names(t, dir); len(got) != 0 {
			t.Fatalf("mode %04o: the directory now holds %v", perm, got)
		}
	}
	// Readable by others is fine: only the key itself is secret.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateKey(dir); err != nil {
		t.Errorf("mode 0755: %v", err)
	}
}
