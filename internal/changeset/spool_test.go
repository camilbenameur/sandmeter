package changeset

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/receipt"
)

func saveSet(t *testing.T, sp *Spool, w *world, b built, seq uint64) {
	t.Helper()
	if err := sp.SaveImport(w.session, b.imp); err != nil {
		t.Fatal(err)
	}
	if err := sp.SaveExport(w.session, seq, b.env, bytes.NewReader(b.stream)); err != nil {
		t.Fatal(err)
	}
}

func TestSpoolModesAndRoundTrip(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	sp := NewSpool(filepath.Join(t.TempDir(), "state", "spool"))
	saveSet(t, sp, w, b, 1)

	mode := func(p string) os.FileMode {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()
	}
	sess := SpoolSessionDir(sp.Path(), w.session)
	if m := mode(sp.Path()); m != 0o700 {
		t.Errorf("spool mode %o", m)
	}
	if m := mode(sess); m != 0o700 {
		t.Errorf("session directory mode %o", m)
	}
	for _, n := range []string{SpoolImportFile, SpoolRecordFile(1), SpoolStreamFile(1)} {
		if m := mode(filepath.Join(sess, n)); m != 0o600 {
			t.Errorf("%s mode %o", n, m)
		}
	}
	ents, _ := os.ReadDir(sess)
	if len(ents) != 3 {
		t.Errorf("leftover files in the session directory: %v", ents)
	}

	list, err := sp.List()
	if err != nil || len(list) != 1 || list[0].Session != w.session || list[0].Seq != 1 || !list[0].HasImport || list[0].StreamBytes != int64(len(b.stream)) {
		t.Fatalf("List = %+v, %v", list, err)
	}
	set, err := sp.Open(w.session, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	_, pub := testKey()
	if _, err := Verify(set, pub, receipt.OriginPinned, VerifyOptions{}); err != nil {
		t.Fatalf("verify a spooled set: %v", err)
	}
	if err := set.Close(); err != nil {
		t.Fatal(err)
	}
	if err := set.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestSpoolRefusesUnsafeDirectories(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	root := t.TempDir()

	// Group-readable spool.
	loose := filepath.Join(root, "loose")
	if err := os.Mkdir(loose, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o750); err != nil {
		t.Fatal(err)
	}
	sp := NewSpool(loose)
	if err := sp.SaveImport(w.session, b.imp); !errors.Is(err, ErrSpool) || !strings.Contains(err.Error(), "chmod 700") {
		t.Errorf("group-readable spool: %v", err)
	}
	if _, err := sp.List(); !errors.Is(err, ErrSpool) {
		t.Errorf("List on a group-readable spool: %v", err)
	}

	// A spool of another user.
	mine := NewSpool(filepath.Join(root, "mine"))
	mine.geteuid = func() int { return os.Geteuid() + 1 }
	if err := os.Mkdir(mine.path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := mine.SaveImport(w.session, b.imp); !errors.Is(err, ErrSpool) || !strings.Contains(err.Error(), "belongs to user") {
		t.Errorf("foreign spool: %v", err)
	}

	// A session directory with group bits.
	ok := NewSpool(filepath.Join(root, "ok"))
	saveSet(t, ok, w, b, 1)
	if err := os.Chmod(SpoolSessionDir(ok.Path(), w.session), 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := ok.Open(w.session, 1); !errors.Is(err, ErrSpool) {
		t.Errorf("group-writable session directory: %v", err)
	}
	if _, err := ok.List(); !errors.Is(err, ErrSpool) {
		t.Errorf("List with a group-writable session directory: %v", err)
	}

	// A link in place of the spool.
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := NewSpool(link).SaveImport(w.session, b.imp); !errors.Is(err, ErrSpool) {
		t.Errorf("a link as the spool: %v", err)
	}
	if ents, _ := os.ReadDir(real); len(ents) != 0 {
		t.Errorf("something was written through the link: %v", ents)
	}
}

func TestSpoolDiscard(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	sp := NewSpool(filepath.Join(t.TempDir(), "spool"))
	saveSet(t, sp, w, b, 1)
	b2 := w.build(t, func() spec { s := sampleSpec(w); s.seq = 2; return s }())
	if err := sp.SaveExport(w.session, 2, b2.env, bytes.NewReader(b2.stream)); err != nil {
		t.Fatal(err)
	}
	if err := sp.Discard(w.session, 1); err != nil {
		t.Fatal(err)
	}
	list, _ := sp.List()
	if len(list) != 1 || list[0].Seq != 2 {
		t.Fatalf("after discarding set 1: %+v", list)
	}
	if _, err := sp.Open(w.session, 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("Open of a discarded set: %v", err)
	}
	if err := sp.Discard(w.session, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(SpoolSessionDir(sp.Path(), w.session)); !os.IsNotExist(err) {
		t.Errorf("the session directory is still there: %v", err)
	}
	if list, _ := sp.List(); len(list) != 0 {
		t.Errorf("List = %+v", list)
	}

	// A directory with a file this package did not write is left alone.
	saveSet(t, sp, w, b, 1)
	stray := filepath.Join(SpoolSessionDir(sp.Path(), w.session), "mine.txt")
	if err := os.WriteFile(stray, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sp.DiscardSession(w.session); !errors.Is(err, ErrSpool) {
		t.Errorf("DiscardSession over a stray file: %v", err)
	}
	if _, err := os.Stat(stray); err != nil {
		t.Errorf("the stray file was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(SpoolSessionDir(sp.Path(), w.session), SpoolRecordFile(1))); err != nil {
		t.Errorf("a set was removed although the directory was refused: %v", err)
	}
	other, _ := ids.New()
	if err := sp.Discard(other, 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("Discard of an unknown session: %v", err)
	}
}

func TestSpoolIgnoresNamesItDidNotWrite(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	sp := NewSpool(filepath.Join(t.TempDir(), "spool"))
	saveSet(t, sp, w, b, 1)
	os.WriteFile(filepath.Join(sp.Path(), "notes.txt"), []byte("x"), 0o600)
	os.Mkdir(filepath.Join(sp.Path(), "not-a-session"), 0o700)
	// A record without its stream is not a set.
	os.WriteFile(filepath.Join(SpoolSessionDir(sp.Path(), w.session), SpoolRecordFile(7)), []byte("{}"), 0o600)
	list, err := sp.List()
	if err != nil || len(list) != 1 {
		t.Errorf("List = %+v, %v", list, err)
	}
	if _, err := NewSpool(filepath.Join(t.TempDir(), "absent")).List(); err != nil {
		t.Errorf("List of an absent spool: %v", err)
	}
}

// TestSetSaveFile: a spooled set can be written in its one-file form and read
// back.
func TestSetSaveFile(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	sp := NewSpool(filepath.Join(t.TempDir(), "spool"))
	saveSet(t, sp, w, b, 1)
	set, err := sp.Open(w.session, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	dest := filepath.Join(t.TempDir(), "out.changes")
	if err := set.SaveFile(dest); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dest); fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %o", fi.Mode().Perm())
	}
	back, err := OpenFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	_, pub := testKey()
	if _, err := Verify(back, pub, receipt.OriginPinned, VerifyOptions{}); err != nil {
		t.Fatal(err)
	}
	r, err := back.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r)
	r.Close()
	if !bytes.Equal(got, b.stream) {
		t.Error("the stream read back from the file differs")
	}
}

// gate is a reader that says when it is first read and then waits to be
// released, to hold a save in the middle of its stream.
type gate struct {
	r       io.Reader
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *gate) Read(p []byte) (int, error) {
	g.once.Do(func() { close(g.started) })
	<-g.release
	return g.r.Read(p)
}

// TestDiscardKeepsTheSessionOfASaveUnderWay: discarding the only complete set
// of a session while another one is being saved must not remove the
// directory: it would take the import manifest and the stream that is being
// written with it.
func TestDiscardKeepsTheSessionOfASaveUnderWay(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	sp := NewSpool(filepath.Join(t.TempDir(), "spool"))
	saveSet(t, sp, w, b, 1)

	g := &gate{r: bytes.NewReader(b.stream), started: make(chan struct{}), release: make(chan struct{})}
	saved := make(chan error, 1)
	go func() { saved <- sp.SaveExport(w.session, 2, b.env, g) }()
	select {
	case <-g.started:
	case <-time.After(10 * time.Second):
		t.Fatal("the save did not start")
	}
	if err := sp.Discard(w.session, 1); err != nil {
		t.Fatalf("discard: %v", err)
	}
	if err := sp.DiscardSession(w.session); !errors.Is(err, ErrSpool) {
		t.Errorf("a session removed under a save: %v", err)
	}
	close(g.release)
	if err := <-saved; err != nil {
		t.Fatalf("the save that was under way: %v", err)
	}
	set, err := sp.Open(w.session, 2)
	if err != nil {
		t.Fatalf("the set that was saved cannot be opened: %v", err)
	}
	set.Close()
	if _, err := sp.Open(w.session, 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("the discarded set: %v", err)
	}
	// With nothing under way, discarding the last set removes the session.
	if err := sp.Discard(w.session, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(SpoolSessionDir(sp.Path(), w.session)); !os.IsNotExist(err) {
		t.Errorf("the session directory is still there: %v", err)
	}
}

// TestDiscardCountsAnOrphanStream: a stream whose record is not there yet is
// not a set, but the session is not empty: its directory stays.
func TestDiscardCountsAnOrphanStream(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	sp := NewSpool(filepath.Join(t.TempDir(), "spool"))
	saveSet(t, sp, w, b, 1)
	sess := SpoolSessionDir(sp.Path(), w.session)
	if err := os.WriteFile(filepath.Join(sess, SpoolStreamFile(2)), b.stream, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sp.Discard(w.session, 1); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{SpoolImportFile, SpoolStreamFile(2)} {
		if _, err := os.Lstat(filepath.Join(sess, n)); err != nil {
			t.Errorf("%s was removed: %v", n, err)
		}
	}
}
