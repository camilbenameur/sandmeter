package changeset

// This file is where a change set rests between the command that produced it
// and the person who applies or discards it: the client's private spool, and
// the one-file form of a set that travels as a file.
//
// # The spool
//
// A spool is a directory of the user (layout.User.Spool). Inside it, one
// directory per session, named after the session identifier, holds
//
//	import.json                  the canonical bytes of the import manifest
//	<seq>.record.json            the signed export record, as the envelope
//	<seq>.changeset              the stream of that export
//
// Invariant: the spool is private to the user who runs the client. Every
// directory of it is owned by the effective user and closed to group and
// others, and one that is not is refused, never repaired: another user who
// could write into it could swap a body between the check and the apply. Files
// are written under a temporary name in the directory they are going to live
// in and renamed, so a reader sees a whole file or none. Nothing is ever
// resolved through a link: the directories are entered with os.Root.
//
// # The one-file form
//
// A set can also be one file, for "run --changes FILE" and "apply FILE": a
// tar archive with exactly three members, in this order: import-manifest.json
// (what import.json holds), export-record.json (the envelope) and changes
// (the stream). Nothing in such a file is trusted until Verify has checked it
// against a key: the file is the same data as a spooled set and goes through
// the same checks.

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/receipt"
)

// Names of the members of the one-file form.
const (
	FileImportMember = "import-manifest.json"
	FileRecordMember = "export-record.json"
	FileStreamMember = "changes"
)

// Modes of the spool.
const (
	spoolDirMode  fs.FileMode = 0o700
	spoolFileMode fs.FileMode = 0o600
)

// ErrSpool is the error of a spool that cannot be used, wrapped with what is
// wrong and what to do.
var ErrSpool = errors.New("spool")

// ErrNotFound is the error of a set the spool does not hold.
var ErrNotFound = errors.New("no such change set")

// Set is a change set that was kept: the import manifest, the signed export
// record and the stream. Nothing in it is trusted before Verify.
type Set struct {
	// Session is the session the set was kept under, or the zero value for a
	// set read from a file, which names its session only in the record.
	Session ids.ID
	// Seq is the sequence number of the export record the set was kept
	// under, or 0 for a set read from a file.
	Seq uint64
	// Source says where the set came from, for messages: a spool directory
	// or a file.
	Source string

	importBytes []byte
	envelope    []byte
	open        func() (io.ReadCloser, error)
	size        int64
	closer      func() error
}

// ImportManifest returns the bytes of the import manifest as they were kept.
func (s *Set) ImportManifest() []byte { return s.importBytes }

// Envelope returns the signed export record as it was kept.
func (s *Set) Envelope() []byte { return s.envelope }

// StreamSize returns the size of the stream in bytes.
func (s *Set) StreamSize() int64 { return s.size }

// OpenStream opens the stream afresh, at its first byte.
func (s *Set) OpenStream() (io.ReadCloser, error) { return s.open() }

// Close releases what the set holds open. It is safe to call twice.
func (s *Set) Close() error {
	if s.closer == nil {
		return nil
	}
	c := s.closer
	s.closer = nil
	return c()
}

// DefaultMaxStreamBytes is the size SaveExport allows a stream when the
// spool is not given another: the bodies of an export are bounded by the
// export budget of the service, the manifest by MaxManifestBytes, and the
// archive adds a few blocks to each entry.
const DefaultMaxStreamBytes int64 = 8 << 30

// Spool is a client's directory of change sets.
type Spool struct {
	// MaxStreamBytes bounds the stream that SaveExport copies into the spool,
	// before anything has been checked: a peer that sends more cannot fill
	// the disk of the user. Zero means DefaultMaxStreamBytes.
	MaxStreamBytes int64

	path    string
	geteuid func() int
}

// NewSpool returns the spool at path. Nothing is read or created until it is
// used.
func NewSpool(path string) *Spool { return &Spool{path: path, geteuid: os.Geteuid} }

// Path returns the directory of the spool.
func (s *Spool) Path() string { return s.path }

// checkPrivate refuses a directory that is not the effective user's alone.
func (s *Spool) checkPrivate(fi fs.FileInfo, what string) error {
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a directory (a link or a file stands there): remove it and run the command again", ErrSpool, what)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: cannot read the owner of %s", ErrSpool, what)
	}
	if int(st.Uid) != s.geteuid() {
		return fmt.Errorf("%w: %s belongs to user %d, not to you (%d): another user could change a change set between its check and its apply; remove the directory or choose another state directory", ErrSpool, what, st.Uid, s.geteuid())
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %04o, and group or others can use it: run chmod 700 on it, or remove it", ErrSpool, what, perm)
	}
	return nil
}

// openRoot opens the spool directory itself, creating it when asked.
func (s *Spool) openRoot(create bool) (*os.Root, error) {
	if s.path == "" {
		return nil, fmt.Errorf("%w: no directory is configured", ErrSpool)
	}
	if create {
		if err := os.MkdirAll(s.path, spoolDirMode); err != nil {
			return nil, fmt.Errorf("%w: create %s: %v", ErrSpool, s.path, err)
		}
	}
	fi, err := os.Lstat(s.path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && !create {
			return nil, fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrSpool, err)
	}
	if err := s.checkPrivate(fi, s.path); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(s.path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSpool, err)
	}
	// The directory that was checked is the directory that was opened.
	if st, err := root.Stat("."); err != nil || !os.SameFile(fi, st) {
		root.Close()
		return nil, fmt.Errorf("%w: %s was replaced while it was opened", ErrSpool, s.path)
	}
	return root, nil
}

// openSession opens the directory of one session in the spool root, creating
// it when asked, after the same checks.
func (s *Spool) openSession(root *os.Root, session ids.ID, create bool) (*os.Root, error) {
	name := session.String()
	if create {
		if err := root.Mkdir(name, spoolDirMode); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("%w: create the directory of session %s: %v", ErrSpool, name, err)
		}
	}
	fi, err := root.Lstat(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: session %s", ErrNotFound, name)
		}
		return nil, fmt.Errorf("%w: %v", ErrSpool, err)
	}
	if err := s.checkPrivate(fi, s.path+"/"+name); err != nil {
		return nil, err
	}
	sub, err := root.OpenRoot(name)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSpool, err)
	}
	if st, err := sub.Stat("."); err != nil || !os.SameFile(fi, st) {
		sub.Close()
		return nil, fmt.Errorf("%w: the directory of session %s was replaced while it was opened", ErrSpool, name)
	}
	return sub, nil
}

// writeAtomic writes a file of a spool directory: to a temporary name in the
// same directory, flushed, then renamed onto its name.
func writeAtomic(dir *os.Root, name string, fill func(io.Writer) error) error {
	tmp, err := tempName(".spool-")
	if err != nil {
		return err
	}
	f, err := dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, spoolFileMode)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSpool, err)
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			dir.Remove(tmp)
		}
	}()
	if err := fill(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("%w: %v", ErrSpool, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("%w: %v", ErrSpool, err)
	}
	if err := dir.Rename(tmp, name); err != nil {
		return fmt.Errorf("%w: %v", ErrSpool, err)
	}
	ok = true
	if d, err := dir.Open("."); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// tempName returns an unpredictable name for a temporary file.
func tempName(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("random name: %w", err)
	}
	return prefix + hex.EncodeToString(b[:]) + ".tmp", nil
}

// SaveImport keeps the canonical bytes of the import manifest of a session,
// replacing the one kept before. The bytes are checked: they must be the
// canonical form of a valid import manifest.
func (s *Spool) SaveImport(session ids.ID, canonical []byte) error {
	if _, err := parseImport(canonical); err != nil {
		return err
	}
	root, err := s.openRoot(true)
	if err != nil {
		return err
	}
	defer root.Close()
	unlock, err := lockSpool(root, syscall.LOCK_SH)
	if err != nil {
		return err
	}
	defer unlock()
	dir, err := s.openSession(root, session, true)
	if err != nil {
		return err
	}
	defer dir.Close()
	return writeAtomic(dir, SpoolImportFile, func(w io.Writer) error {
		_, err := w.Write(canonical)
		return err
	})
}

// SaveExport keeps one export of a session: the stream first, then the
// record, so that a set exists only when both are there. Nothing in them is
// checked here: that is Verify's work, and the spool is not a place where a
// check could be skipped. The size is: a stream longer than the spool's
// MaxStreamBytes is refused, and what was written of it is removed.
func (s *Spool) SaveExport(session ids.ID, seq uint64, envelope []byte, stream io.Reader) error {
	if seq == 0 {
		return fmt.Errorf("%w: sequence numbers start at 1", ErrSpool)
	}
	if len(envelope) == 0 || len(envelope) > receipt.MaxEnvelopeBytes {
		return fmt.Errorf("%w: a record of %d bytes", ErrSpool, len(envelope))
	}
	root, err := s.openRoot(true)
	if err != nil {
		return err
	}
	defer root.Close()
	// Invariant: while a set is being saved the directory of its session is
	// not removed: the save holds the shared lock of the spool (see
	// lockSpool), and a removal of the directory needs the exclusive one.
	unlock, err := lockSpool(root, syscall.LOCK_SH)
	if err != nil {
		return err
	}
	defer unlock()
	dir, err := s.openSession(root, session, true)
	if err != nil {
		return err
	}
	defer dir.Close()
	limit := s.MaxStreamBytes
	if limit <= 0 {
		limit = DefaultMaxStreamBytes
	}
	if err := writeAtomic(dir, SpoolStreamFile(seq), func(w io.Writer) error {
		// Invariant: nothing the peer sends, checked or not, grows the spool
		// past the limit: one byte more than the limit is read to tell a
		// stream of exactly that size from a longer one.
		n, err := io.Copy(w, io.LimitReader(stream, limit+1))
		if err != nil {
			return fmt.Errorf("%w: %v", ErrSpool, err)
		}
		if n > limit {
			return fmt.Errorf("%w: the stream is larger than the %d bytes a change set may be: nothing was kept", ErrSpool, limit)
		}
		return nil
	}); err != nil {
		return err
	}
	return writeAtomic(dir, SpoolRecordFile(seq), func(w io.Writer) error {
		_, err := w.Write(envelope)
		return err
	})
}

// Listing is one set of a spool.
type Listing struct {
	Session ids.ID
	Seq     uint64
	// StreamBytes is the size of the stream.
	StreamBytes int64
	// HasImport says whether the session's import manifest is there: without
	// it the set cannot be verified.
	HasImport bool
}

// List returns the sets of the spool, by session then sequence number. A
// directory or a file that is not one this package wrote is not listed; a
// session directory that is not private is an error. An absent spool holds
// nothing.
func (s *Spool) List() ([]Listing, error) {
	root, err := s.openRoot(false)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSpool, err)
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSpool, err)
	}
	sortStrings(names)
	var out []Listing
	for _, name := range names {
		session, err := ids.Parse(name)
		if err != nil || session.String() != name {
			continue
		}
		dir, err := s.openSession(root, session, false)
		if err != nil {
			return nil, err
		}
		l, err := listSession(dir, session)
		dir.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, l...)
	}
	return out, nil
}

func listSession(dir *os.Root, session ids.ID) ([]Listing, error) {
	d, err := dir.Open(".")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSpool, err)
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSpool, err)
	}
	sortStrings(names)
	hasImport := false
	records := map[uint64]bool{}
	var order []uint64
	for _, n := range names {
		if n == SpoolImportFile {
			hasImport = true
			continue
		}
		seq, stream, ok := ParseSpoolFile(n)
		if !ok || stream {
			continue
		}
		records[seq] = true
		order = append(order, seq)
	}
	var out []Listing
	for _, seq := range order {
		fi, err := dir.Lstat(SpoolStreamFile(seq))
		if err != nil || !fi.Mode().IsRegular() {
			continue // a record without its stream is not a set
		}
		out = append(out, Listing{Session: session, Seq: seq, StreamBytes: fi.Size(), HasImport: hasImport})
	}
	return out, nil
}

func sortStrings(s []string) { sort.Strings(s) }

// Open returns the set of a session at a sequence number. It reads the
// import manifest and the record into memory, within their bounds, and keeps
// the stream to be read when asked. The caller closes the set.
func (s *Spool) Open(session ids.ID, seq uint64) (*Set, error) {
	root, err := s.openRoot(false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := s.openSession(root, session, false)
	if err != nil {
		return nil, err
	}
	closeDir := true
	defer func() {
		if closeDir {
			dir.Close()
		}
	}()
	importBytes, err := readSpoolFile(dir, SpoolImportFile, MaxManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("the import manifest of session %s: %w: save the import manifest when the project is packed", session, err)
	}
	envelope, err := readSpoolFile(dir, SpoolRecordFile(seq), receipt.MaxEnvelopeBytes)
	if err != nil {
		return nil, fmt.Errorf("the export record %d of session %s: %w", seq, session, err)
	}
	streamName := SpoolStreamFile(seq)
	fi, err := dir.Lstat(streamName)
	if err != nil {
		return nil, fmt.Errorf("the stream of export %d of session %s: %w", seq, session, notFound(err))
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: the stream of export %d of session %s is not a regular file", ErrSpool, seq, session)
	}
	closeDir = false
	return &Set{
		Session:     session,
		Seq:         seq,
		Source:      s.path + "/" + session.String(),
		importBytes: importBytes,
		envelope:    envelope,
		size:        fi.Size(),
		open: func() (io.ReadCloser, error) {
			return dir.OpenFile(streamName, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		},
		closer: dir.Close,
	}, nil
}

func notFound(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	}
	return fmt.Errorf("%w: %v", ErrSpool, err)
}

// readSpoolFile reads a regular file of a spool directory, refusing one that
// is larger than max.
func readSpoolFile(dir *os.Root, name string, max int64) ([]byte, error) {
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, notFound(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSpool, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrSpool, name)
	}
	return readCapped(f, max, name)
}

// readCapped reads all of r, and refuses more than max bytes.
func readCapped(r io.Reader, max int64, what string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, fmt.Errorf("%w: reading %s: %v", ErrSpool, what, err)
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%w: %s is larger than the %d bytes it may be", ErrSpool, what, max)
	}
	return b, nil
}

// Discard removes one set from the spool: its record and its stream. When no
// export of the session is left, the session's directory goes too, with the
// import manifest. Nothing else is touched.
func (s *Spool) Discard(session ids.ID, seq uint64) error {
	root, err := s.openRoot(false)
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := s.openSession(root, session, false)
	if err != nil {
		return err
	}
	defer dir.Close()
	// The record goes first: without it the stream is not a set.
	for _, name := range []string{SpoolRecordFile(seq), SpoolStreamFile(seq)} {
		if err := dir.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: remove %s: %v", ErrSpool, name, err)
		}
	}
	// The directory goes only when nothing is being saved into the spool
	// (the exclusive lock is free: a save that is under way holds the shared
	// one, and its stream is a temporary file that no listing of sets shows)
	// and no record or stream is left, complete or not.
	unlock, err := lockSpool(root, syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unlock()
	left, err := hasSetFiles(dir)
	if err != nil {
		return err
	}
	if !left {
		return removeSessionDir(root, dir, session)
	}
	return nil
}

// hasSetFiles reports whether the directory of a session holds a record or a
// stream, whether or not the other half of the set is there.
func hasSetFiles(dir *os.Root) (bool, error) {
	d, err := dir.Open(".")
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrSpool, err)
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrSpool, err)
	}
	for _, n := range names {
		if _, _, ok := ParseSpoolFile(n); ok {
			return true, nil
		}
	}
	return false, nil
}

// lockSpool takes an advisory lock (flock) on the spool directory and returns
// the function that releases it.
//
// Invariant: the directory of a session is removed only under the exclusive
// lock, and every write into a session takes the shared one, so a removal
// never runs while a save is under way: that would delete the import
// manifest and the stream that is being written. Saves do not exclude each
// other, and removal never waits: it asks with LOCK_NB and leaves the
// directory when it is busy.
func lockSpool(root *os.Root, how int) (func(), error) {
	d, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSpool, err)
	}
	for {
		err = syscall.Flock(int(d.Fd()), how)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		d.Close()
		if err == syscall.EWOULDBLOCK {
			return nil, err
		}
		return nil, fmt.Errorf("%w: lock the spool: %v", ErrSpool, err)
	}
	return func() { d.Close() }, nil
}

// DiscardSession removes every set of a session and the session's directory.
func (s *Spool) DiscardSession(session ids.ID) error {
	root, err := s.openRoot(false)
	if err != nil {
		return err
	}
	defer root.Close()
	unlock, err := lockSpool(root, syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return fmt.Errorf("%w: a change set is being saved into the spool: try again when it is done", ErrSpool)
	}
	if err != nil {
		return err
	}
	defer unlock()
	dir, err := s.openSession(root, session, false)
	if err != nil {
		return err
	}
	defer dir.Close()
	return removeSessionDir(root, dir, session)
}

// removeSessionDir removes the files of a session directory one by one and
// then the directory.
//
// Invariant: the tree of a spool is flat (a spool directory, in it one
// directory per session, in it files) and is written only by this package, so
// it is removed by name, one level at a time, with no recursive removal. A
// name this package does not write makes the removal stop with an error
// instead of deleting what it does not know.
func removeSessionDir(root, dir *os.Root, session ids.ID) error {
	d, err := dir.Open(".")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSpool, err)
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSpool, err)
	}
	for _, n := range names {
		if _, _, ok := ParseSpoolFile(n); !ok && n != SpoolImportFile && !strings.HasPrefix(n, ".spool-") {
			return fmt.Errorf("%w: the directory of session %s holds %s, which this program did not write: it is left alone, and so is the directory", ErrSpool, session, strconv.Quote(n))
		}
	}
	for _, n := range names {
		if err := dir.Remove(n); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: remove %s: %v", ErrSpool, strconv.Quote(n), err)
		}
	}
	if err := root.Remove(session.String()); err != nil {
		return fmt.Errorf("%w: %v", ErrSpool, err)
	}
	return nil
}

// SaveFile writes a set in its one-file form at dest: a tar archive with the
// three members, in this order. size is the number of bytes stream delivers.
// The file is written under a temporary name beside dest, mode 0600, and
// renamed.
func SaveFile(dest string, importManifest, envelope []byte, stream io.Reader, size int64) error {
	if size < 0 {
		return errors.New("save change set: negative size")
	}
	dir, base := splitPath(dest)
	tmp, err := tempName(".changes-")
	if err != nil {
		return err
	}
	tmpPath := dir + "/" + tmp
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, spoolFileMode)
	if err != nil {
		return fmt.Errorf("save change set: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmpPath)
		}
	}()
	tw := tar.NewWriter(f)
	put := func(name string, n int64, r io.Reader) error {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o600, Size: n, Format: tar.FormatPAX}); err != nil {
			return err
		}
		got, err := io.Copy(tw, io.LimitReader(r, n))
		if err != nil {
			return err
		}
		if got != n {
			return fmt.Errorf("%s has %d bytes, %d were announced", name, got, n)
		}
		// No silent truncation: a source longer than its announced size is
		// refused, not cut and written as if it were whole.
		var more [1]byte
		k, err := io.ReadFull(r, more[:])
		if k > 0 {
			return fmt.Errorf("%s has more than the %d bytes that were announced", name, n)
		}
		if err != nil && err != io.EOF {
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	}
	if err := put(FileImportMember, int64(len(importManifest)), bytes.NewReader(importManifest)); err != nil {
		return fmt.Errorf("save change set: %w", err)
	}
	if err := put(FileRecordMember, int64(len(envelope)), bytes.NewReader(envelope)); err != nil {
		return fmt.Errorf("save change set: %w", err)
	}
	if err := put(FileStreamMember, size, stream); err != nil {
		return fmt.Errorf("save change set: %w", err)
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("save change set: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("save change set: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("save change set: %w", err)
	}
	if err := os.Rename(tmpPath, dir+"/"+base); err != nil {
		return fmt.Errorf("save change set: %w", err)
	}
	ok = true
	return nil
}

func splitPath(p string) (dir, base string) {
	i := strings.LastIndexByte(p, '/')
	switch {
	case i < 0:
		return ".", p
	case i == 0:
		return "/", p[1:]
	}
	return p[:i], p[i+1:]
}

// SaveFile writes the set in its one-file form at dest.
func (s *Set) SaveFile(dest string) error {
	r, err := s.OpenStream()
	if err != nil {
		return err
	}
	defer r.Close()
	return SaveFile(dest, s.importBytes, s.envelope, r, s.size)
}

// OpenFile reads a set in its one-file form. The import manifest and the
// record are read into memory within their bounds; the stream is read again
// from the file whenever it is asked for. The file must hold exactly the
// three members, in order, and nothing after them. Nothing in it is trusted:
// the set is to go through Verify.
func OpenFile(path string) (*Set, error) {
	f, fi, err := openRegular(path)
	if err != nil {
		return nil, fmt.Errorf("open change set: %w", err)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	next := func(name string) (*tar.Header, error) {
		hdr, err := nextFileMember(tr, name, fi.Size())
		if err != nil {
			return nil, fmt.Errorf("open change set: %s: %w", QuoteName(path), err)
		}
		return hdr, nil
	}
	if _, err := next(FileImportMember); err != nil {
		return nil, err
	}
	importBytes, err := readCapped(tr, MaxManifestBytes, FileImportMember)
	if err != nil {
		return nil, err
	}
	if _, err := next(FileRecordMember); err != nil {
		return nil, err
	}
	envelope, err := readCapped(tr, receipt.MaxEnvelopeBytes, FileRecordMember)
	if err != nil {
		return nil, err
	}
	hdr, err := next(FileStreamMember)
	if err != nil {
		return nil, err
	}
	size := hdr.Size
	if _, err := tr.Next(); err != io.EOF {
		return nil, fmt.Errorf("open change set: %s holds more than its three members", QuoteName(path))
	}
	return &Set{
		Source:      path,
		importBytes: importBytes,
		envelope:    envelope,
		size:        size,
		open:        func() (io.ReadCloser, error) { return openFileStream(path, fi) },
	}, nil
}

// openRegular opens a file that a person named, only when it is a regular
// file, and returns it with its information.
//
// Invariant: opening never blocks and never follows a link. A named pipe
// blocks an open for reading until a writer appears, and a link would make
// the file that is read a different one from the one that was named, so the
// path is looked at without following (Lstat) and refused unless it is a
// regular file, then opened without waiting (O_NONBLOCK) and without
// following a link (O_NOFOLLOW), and the descriptor is required to be the
// file that was looked at: a name swapped between the two is refused.
func openRegular(path string) (*os.File, fs.FileInfo, error) {
	li, err := os.Lstat(path)
	if err != nil {
		return nil, nil, cleanErr(err)
	}
	if li.Mode()&fs.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%s is a symbolic link: name the file itself", QuoteName(path))
	}
	if !li.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", QuoteName(path))
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, cleanErr(err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, cleanErr(err)
	}
	if !fi.Mode().IsRegular() || !os.SameFile(li, fi) {
		f.Close()
		return nil, nil, fmt.Errorf("%s changed while it was opened", QuoteName(path))
	}
	return f, fi, nil
}

// nextFileMember reads the header of the next member of the one-file form and
// checks it is the member called name.
//
// Invariant: a member is what it says it is and no more. Its size is the size
// of the bytes the file holds for it: a header that announces more than the
// file can hold, or that is a sparse member (the PAX and GNU forms that make
// a few bytes read as many zeros), would make a check of the set read for as
// long as the announced size, so both are refused. The only extended record
// accepted is "size", which is how a member of 8 GiB or more is written, and
// which the bound on the size above covers.
func nextFileMember(tr *tar.Reader, name string, fileSize int64) (*tar.Header, error) {
	hdr, err := tr.Next()
	if err == io.EOF {
		return nil, fmt.Errorf("it has no member %s: it is not a change-set file", name)
	}
	if err != nil {
		return nil, err
	}
	if hdr.Name != name || hdr.Typeflag != tar.TypeReg {
		return nil, fmt.Errorf("it holds %s where the member %s must come: it is not a change-set file", QuoteName(hdr.Name), name)
	}
	if hdr.Format == tar.FormatGNU {
		return nil, fmt.Errorf("the member %s has a GNU header: it is not a change-set file", name)
	}
	for k := range hdr.PAXRecords {
		if k != "size" {
			return nil, fmt.Errorf("the member %s has an extended header record %s: it is not a change-set file", name, QuoteName(k))
		}
	}
	// Three members cannot be smaller than their three header blocks.
	if hdr.Size < 0 || hdr.Size > fileSize-3*512 {
		return nil, fmt.Errorf("the member %s claims %d bytes and the file holds %d: it is not a change-set file", name, hdr.Size, fileSize)
	}
	return hdr, nil
}

// openFileStream opens the file and positions a reader at the first byte of
// its third member.
//
// Invariant: it is the file that was opened and checked, not another one with
// the same name. A file replaced since (by a rename, for one) is a different
// file, or has another size or time, and is refused; one changed in place is
// caught by the hashes of the bodies, which are checked again as they are
// read.
func openFileStream(path string, opened fs.FileInfo) (io.ReadCloser, error) {
	f, fi, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(opened, fi) || fi.Size() != opened.Size() || !fi.ModTime().Equal(opened.ModTime()) {
		f.Close()
		return nil, fmt.Errorf("%s changed after it was opened", QuoteName(path))
	}
	tr := tar.NewReader(f)
	for _, name := range []string{FileImportMember, FileRecordMember, FileStreamMember} {
		if _, err := nextFileMember(tr, name, fi.Size()); err != nil {
			f.Close()
			return nil, fmt.Errorf("%s changed after it was opened: %w", QuoteName(path), err)
		}
	}
	return readCloser{Reader: tr, Closer: f}, nil
}

type readCloser struct {
	io.Reader
	io.Closer
}
