package changeset

// This file is the stream format: how an export manifest and the bodies it
// announces travel from the service to the client, and how the client reads
// them back.
//
// A stream is, in this order:
//
//	StreamMagic    the line "sandmeter-changeset/1\n"
//	length         four bytes, big-endian: the size of the manifest
//	manifest       Export.Canonical(), exactly these bytes
//	tar            a PAX archive, one member per exported entry
//
// The archive holds, in the order of the manifest, one member for every entry
// that is exported (Skipped is empty): a regular file as a regular member with
// its body, a symbolic link and a directory as members of their own types, and
// each deletion as an empty member named ".wh.<name>" next to where the path
// was, so that the archive alone reads as the diff of a layer. Entries that
// are only listed have no member.
//
// The manifest is authoritative and the archive is checked against it, never
// the other way round. The reader derives from the manifest the member that
// must come next, and refuses anything else: another name, another type, a
// size that is not the announced one, a second body for a path, a member the
// manifest does not announce, data after the end of the archive. A whiteout
// member therefore carries no information: it is checked like every member,
// by its place, and what it says is what the manifest says. (An added file
// that is itself called ".wh.x" is a regular member of the manifest, not a
// deletion, for that reason.)
//
// The format is private to one release of sandmeter and versioned by its
// first line: a stream with another first line is refused, not guessed at.

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// ErrStream is the error of a change-set stream that does not follow the
// format or does not match its manifest, wrapped with what was wrong.
var ErrStream = errors.New("invalid change-set stream")

func streamErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrStream, fmt.Sprintf(format, args...))
}

// whiteoutPrefix starts the name of the member that stands for a deletion.
const whiteoutPrefix = ".wh."

// whiteoutName returns the name of the member for the deletion of p.
func whiteoutName(p string) string {
	dir, base := path.Split(p)
	return dir + whiteoutPrefix + base
}

// memberHeader returns the header of the member of an entry, and false for an
// entry that has none.
func memberHeader(e ExportEntry) (*tar.Header, bool) {
	if e.Skipped != "" {
		return nil, false
	}
	h := &tar.Header{Format: tar.FormatPAX, Mode: int64(e.Mode)}
	switch {
	case e.Op == OpDelete:
		h.Typeflag, h.Name, h.Mode = tar.TypeReg, whiteoutName(e.Path), 0
	case e.Type == TypeFile:
		h.Typeflag, h.Name, h.Size = tar.TypeReg, e.Path, e.Size
	case e.Type == TypeDir:
		h.Typeflag, h.Name = tar.TypeDir, e.Path+"/"
	case e.Type == TypeSymlink:
		h.Typeflag, h.Name, h.Linkname = tar.TypeSymlink, e.Path, e.Target
	default:
		return nil, false
	}
	return h, true
}

// Writer writes a change-set stream. It is what the service side calls: Begin
// with the manifest, Body for each entry that has a body, in manifest order,
// End. The members that carry no body (links, directories, deletions) are
// written by the Writer itself, from the manifest, at their place.
type Writer struct {
	w     io.Writer
	tw    *tar.Writer
	m     Export
	next  int
	begun bool
	ended bool
	err   error
}

// NewWriter returns a Writer that writes to w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Begin validates the manifest and writes the first line, the length and the
// canonical bytes of the manifest. It must be called once, first.
func (w *Writer) Begin(m Export) error {
	if w.err != nil {
		return w.err
	}
	if w.begun {
		return w.fail(errors.New("change-set writer: Begin called twice"))
	}
	canonical, err := m.Canonical()
	if err != nil {
		return w.fail(fmt.Errorf("change-set writer: %w", err))
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(canonical)))
	for _, part := range [][]byte{[]byte(StreamMagic), length[:], canonical} {
		if _, err := w.w.Write(part); err != nil {
			return w.fail(fmt.Errorf("change-set writer: %w", err))
		}
	}
	w.m, w.begun = m, true
	w.tw = tar.NewWriter(w.w)
	return nil
}

// Body writes the body of the next entry that has one. path and size must be
// those of that entry in the manifest, and r must deliver exactly size bytes
// whose SHA-256 is the entry's: the service hashed the file when it built the
// manifest, and a file that changed since is refused here rather than signed
// as something it is not.
func (w *Writer) Body(path string, size int64, r io.Reader) error {
	if err := w.ready(); err != nil {
		return err
	}
	if err := w.flushUntilBody(); err != nil {
		return err
	}
	if w.next >= len(w.m.Entries) {
		return w.fail(fmt.Errorf("change-set writer: a body for %s, and the manifest announces no more", QuoteName(path)))
	}
	e := w.m.Entries[w.next]
	if e.Path != path || e.Size != size {
		return w.fail(fmt.Errorf("change-set writer: the next body is %s of %d bytes, not %s of %d bytes", QuoteName(e.Path), e.Size, QuoteName(path), size))
	}
	h, _ := memberHeader(e)
	if err := w.tw.WriteHeader(h); err != nil {
		return w.fail(fmt.Errorf("change-set writer: %w", err))
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(w.tw, sum), io.LimitReader(r, size))
	if err != nil {
		return w.fail(fmt.Errorf("change-set writer: body of %s: %w", QuoteName(path), err))
	}
	if n != size {
		return w.fail(fmt.Errorf("change-set writer: the body of %s has %d bytes, the manifest says %d", QuoteName(path), n, size))
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != e.SHA256 {
		return w.fail(fmt.Errorf("change-set writer: the body of %s hashes to %s, the manifest says %s: the file changed after it was hashed", QuoteName(path), got, e.SHA256))
	}
	w.next++
	return nil
}

// End writes the members after the last body and closes the archive. It is an
// error if an entry that has a body was not given one.
func (w *Writer) End() error {
	if err := w.ready(); err != nil {
		return err
	}
	if err := w.flushUntilBody(); err != nil {
		return err
	}
	if w.next < len(w.m.Entries) {
		return w.fail(fmt.Errorf("change-set writer: no body was given for %s", QuoteName(w.m.Entries[w.next].Path)))
	}
	if err := w.tw.Close(); err != nil {
		return w.fail(fmt.Errorf("change-set writer: %w", err))
	}
	w.ended = true
	return nil
}

func (w *Writer) ready() error {
	switch {
	case w.err != nil:
		return w.err
	case !w.begun:
		return w.fail(errors.New("change-set writer: Begin was not called"))
	case w.ended:
		return w.fail(errors.New("change-set writer: End was called"))
	}
	return nil
}

func (w *Writer) fail(err error) error {
	if w.err == nil {
		w.err = err
	}
	return w.err
}

// flushUntilBody writes the members that carry no body, from the entry at
// the cursor up to the next entry that has one.
func (w *Writer) flushUntilBody() error {
	for w.next < len(w.m.Entries) && !w.m.Entries[w.next].HasBody() {
		if h, ok := memberHeader(w.m.Entries[w.next]); ok {
			if err := w.tw.WriteHeader(h); err != nil {
				return w.fail(fmt.Errorf("change-set writer: %w", err))
			}
		}
		w.next++
	}
	return nil
}

// StreamReader reads a change-set stream member by member, in the order of
// its manifest.
type StreamReader struct {
	// Manifest is the manifest of the stream, validated and equal to its
	// canonical form.
	Manifest Export
	// ManifestBytes are the bytes of the manifest as the stream carried them:
	// the bytes whose hash a signed export record holds.
	ManifestBytes []byte

	tr   *tar.Reader
	next int
	done bool
	rest io.Reader
}

// Member is one member of a stream that the manifest announced.
type Member struct {
	// Index is the position of the entry in Manifest.Entries.
	Index int
	// Entry is the entry of the manifest.
	Entry ExportEntry
	// Body delivers the body of a regular file and is nil for any other
	// member. It is valid until the next call of Next, and delivers exactly
	// the announced size.
	Body io.Reader
}

// NewStreamReader reads the first line and the manifest, and checks them. The
// hash of the manifest bytes must be wantSHA256, a lower-case hexadecimal
// SHA-256, and it is checked before a byte of the manifest is parsed: nothing
// is read from a manifest the signed record does not vouch for. An empty or
// malformed hash is an error, not a request to skip the check, so that a
// caller that lost the hash cannot read an unsigned manifest without knowing.
//
// Invariant: the manifest bytes are hashed as received and the manifest is
// then required to be their canonical form, so that the hash a record holds
// and the manifest this code acts on are one and the same.
func NewStreamReader(r io.Reader, wantSHA256 string) (*StreamReader, error) {
	if !isSHA256(wantSHA256) {
		return nil, streamErr("no manifest hash to check the stream against: the export record must carry one")
	}
	return newStreamReader(r, wantSHA256)
}

// newUncheckedStreamReader reads a stream without a hash to check its
// manifest against. Only tests of the format itself use it: nothing that acts
// on a change set may.
func newUncheckedStreamReader(r io.Reader) (*StreamReader, error) {
	return newStreamReader(r, "")
}

func newStreamReader(r io.Reader, wantSHA256 string) (*StreamReader, error) {
	magic := make([]byte, len(StreamMagic))
	if _, err := io.ReadFull(r, magic); err != nil {
		return nil, streamErr("the first line is missing: %v", err)
	}
	if string(magic) != StreamMagic {
		return nil, streamErr("the first line is %s, not %s: this is not a change set of this release", QuoteName(string(magic)), QuoteName(StreamMagic))
	}
	var length [4]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, streamErr("the length of the manifest is missing: %v", err)
	}
	n := binary.BigEndian.Uint32(length[:])
	if n == 0 || n > MaxManifestBytes {
		return nil, streamErr("the manifest is %d bytes long; it must be between 1 and %d", n, MaxManifestBytes)
	}
	// Read as the bytes arrive: a length that lies costs what the stream
	// really holds, not what the length says.
	canonical, err := io.ReadAll(io.LimitReader(r, int64(n)))
	if err != nil {
		return nil, streamErr("reading the manifest: %v", err)
	}
	if len(canonical) != int(n) {
		return nil, streamErr("the manifest is cut short: %d bytes of %d", len(canonical), n)
	}
	if wantSHA256 != "" {
		if got := HashBytes(canonical); got != wantSHA256 {
			return nil, streamErr("the manifest hashes to %s, not to the %s the export record signs", got, wantSHA256)
		}
	}
	var m Export
	if err := decodeStrict(canonical, &m); err != nil {
		return nil, streamErr("the manifest: %v", err)
	}
	again, err := m.Canonical()
	if err != nil {
		return nil, streamErr("the manifest: %v", err)
	}
	if !bytes.Equal(again, canonical) {
		return nil, streamErr("the manifest is not in canonical form (a member is missing, repeated, out of order or spelled differently)")
	}
	return &StreamReader{Manifest: m, ManifestBytes: canonical, tr: tar.NewReader(r), rest: r}, nil
}

// decodeStrict decodes one JSON value into v, refusing members that v does
// not have and anything after the value.
func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the manifest")
	}
	return nil
}

// Next returns the next member the manifest announces, after checking that
// the archive holds exactly that member. At the end it returns io.EOF, after
// checking that the archive ends there and holds nothing but zeros after it.
func (s *StreamReader) Next() (Member, error) {
	if s.done {
		return Member{}, io.EOF
	}
	for s.next < len(s.Manifest.Entries) {
		i := s.next
		s.next++
		e := s.Manifest.Entries[i]
		want, ok := memberHeader(e)
		if !ok {
			continue
		}
		hdr, err := s.tr.Next()
		if err == io.EOF {
			return Member{}, streamErr("the archive ends before the member for %s", QuoteName(e.Path))
		}
		if err != nil {
			return Member{}, streamErr("member for %s: %v", QuoteName(e.Path), err)
		}
		if err := checkHeader(hdr, want); err != nil {
			return Member{}, streamErr("member for %s: %v", QuoteName(e.Path), err)
		}
		m := Member{Index: i, Entry: e}
		if e.HasBody() {
			m.Body = s.tr
		}
		return m, nil
	}
	s.done = true
	if hdr, err := s.tr.Next(); err != io.EOF {
		if err != nil {
			return Member{}, streamErr("after the last member: %v", err)
		}
		return Member{}, streamErr("a member the manifest does not announce: %s", QuoteName(hdr.Name))
	}
	if err := s.checkTail(); err != nil {
		return Member{}, err
	}
	return Member{}, io.EOF
}

// checkTail reads what follows the end of the archive and requires zeros.
func (s *StreamReader) checkTail() error {
	buf := make([]byte, 32<<10)
	for {
		n, err := s.rest.Read(buf)
		for _, b := range buf[:n] {
			if b != 0 {
				return streamErr("data after the end of the archive")
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return streamErr("after the end of the archive: %v", err)
		}
	}
}

// checkHeader compares a header read from the archive with the one the
// manifest calls for.
func checkHeader(got, want *tar.Header) error {
	switch {
	case got.Format == tar.FormatGNU:
		return errors.New("a GNU header: only USTAR and PAX headers are read")
	case got.Typeflag != want.Typeflag:
		return fmt.Errorf("the member has type %q, the manifest calls for %q", got.Typeflag, want.Typeflag)
	case got.Name != want.Name:
		return fmt.Errorf("the member is named %s, the manifest calls for %s", QuoteName(got.Name), QuoteName(want.Name))
	case got.Linkname != want.Linkname:
		return fmt.Errorf("the link target is %s, the manifest says %s", QuoteName(got.Linkname), QuoteName(want.Linkname))
	case got.Size != want.Size:
		return fmt.Errorf("the member holds %d bytes, the manifest says %d", got.Size, want.Size)
	}
	for k := range got.PAXRecords {
		// Sparse files, and anything else an extended header can carry, change
		// what a member means. Only the records that carry what the manifest
		// already states are read: a long name, a long link target, and the
		// size of a body of 8 GiB or more, which a header of the plain format
		// cannot hold (the size is compared with the manifest above, so the
		// record cannot say anything the manifest does not).
		if k != "path" && k != "linkpath" && k != "size" {
			return fmt.Errorf("an extended header record %s", QuoteName(k))
		}
	}
	return nil
}

// hasPrefixPath reports whether p is dir or lies below it.
func hasPrefixPath(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, dir+"/")
}
