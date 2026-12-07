package workspace

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/camilbenameur/sandmeter/internal/changeset"
)

// DeltaFormat is the value of DeltaHeader.Format. A header with another
// format is refused, never read as if it were this one.
const DeltaFormat = "sandmeter.delta/1"

// MaxDeltaHeaderBytes is the largest size of the JSON header of a delta. It
// is the bound of a manifest: a delta that deletes so many paths that its
// header does not fit is not worth sending, and the caller imports the
// project again.
const MaxDeltaHeaderBytes = changeset.MaxManifestBytes

// ErrDeltaTooLarge is returned by Refresh when the header of the delta would
// exceed MaxDeltaHeaderBytes. Nothing was written. The caller falls back to a
// new import.
var ErrDeltaTooLarge = errors.New("the delta lists too many deleted paths to be sent")

// ErrBadDelta is the error of a delta stream that is malformed or that
// asks for something the manifest it applies to does not allow.
var ErrBadDelta = errors.New("invalid delta")

// DeltaHeader is the JSON header of a delta stream. A delta is, in order, the
// length of this header as four big-endian bytes, the header, and a PAX tar
// archive of the entries that were added or changed.
//
// Nothing in a header is trusted: ApplyDelta checks every path against the
// manifest it holds, and holds the totals and the hash against what it
// extracted.
type DeltaHeader struct {
	// Format is DeltaFormat.
	Format string `json:"format"`
	// Deleted lists the paths that are gone, sorted as bytes, each once,
	// each present in the manifest the delta applies to, none of them below
	// another. A path whose parent is gone, or was replaced by something
	// that is not a directory, is not listed: removing the parent removes it.
	Deleted []string `json:"deleted"`
	// ManifestSHA256 is the hash of the import manifest the project has once
	// the delta is applied.
	ManifestSHA256 string `json:"manifest_sha256"`
	// Entries and Bytes are the totals of that manifest: its number of
	// entries and the sum of the sizes of its regular files. They are what
	// the budget is checked against before anything is changed.
	Entries int64 `json:"entries"`
	Bytes   int64 `json:"bytes"`
}

// encodeDeltaHeader returns the four length bytes and the JSON of h.
func encodeDeltaHeader(h DeltaHeader) ([]byte, error) {
	h.Format = DeltaFormat
	if h.Deleted == nil {
		h.Deleted = []string{}
	}
	body, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if len(body) > MaxDeltaHeaderBytes {
		return nil, fmt.Errorf("%w: its header would be %d bytes, more than %d", ErrDeltaTooLarge, len(body), MaxDeltaHeaderBytes)
	}
	out := make([]byte, 4, 4+len(body))
	binary.BigEndian.PutUint32(out, uint32(len(body)))
	return append(out, body...), nil
}

// ReadDeltaHeader reads the header of a delta from r: the length, then that
// many bytes of JSON, parsed strictly. It reads nothing beyond the header,
// so that what follows on r is the tar archive.
func ReadDeltaHeader(r io.Reader) (DeltaHeader, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return DeltaHeader{}, fmt.Errorf("%w: read the length of the header: %v", ErrBadDelta, err)
	}
	size := binary.BigEndian.Uint32(n[:])
	if size > MaxDeltaHeaderBytes {
		return DeltaHeader{}, fmt.Errorf("%w: the header is announced as %d bytes, more than %d", ErrBadDelta, size, MaxDeltaHeaderBytes)
	}
	// The buffer grows with what arrives: a length that was announced is
	// not memory that was paid for.
	body, err := io.ReadAll(io.LimitReader(r, int64(size)))
	if err != nil {
		return DeltaHeader{}, fmt.Errorf("%w: read the header: %v", ErrBadDelta, err)
	}
	if len(body) != int(size) {
		return DeltaHeader{}, fmt.Errorf("%w: the header is %d bytes long and the stream holds %d", ErrBadDelta, size, len(body))
	}
	return ParseDeltaHeader(body)
}

// ParseDeltaHeader parses and validates the JSON of a delta header: the
// format, the form of the hash, the totals, and every deleted path (clean,
// relative, sorted, unique, none below another). Whether the paths exist in
// a manifest is for ApplyDelta, which has one.
func ParseDeltaHeader(body []byte) (DeltaHeader, error) {
	var h DeltaHeader
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return DeltaHeader{}, fmt.Errorf("%w: the header is not valid: %v", ErrBadDelta, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return DeltaHeader{}, fmt.Errorf("%w: the header is followed by more data", ErrBadDelta)
	}
	if h.Format != DeltaFormat {
		return DeltaHeader{}, fmt.Errorf("%w: format %s, want %s", ErrBadDelta, strconv.Quote(h.Format), DeltaFormat)
	}
	if !isHexSHA256(h.ManifestSHA256) {
		return DeltaHeader{}, fmt.Errorf("%w: the hash of the manifest is not 64 lower-case hexadecimal digits", ErrBadDelta)
	}
	if h.Entries < 0 || h.Entries > changeset.MaxEntries || h.Bytes < 0 {
		return DeltaHeader{}, fmt.Errorf("%w: the totals are %d entries and %d bytes", ErrBadDelta, h.Entries, h.Bytes)
	}
	if len(h.Deleted) > changeset.MaxEntries {
		return DeltaHeader{}, fmt.Errorf("%w: %d deleted paths, more than %d", ErrBadDelta, len(h.Deleted), changeset.MaxEntries)
	}
	gone := make(map[string]struct{}, len(h.Deleted))
	for i, p := range h.Deleted {
		if err := changeset.CheckPath(p); err != nil {
			return DeltaHeader{}, fmt.Errorf("%w: deleted path %d: %v", ErrBadDelta, i, err)
		}
		if i > 0 && h.Deleted[i-1] >= p {
			return DeltaHeader{}, fmt.Errorf("%w: deleted path %d is not after path %d in the order of bytes", ErrBadDelta, i, i-1)
		}
		// Invariant: no deleted path lies below another. A tree is removed
		// once, and a header cannot make the removal walk the same
		// directories again for each path it lists.
		for a := parentOf(p); a != ""; a = parentOf(a) {
			if _, below := gone[a]; below {
				return DeltaHeader{}, fmt.Errorf("%w: deleted path %d lies below another deleted path", ErrBadDelta, i)
			}
		}
		gone[p] = struct{}{}
	}
	return h, nil
}

// parentOf returns the path of the directory that holds p, and "" for a path
// at the top of the project.
func parentOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[:i]
		}
	}
	return ""
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
