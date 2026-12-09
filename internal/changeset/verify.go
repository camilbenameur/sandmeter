package changeset

// This file is the check that comes before everything else: a change set is
// verified whole, against a key, before a single byte of the project is
// touched, and the plan and the apply work only from what it returns.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/receipt"
)

// ErrVerify is the error of a change set that does not verify: the record, the
// manifests and the bodies do not agree, or the key is not one to trust.
var ErrVerify = errors.New("change set not verified")

func verifyErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrVerify, fmt.Sprintf(format, args...))
}

// VerifyOptions are the choices of the caller of Verify.
type VerifyOptions struct {
	// AllowUnpinned lets a key whose origin is not pinned or explicit pass
	// the gate rule of package receipt. It is for a person who chose to,
	// never a default.
	AllowUnpinned bool
}

// Verified is a change set that passed Verify. Every field was checked
// against the signed record; nothing else vouches for a set.
type Verified struct {
	// Set is the set that was verified. Its stream is read again when the
	// bodies are needed, and checked again as it is read.
	Set *Set
	// Record is the export record: its signature was checked against the key.
	Record receipt.Verified
	// Export is the manifest of the change set and ExportBytes its bytes as
	// the stream carried them, whose hash the record holds.
	Export      Export
	ExportBytes []byte
	// Import is the manifest of the project as the session was given it, the
	// base of the changes, and ImportBytes its bytes.
	Import      Import
	ImportBytes []byte
	// Session and Seq place the record in its chain.
	Session ids.ID
	Seq     uint64
	// Digest is the SHA-256 of the record's payload bytes, lower-case
	// hexadecimal: what "apply --expect" compares.
	Digest string
	// Origin is where the key came from.
	Origin receipt.KeyOrigin
}

// parseImport decodes the bytes of an import manifest strictly and requires
// them to be its canonical form, for the same reason as the export manifest.
func parseImport(b []byte) (Import, error) {
	if len(b) == 0 || len(b) > MaxManifestBytes {
		return Import{}, fmt.Errorf("%w: an import manifest of %d bytes", ErrManifest, len(b))
	}
	var m Import
	if err := decodeStrict(b, &m); err != nil {
		return Import{}, fmt.Errorf("%w: %v", ErrManifest, err)
	}
	again, err := m.Canonical()
	if err != nil {
		return Import{}, err
	}
	if string(again) != string(b) {
		return Import{}, fmt.Errorf("%w: the import manifest is not in canonical form", ErrManifest)
	}
	return m, nil
}

// Verify checks a whole change set and returns what the plan and the apply
// work from. It reads the stream to its end. In order:
//
//   - the envelope verifies under key, and is an export record;
//   - origin passes the gate rule of package receipt (unless the options
//     allow an unpinned key);
//   - the manifest of the stream hashes to the hash the record holds, and is
//     in canonical form;
//   - the import manifest hashes to the workspace hash the record holds and
//     the manifest names, and is in canonical form;
//   - the session, the sequence number and the counts of the record agree
//     with the manifest and with where the set was kept;
//   - every regular entry has exactly one body, of the stated size and hash,
//     in the order of the manifest, and the archive holds nothing else.
//
// Invariant: nothing derived from the set is acted on before Verify returns
// nil. The signature comes first; the bytes of the payload are not read
// before it holds (receipt.VerifyRecord).
func Verify(set *Set, key ed25519.PublicKey, origin receipt.KeyOrigin, opts VerifyOptions) (*Verified, error) {
	rec, err := receipt.VerifyRecord(set.envelope, key)
	if err != nil {
		return nil, fmt.Errorf("%w: the export record: %w", ErrVerify, err)
	}
	rec = rec.WithOrigin(origin)
	if err := receipt.CheckOrigin(origin, opts.AllowUnpinned); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVerify, err)
	}
	if rec.V2 == nil || rec.V2.Kind != receipt.KindExport || rec.V2.Export == nil {
		return nil, verifyErr("the record is not an export record: a command or another record cannot vouch for a change set")
	}
	exp := rec.V2.Export
	// Invariant: every later read of the stream (apply, review, materialize)
	// checks its manifest against this hash, and none of them skips the check
	// for an empty one, so a record without a usable hash is refused here.
	if !isSHA256(exp.ManifestSHA256) {
		return nil, verifyErr("the export record carries no usable manifest hash, so the stream cannot be checked against what was signed")
	}
	session, err := ids.Parse(rec.V2.Chain.Session)
	if err != nil {
		return nil, verifyErr("the session of the record: %v", err)
	}
	if !set.Session.IsZero() && set.Session != session {
		return nil, verifyErr("the record belongs to session %s and the set was kept under session %s: a record signed for another session cannot vouch for this one", session, set.Session)
	}
	if set.Seq != 0 && set.Seq != rec.V2.Chain.Seq {
		return nil, verifyErr("the record is number %d of its session and the set was kept as number %d", rec.V2.Chain.Seq, set.Seq)
	}

	// The import manifest: what the record says the changes are relative to.
	if got := HashBytes(set.importBytes); got != exp.WorkspaceManifestSHA256 {
		return nil, verifyErr("the import manifest hashes to %s and the signed record names %s: this is not the project the changes were made against (it was packed again since, or the file was replaced)", got, exp.WorkspaceManifestSHA256)
	}
	imp, err := parseImport(set.importBytes)
	if err != nil {
		return nil, verifyErr("%v", err)
	}

	r, err := set.open()
	if err != nil {
		return nil, fmt.Errorf("%w: open the stream: %w", ErrVerify, err)
	}
	defer r.Close()
	sr, err := NewStreamReader(r, exp.ManifestSHA256)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVerify, err)
	}
	m := sr.Manifest
	if m.Session != session.String() {
		return nil, verifyErr("the manifest is of session %s and the record of session %s", m.Session, session)
	}
	if m.WorkspaceManifestSHA256 != exp.WorkspaceManifestSHA256 {
		return nil, verifyErr("the manifest is relative to the import manifest %s and the record names %s", m.WorkspaceManifestSHA256, exp.WorkspaceManifestSHA256)
	}
	if err := checkCounts(m, exp); err != nil {
		return nil, err
	}
	if err := checkBodies(sr); err != nil {
		return nil, err
	}
	return &Verified{
		Set:         set,
		Record:      rec,
		Export:      m,
		ExportBytes: sr.ManifestBytes,
		Import:      imp,
		ImportBytes: set.importBytes,
		Session:     session,
		Seq:         rec.V2.Chain.Seq,
		Digest:      rec.PayloadSHA256,
		Origin:      origin,
	}, nil
}

// checkCounts compares what the signed record says of the export with what
// the manifest holds.
func checkCounts(m Export, rec *receipt.ExportV2) error {
	entries, skipped, bytes := m.Totals()
	switch {
	case m.Status != rec.Status:
		return verifyErr("the manifest is %s and the record says %s", QuoteName(m.Status), QuoteName(rec.Status))
	case !sameStrings(m.Reasons, rec.Reasons):
		return verifyErr("the manifest and the record give different reasons for a truncated change set")
	case m.Omitted != rec.Omitted:
		return verifyErr("the manifest omits %d paths and the record says %d", m.Omitted, rec.Omitted)
	case entries != rec.Entries:
		return verifyErr("the manifest has %d entries and the record says %d", entries, rec.Entries)
	case skipped != rec.Skipped:
		return verifyErr("the manifest lists %d entries without a body and the record says %d", skipped, rec.Skipped)
	case bytes != rec.Bytes:
		return verifyErr("the bodies of the manifest total %d bytes and the record says %d", bytes, rec.Bytes)
	}
	return nil
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// checkBodies reads the archive to its end and checks every body against its
// entry: the size the manifest states and the hash it signs.
func checkBodies(sr *StreamReader) error {
	for {
		mem, err := sr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrVerify, err)
		}
		if mem.Body == nil {
			continue
		}
		h := sha256.New()
		n, err := io.Copy(h, mem.Body)
		if err != nil {
			return verifyErr("the body of %s: %v", QuoteName(mem.Entry.Path), err)
		}
		if n != mem.Entry.Size {
			return verifyErr("the body of %s has %d bytes and the manifest says %d", QuoteName(mem.Entry.Path), n, mem.Entry.Size)
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != mem.Entry.SHA256 {
			return verifyErr("the body of %s hashes to %s and the manifest says %s", QuoteName(mem.Entry.Path), got, mem.Entry.SHA256)
		}
	}
}
