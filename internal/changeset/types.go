// Package changeset defines how a project goes into a sandbox and how what
// the sandbox changed comes back out: the manifest of an import, the manifest
// of an exported change set, which paths are too sensitive to apply without
// being asked, and where the client keeps a change set until a person applies
// or discards it.
//
// This file is the contract: types, the canonical bytes that get hashed and
// signed, and pure helpers. It opens no file and writes nothing. The code
// that streams, spools, verifies, plans and applies lives beside it.
//
// # The two manifests
//
// An import manifest (Import) lists the project as the sandbox was given it:
// one entry per file, directory and symbolic link, with the hash of every
// regular file. The client computes one while it packs the project, and the
// service computes one from what it extracted; the service's hash is the one
// that is signed, in every command record, and the client compares.
//
// An export manifest (Export) lists what the session changed under the
// project directory, relative to an import manifest that it names by hash.
// Its own hash is what the signed export record carries. Applying a change
// set means: check the record's signature against a pinned key, check the
// manifest against the record, check every body against the manifest, and
// only then touch the project.
//
// # Who is trusted
//
// Every name, every link target and every byte of content in an export was
// chosen by a program in a sandbox. The manifests carry them as data. Nothing
// here makes a path safe to write: the code that applies a change set
// resolves each path under the project directory itself, one component at a
// time, and follows no link. CheckPath is a first filter, not that
// protection.
//
// # Sensitive paths
//
// Some files are executed or obeyed without anyone asking: version-control
// hooks, the configuration of editors, agents and CI. A change to one of them
// is how a contained program gets to run outside. Classify sorts a path into
// one of three tiers from a fixed table. The table is an aid to a reviewer
// and not a guarantee: no list of such files is complete, and whether a
// change is safe to build or run remains the reviewer's decision.
package changeset

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/receipt"
)

// Formats of the two manifests. A manifest with another format is refused,
// never read as if it were this one.
const (
	ImportFormat = "sandmeter.import/1"
	ExportFormat = "sandmeter.export/1"
)

// StreamMagic is the first line of a change-set stream: the bytes that go
// from the service to the client's spool. After it come the length of the
// export manifest as four big-endian bytes, the canonical bytes of the
// manifest, and a tar archive of the bodies in the order of the manifest.
const StreamMagic = "sandmeter-changeset/1\n"

// Bounds that both ends of an import or an export hold. A manifest or a
// stream beyond one of them is refused whole.
const (
	// MaxEntries is the largest number of entries of a manifest.
	MaxEntries = 200_000
	// MaxManifestBytes is the largest size of the canonical bytes of a
	// manifest.
	MaxManifestBytes = 32 << 20
	// MaxPathBytes is the largest length of a path and of a link target, and
	// MaxNameBytes that of one component of a path.
	MaxPathBytes = 4096
	MaxNameBytes = 255
	// MaxDepth is the largest number of components of a path.
	MaxDepth = 256
)

// Types of an entry.
const (
	TypeFile    = "file"
	TypeDir     = "dir"
	TypeSymlink = "symlink"
	// TypeOther is anything else: a device, a FIFO, a socket. It occurs only
	// in an export, on an entry that is listed and never exported.
	TypeOther = "other"
)

// Operations of an export entry.
const (
	// OpAdd: the path is not in the import manifest.
	OpAdd = "add"
	// OpModify: the path is in the import manifest and differs from it.
	OpModify = "modify"
	// OpDelete: the path is in the import manifest and is gone.
	OpDelete = "delete"
)

// Reasons an export entry is listed without being exported, the values of
// ExportEntry.Skipped. Such an entry has no body in the stream and is never
// applied.
const (
	// SkippedSpecial: not a regular file, a directory or a symbolic link.
	SkippedSpecial = "special"
	// SkippedUnhashed: the signed diff holds no content hash for the file
	// (unreadable, or beyond a hashing budget), so nothing could vouch for
	// its content.
	SkippedUnhashed = "unhashed"
	// SkippedName: the name is not valid UTF-8, or is not a path CheckPath
	// accepts.
	SkippedName = "name"
	// SkippedPathTooLong: the name is longer than MaxPathBytes. Such a name
	// is not carried at all: the entry holds its length and the hash of its
	// bytes in its place (see LongName), so that a manifest stays bounded
	// whatever a program in a sandbox calls its files, and still says that
	// the path was changed.
	SkippedPathTooLong = "path_too_long"
	// SkippedTarget: a symbolic link whose target cannot be carried as text:
	// it is not valid UTF-8, or is longer than MaxPathBytes. The entry is
	// listed without the target. Writing the link from a rewritten target
	// would create another link than the one the sandbox made.
	SkippedTarget = "target"
	// SkippedBudget: the export reached its budget of entries or of bytes.
	// Sizes count as the file's apparent size: a sparse file costs what it
	// claims to hold.
	SkippedBudget = "budget"
)

// Statuses of an export manifest, the values of Export.Status. They are the
// words the signed export record uses.
const (
	// StatusComplete: the manifest lists every path the session changed
	// under the project directory.
	StatusComplete = receipt.ExportComplete
	// StatusTruncated: it does not. Export.Reasons says what cut it short.
	StatusTruncated = receipt.ExportTruncated
)

// Reasons is the closed list of what can cut an export manifest short, in
// the order Export.Reasons lists them. They are the reasons of the diff the
// export is built from, as a record names them: the bound on the number of
// entries or on the size of the list, a directory too deep or with too long
// a path to be entered, and a walk that reached its own bound or ran out of
// time.
var Reasons = []string{
	receipt.DiffReasonEntries,
	receipt.DiffReasonBytes,
	receipt.DiffReasonDepth,
	receipt.DiffReasonPath,
	receipt.DiffReasonScan,
	receipt.DiffReasonCancelled,
}

// ErrManifest is the error of the validation of a manifest, wrapped with
// what was wrong.
var ErrManifest = errors.New("invalid manifest")

// CheckPath reports whether p may appear in a manifest: a relative path with
// "/" between components, already clean (no empty, "." or ".." component, no
// trailing slash), in valid UTF-8, without a NUL byte, within the length
// bounds. It is a filter on the form of a name and decides nothing about
// where the name leads on a real filesystem.
func CheckPath(p string) error {
	switch {
	case p == "":
		return errors.New("the path is empty")
	case len(p) > MaxPathBytes:
		return fmt.Errorf("the path is %d bytes long, more than %d", len(p), MaxPathBytes)
	case !utf8.ValidString(p):
		return errors.New("the path is not valid UTF-8")
	case strings.ContainsRune(p, 0):
		return errors.New("the path holds a NUL byte")
	case p[0] == '/':
		return errors.New("the path is absolute")
	case path.Clean(p) != p || p == "." || p == ".." || strings.HasPrefix(p, "../"):
		return errors.New("the path is not clean: it has an empty, \".\" or \"..\" component or a trailing slash")
	}
	parts := strings.Split(p, "/")
	if len(parts) > MaxDepth {
		return fmt.Errorf("the path has %d components, more than %d", len(parts), MaxDepth)
	}
	for _, c := range parts {
		if len(c) > MaxNameBytes {
			return fmt.Errorf("a component of the path is %d bytes long, more than %d", len(c), MaxNameBytes)
		}
	}
	return nil
}

// ImportEntry is one file, directory or symbolic link of an imported
// project.
type ImportEntry struct {
	// Path is relative to the project directory and passes CheckPath.
	Path string `json:"path"`
	// Type is TypeFile, TypeDir or TypeSymlink. Nothing else is imported.
	Type string `json:"type"`
	// Mode holds the permission bits, nothing above 0777.
	Mode uint32 `json:"mode"`
	// Size is the size of a regular file, and 0 otherwise.
	Size int64 `json:"size"`
	// SHA256 is the lower-case hexadecimal SHA-256 of a regular file's
	// content, and empty otherwise.
	SHA256 string `json:"sha256"`
	// Target is the text of a symbolic link, verbatim, and empty otherwise.
	// It is never resolved.
	Target string `json:"target"`
}

// Import is the manifest of an imported project: every entry, sorted by Path
// compared as bytes, each path once. It records no time, owner or attribute:
// two packings of the same tree have the same manifest.
//
// An import manifest is complete or it does not exist: it has no entry that
// stands for something left out. What it cannot name exactly is not
// imported, and the client that packs the project says so, file by file: a
// name that is not valid UTF-8 or that CheckPath refuses, and a symbolic
// link whose target is not valid UTF-8 or is longer than MaxPathBytes.
type Import struct {
	// Format is ImportFormat.
	Format string `json:"format"`
	// Entries is sorted by Path. It is empty, never nil, for an empty
	// project.
	Entries []ImportEntry `json:"entries"`
}

// Validate reports whether m is a well-formed import manifest: the format,
// the bounds, the order, and for each entry a valid path, a known type and
// the fields that go with it.
func (m Import) Validate() error {
	if m.Format != ImportFormat {
		return fmt.Errorf("%w: format %s, want %s", ErrManifest, strconv.Quote(m.Format), ImportFormat)
	}
	if len(m.Entries) > MaxEntries {
		return fmt.Errorf("%w: %d entries, more than %d", ErrManifest, len(m.Entries), MaxEntries)
	}
	for i, e := range m.Entries {
		if err := CheckPath(e.Path); err != nil {
			return fmt.Errorf("%w: entry %d: %v", ErrManifest, i, err)
		}
		if i > 0 && m.Entries[i-1].Path >= e.Path {
			return fmt.Errorf("%w: entry %d is not after entry %d in the order of paths", ErrManifest, i, i-1)
		}
		if e.Mode > 0o777 {
			return fmt.Errorf("%w: entry %d has mode bits above 0777", ErrManifest, i)
		}
		if err := checkContent(e.Type, e.Size, e.SHA256, e.Target, false); err != nil {
			return fmt.Errorf("%w: entry %d: %v", ErrManifest, i, err)
		}
	}
	return nil
}

// checkContent checks the fields that depend on the type of an entry.
// withoutBody is true for an entry that carries no content: a deletion, or
// an entry that is listed and not exported.
func checkContent(typ string, size int64, sum, target string, withoutBody bool) error {
	if size < 0 {
		return errors.New("negative size")
	}
	if len(target) > MaxPathBytes {
		return fmt.Errorf("a link target of %d bytes, more than %d", len(target), MaxPathBytes)
	}
	// Invariant: a target in a manifest is the target, byte for byte. The
	// canonical bytes are JSON, which replaces a byte that is not UTF-8 by
	// another character: two different targets would then hash alike, and
	// the link written from the manifest would not be the one that was
	// signed. Such a target is never carried (SkippedTarget).
	if !utf8.ValidString(target) || strings.ContainsRune(target, 0) {
		return errors.New("a link target that is not valid UTF-8 or holds a NUL byte")
	}
	switch typ {
	case TypeFile:
		if target != "" {
			return errors.New("a regular file with a link target")
		}
		if withoutBody && sum == "" {
			return nil
		}
		if !isSHA256(sum) {
			return errors.New("a regular file without a SHA-256 of 64 lower-case hexadecimal digits")
		}
	case TypeDir:
		if size != 0 || sum != "" || target != "" {
			return errors.New("a directory with a size, a hash or a link target")
		}
	case TypeSymlink:
		if size != 0 || sum != "" {
			return errors.New("a symbolic link with a size or a hash")
		}
		if target == "" && !withoutBody {
			return errors.New("a symbolic link without a target")
		}
	case TypeOther:
		if !withoutBody {
			return errors.New("a special file with content")
		}
	default:
		return fmt.Errorf("unknown type %s", strconv.Quote(typ))
	}
	return nil
}

func isSHA256(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Canonical returns the canonical bytes of m after validating it: its
// encoding/json form without indentation, which is deterministic because the
// manifest holds no map and its entries are sorted. These are the bytes that
// are hashed; both ends produce them with this function and nobody re-encodes
// a manifest that was received in order to check it.
func (m Import) Canonical() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if m.Entries == nil {
		m.Entries = []ImportEntry{}
	}
	return marshalBounded(m)
}

// Hash returns the hash of the import manifest: the lower-case hexadecimal
// SHA-256 of Canonical.
func (m Import) Hash() (string, error) {
	b, err := m.Canonical()
	if err != nil {
		return "", err
	}
	return HashBytes(b), nil
}

// Totals returns the number of entries and the sum of the sizes of the
// regular files.
func (m Import) Totals() (entries, bytes int64) {
	for _, e := range m.Entries {
		bytes += e.Size
	}
	return int64(len(m.Entries)), bytes
}

// Lookup returns the entry at a path, by binary search in a manifest that
// passed Validate.
func (m Import) Lookup(p string) (ImportEntry, bool) {
	lo, hi := 0, len(m.Entries)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if m.Entries[mid].Path < p {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < len(m.Entries) && m.Entries[lo].Path == p {
		return m.Entries[lo], true
	}
	return ImportEntry{}, false
}

// HashBytes returns the hash of the canonical bytes of a manifest as they
// were received: their lower-case hexadecimal SHA-256. This is the function
// a verifier uses.
func HashBytes(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

func marshalBounded(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxManifestBytes {
		return nil, fmt.Errorf("%w: %d bytes once encoded, more than %d", ErrManifest, len(b), MaxManifestBytes)
	}
	return b, nil
}

// ExportEntry is one path the session changed under the project directory.
//
// The name of the entry is carried in one of three ways, and the three never
// collide: a path that is valid UTF-8, as it is; a name that is not, in
// quoted form with PathEscaped set; a name too long to carry, as its length
// and its hash. The same text can be a plain path and the quoted form of
// another name, so an entry is never identified by Path alone: see
// ExportLess for the order, which is also what "the same name" means.
type ExportEntry struct {
	// Path is relative to the project directory. It passes CheckPath unless
	// PathEscaped is set or the entry is skipped for its name.
	Path string `json:"path"`
	// PathEscaped is set when the name the sandbox chose is not valid UTF-8.
	// Path then holds its quoted form, quotes included, in the one spelling
	// receipt.EscapeName writes, and the entry is Skipped with SkippedName.
	// Any other spelling of the same bytes is refused: a name is listed
	// once, and that has to hold for the name, not only for its text.
	PathEscaped bool `json:"path_escaped"`
	// PathBytes and PathSHA256 stand for a name longer than MaxPathBytes,
	// which is not carried: the length of the name in bytes and the
	// lower-case hexadecimal SHA-256 of those bytes (see LongName). Path is
	// then empty and the entry is Skipped with SkippedPathTooLong. They are
	// zero and empty on every other entry.
	PathBytes  int64  `json:"path_bytes"`
	PathSHA256 string `json:"path_sha256"`
	// Op is OpAdd, OpModify or OpDelete.
	Op string `json:"op"`
	// Type is the type of the entry as the session left it; for a deletion,
	// the type of what the import manifest holds at the path.
	Type string `json:"type"`
	// Mode holds the permission bits the sandbox set, nothing above 0777.
	// Whoever applies the entry does not reproduce them: a file becomes 0755
	// when any execute bit is set here and 0644 otherwise.
	Mode uint32 `json:"mode"`
	// Size is the apparent size of a regular file.
	Size int64 `json:"size"`
	// SHA256 is the hash of a regular file's content. Every regular file that
	// is exported has one, and its body in the stream must match it.
	SHA256 string `json:"sha256"`
	// Target is the text of a symbolic link, verbatim: valid UTF-8, without
	// a NUL byte, MaxPathBytes at most. It is never resolved here. A link
	// whose target is anything else is listed without it, Skipped with
	// SkippedTarget.
	Target string `json:"target"`
	// BaseSHA256 is, for OpModify and OpDelete of a path that is a regular
	// file in the import manifest, the hash that manifest holds for it. A
	// modification or a deletion is applied only where the project still has
	// that content: anything else is a conflict, and is left alone.
	BaseSHA256 string `json:"base_sha256"`
	// Skipped is empty for an exported entry and one of the Skipped
	// constants for an entry that is only listed.
	Skipped string `json:"skipped"`
}

// LongName returns what an export entry holds in place of a name that is
// longer than MaxPathBytes: its length in bytes and the lower-case
// hexadecimal SHA-256 of its bytes. The name is the path relative to the
// project directory with "/" between components, as the bytes the
// filesystem holds, valid UTF-8 or not.
func LongName(raw string) (length int64, sum string) {
	h := sha256.Sum256([]byte(raw))
	return int64(len(raw)), hex.EncodeToString(h[:])
}

// ExportLess reports whether entry a is listed before entry b in an export
// manifest. Entries come in three groups, in this order: the names that are
// carried as they are, sorted by the bytes of Path; the names in quoted form
// (PathEscaped), sorted by the bytes of that form; the names that are not
// carried, sorted by PathSHA256, then by PathBytes.
//
// Two entries of which neither is less than the other name the same path,
// and a manifest holds each path once.
func ExportLess(a, b ExportEntry) bool {
	ga, gb := a.group(), b.group()
	if ga != gb {
		return ga < gb
	}
	if ga == 2 {
		if a.PathSHA256 != b.PathSHA256 {
			return a.PathSHA256 < b.PathSHA256
		}
		return a.PathBytes < b.PathBytes
	}
	return a.Path < b.Path
}

func (e ExportEntry) group() int {
	switch {
	case e.PathSHA256 != "" || e.Skipped == SkippedPathTooLong:
		return 2
	case e.PathEscaped:
		return 1
	}
	return 0
}

// Export is the manifest of an exported change set.
//
// A manifest says whether it is complete. A program in a sandbox decides how
// many paths it creates, how deep and under what names, and can always
// create more than any bound a manifest has. What does not fit is then left
// out, and the manifest says so: Status, Reasons and Omitted are part of the
// bytes that are hashed and signed, so that a change set which lists less
// than what the session changed can never be taken for all of it.
type Export struct {
	// Format is ExportFormat.
	Format string `json:"format"`
	// Session is the identifier of the session the changes come from, in its
	// text form.
	Session string `json:"session"`
	// WorkspaceManifestSHA256 is the hash of the import manifest the changes
	// are relative to: the project as the session last saw it.
	WorkspaceManifestSHA256 string `json:"workspace_manifest_sha256"`
	// Status is StatusComplete when Entries lists every path the session
	// changed under the project directory, and StatusTruncated when it does
	// not.
	Status string `json:"status"`
	// Reasons lists, with StatusTruncated, what cut the manifest short:
	// values of the list Reasons, each at most once, in its order. Empty,
	// never nil, with StatusComplete.
	Reasons []string `json:"reasons"`
	// Omitted is the number of changed paths that are known to exist and
	// that Entries does not list. It is a lower bound when a directory was
	// not entered or the walk of the writable layer stopped early: what lies
	// there was never counted. It is 0 with StatusComplete.
	Omitted int64 `json:"omitted"`
	// Entries is sorted by ExportLess, each path once. It is empty, never
	// nil, when the session changed nothing.
	Entries []ExportEntry `json:"entries"`
}

// Validate reports whether m is a well-formed export manifest.
func (m Export) Validate() error {
	if m.Format != ExportFormat {
		return fmt.Errorf("%w: format %s, want %s", ErrManifest, strconv.Quote(m.Format), ExportFormat)
	}
	if _, err := ids.Parse(m.Session); err != nil {
		return fmt.Errorf("%w: session: %v", ErrManifest, err)
	}
	if !isSHA256(m.WorkspaceManifestSHA256) {
		return fmt.Errorf("%w: the hash of the import manifest is not 64 lower-case hexadecimal digits", ErrManifest)
	}
	if err := m.checkStatus(); err != nil {
		return fmt.Errorf("%w: %v", ErrManifest, err)
	}
	if len(m.Entries) > MaxEntries {
		return fmt.Errorf("%w: %d entries, more than %d", ErrManifest, len(m.Entries), MaxEntries)
	}
	for i, e := range m.Entries {
		if err := e.validate(); err != nil {
			return fmt.Errorf("%w: entry %d: %v", ErrManifest, i, err)
		}
		// Invariant: each name once, in one order. The order is on the whole
		// name (the text and how it is carried), not on Path: a plain path
		// and the quoted form of another name can be the same text.
		if i > 0 && !ExportLess(m.Entries[i-1], e) {
			return fmt.Errorf("%w: entry %d is not after entry %d in the order of names", ErrManifest, i, i-1)
		}
	}
	return nil
}

// checkStatus holds the three fields that say whether the manifest is
// complete to one another.
func (m Export) checkStatus() error {
	if m.Omitted < 0 {
		return errors.New("a negative number of omitted paths")
	}
	switch m.Status {
	case StatusComplete:
		if len(m.Reasons) != 0 || m.Omitted != 0 {
			return errors.New("a complete manifest with reasons or omitted paths")
		}
	case StatusTruncated:
		if len(m.Reasons) == 0 {
			return errors.New("a truncated manifest without a reason")
		}
		next := 0
		for _, r := range m.Reasons {
			found := false
			for ; next < len(Reasons) && !found; next++ {
				found = Reasons[next] == r
			}
			if !found {
				return fmt.Errorf("the reason %s is unknown, repeated or out of order", strconv.Quote(r))
			}
		}
	default:
		return fmt.Errorf("status %s: a manifest says %s or %s", strconv.Quote(m.Status), StatusComplete, StatusTruncated)
	}
	return nil
}

func (e ExportEntry) validate() error {
	switch {
	case e.group() == 2 || e.PathBytes != 0:
		if e.Skipped != SkippedPathTooLong {
			return errors.New("a name given by its hash on an entry that is not skipped for the length of its name")
		}
		if e.Path != "" || e.PathEscaped {
			return errors.New("a name that is too long to carry, and carried")
		}
		if !isSHA256(e.PathSHA256) || e.PathBytes <= MaxPathBytes {
			return fmt.Errorf("a name too long to carry needs its length, above %d, and the SHA-256 of its bytes", MaxPathBytes)
		}
	case e.PathEscaped:
		if e.Skipped != SkippedName {
			return errors.New("an escaped name on an entry that is not skipped for its name")
		}
		// Invariant: an escaped name stands in a manifest in one spelling,
		// that of receipt.EscapeName, and only for bytes that are not valid
		// UTF-8. The order of the entries compares texts: with two spellings
		// of one name allowed, "each name once" would not hold.
		raw, err := receipt.UnescapeName(e.Path, true)
		if err != nil {
			return err
		}
		if len(raw) > MaxPathBytes {
			return fmt.Errorf("an escaped name of %d bytes, more than %d: a name that long is given by its hash", len(raw), MaxPathBytes)
		}
	default:
		// A name that is carried is never empty, whatever the entry is
		// skipped for: an entry without a name names nothing.
		if err := CheckPath(e.Path); err != nil {
			if e.Path == "" || e.Skipped != SkippedName || !utf8.ValidString(e.Path) || len(e.Path) > MaxPathBytes || strings.ContainsRune(e.Path, 0) {
				return err
			}
		}
	}
	if e.Mode > 0o777 {
		return errors.New("mode bits above 0777")
	}
	switch e.Skipped {
	case "", SkippedSpecial, SkippedUnhashed, SkippedName, SkippedPathTooLong, SkippedBudget:
	case SkippedTarget:
		if e.Type != TypeSymlink || e.Target != "" {
			return errors.New("an entry skipped for its link target that is not a symbolic link, or that carries a target")
		}
	default:
		return fmt.Errorf("unknown skip reason %s", strconv.Quote(e.Skipped))
	}
	switch e.Op {
	case OpAdd:
		if e.BaseSHA256 != "" {
			return errors.New("an addition with a base hash")
		}
	case OpModify, OpDelete:
		if e.BaseSHA256 != "" && !isSHA256(e.BaseSHA256) {
			return errors.New("a base hash that is not 64 lower-case hexadecimal digits")
		}
	default:
		return fmt.Errorf("unknown operation %s", strconv.Quote(e.Op))
	}
	if e.Type == TypeOther && e.Skipped == "" {
		return errors.New("a special file that is not skipped")
	}
	return checkContent(e.Type, e.Size, e.SHA256, e.Target, e.Op == OpDelete || e.Skipped != "")
}

// HasBody reports whether the stream carries a body for the entry: an added
// or modified regular file that is exported.
func (e ExportEntry) HasBody() bool {
	return e.Skipped == "" && e.Type == TypeFile && e.Op != OpDelete
}

// Canonical returns the canonical bytes of m after validating it, under the
// same rule as Import.Canonical. The stream carries exactly these bytes and
// the signed export record carries their hash.
func (m Export) Canonical() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if m.Entries == nil {
		m.Entries = []ExportEntry{}
	}
	if m.Reasons == nil {
		m.Reasons = []string{}
	}
	return marshalBounded(m)
}

// Hash returns the hash of the export manifest: the lower-case hexadecimal
// SHA-256 of Canonical.
func (m Export) Hash() (string, error) {
	b, err := m.Canonical()
	if err != nil {
		return "", err
	}
	return HashBytes(b), nil
}

// Totals returns the number of entries, the number of those that are only
// listed, and the sum of the sizes of the bodies in the stream.
func (m Export) Totals() (entries, skipped, bytes int64) {
	for _, e := range m.Entries {
		if e.Skipped != "" {
			skipped++
		}
		if e.HasBody() {
			bytes += e.Size
		}
	}
	return int64(len(m.Entries)), skipped, bytes
}

// Tier says how careful to be with a change to a path.
type Tier int

const (
	// TierOrdinary: no rule of the table names the path.
	TierOrdinary Tier = iota
	// TierHighlighted: the file is run or obeyed when the project is built
	// or tested. A change to it is applied like any other and shown apart in
	// the plan, so that the reviewer reads it.
	TierHighlighted
	// TierRefused: the file is run or obeyed without anyone asking. A change
	// to it is not applied unless the person applying names the path, or a
	// directory above it, explicitly.
	TierRefused
)

// String returns "ordinary", "highlighted" or "refused".
func (t Tier) String() string {
	switch t {
	case TierHighlighted:
		return "highlighted"
	case TierRefused:
		return "refused"
	}
	return "ordinary"
}

// Match says how a Rule is compared with a path.
//
// A project may sit on a filesystem that does not tell apart names Linux
// does: one that ignores case, that drops dots and spaces at the end of a
// name, that reads "name:stream" as the file "name", that knows a file by a
// second, short name, or that ignores certain characters. A path is written
// on Linux and may be read there. Names are therefore compared after
// Normalise, which reads each component the way such a filesystem would, and
// the forms that cannot be compared at all are rules of their own
// (MatchForm).
type Match int

const (
	// MatchComponent: some component of the path, at any depth, equals the
	// pattern once normalised. It covers the entry of that name and
	// everything beneath it.
	MatchComponent Match = iota
	// MatchBase: the last component of the path, once normalised, matches
	// the pattern, in the syntax of path.Match.
	MatchBase
	// MatchForm: some component of the path has a form under which a
	// filesystem may read another name than the one written. Pattern is one
	// of the Form constants.
	MatchForm
)

// Forms of a path component that a MatchForm rule names.
const (
	// FormShortName: a name of the kind some filesystems give every file as
	// a second, short name: at most eight bytes ending in "~" and digits,
	// and an extension of at most three. "git~1" is ".git" there, and
	// nothing in the name says which file it stands for.
	FormShortName = "short-name"
	// FormIgnorable: the name holds a character that some filesystems ignore
	// when they compare names, and that is not displayed: ".g", a zero-width
	// character, "it" is ".git" there, and looks like it everywhere.
	FormIgnorable = "ignorable"
	// FormBlank: nothing is left of the name once the dots and spaces at its
	// end and the part after a colon are dropped, or what is left is "." or
	// "..": the name may be read as the directory itself, or as its parent.
	FormBlank = "blank"
)

// Rule is one row of the table of sensitive paths.
type Rule struct {
	Tier    Tier
	Match   Match
	Pattern string
	// Why says in a few words what runs or obeys the file.
	Why string
}

// Rules is the table of sensitive paths. It is data: the plan of an apply,
// the listing of a change set and the documentation are all produced from
// it.
//
// It is an aid and it is not complete. It cannot be: any file a tool reads
// is configuration for that tool.
var Rules = []Rule{
	// Names a filesystem may read as another name. These come first: what
	// such a component stands for cannot be told from the path.
	{TierRefused, MatchForm, FormShortName, "may be the short name of another file where the filesystem keeps short names"},
	{TierRefused, MatchForm, FormIgnorable, "holds a character that is not shown and that some filesystems ignore"},
	{TierRefused, MatchForm, FormBlank, "may be read as the directory itself or as its parent"},
	// Version-control internals, at any depth, as a directory or as a file
	// (a ".git" file redirects a work tree to a directory of its choice).
	{TierRefused, MatchComponent, ".git", "version-control data and hooks"},
	{TierRefused, MatchComponent, ".hg", "version-control data and hooks"},
	{TierRefused, MatchComponent, ".svn", "version-control data"},
	{TierRefused, MatchBase, ".gitmodules", "where submodules are fetched from"},
	{TierRefused, MatchBase, ".gitattributes", "filters and drivers version control runs on files"},
	// Hook managers and shell hooks.
	{TierRefused, MatchComponent, ".husky", "version-control hooks"},
	{TierRefused, MatchBase, ".pre-commit-config.yaml", "version-control hooks"},
	{TierRefused, MatchBase, "lefthook.*", "version-control hooks"},
	{TierRefused, MatchBase, ".lefthook.*", "version-control hooks"},
	{TierRefused, MatchBase, "lefthook-local.*", "version-control hooks"},
	{TierRefused, MatchBase, ".envrc", "shell code run on entering the directory"},
	{TierRefused, MatchBase, "mise.toml", "tasks, hooks and environment loaded on entering the directory"},
	{TierRefused, MatchBase, ".mise.toml", "tasks, hooks and environment loaded on entering the directory"},
	{TierRefused, MatchBase, "mise.*.toml", "tasks, hooks and environment loaded on entering the directory"},
	{TierRefused, MatchBase, ".mise.*.toml", "tasks, hooks and environment loaded on entering the directory"},
	{TierRefused, MatchComponent, ".mise", "tasks, hooks and environment loaded on entering the directory"},
	// Continuous integration.
	{TierRefused, MatchComponent, ".github", "CI workflows and repository automation"},
	{TierRefused, MatchComponent, ".gitlab", "CI templates and repository automation"},
	{TierRefused, MatchComponent, ".circleci", "CI configuration"},
	{TierRefused, MatchComponent, ".buildkite", "CI configuration"},
	{TierRefused, MatchBase, ".gitlab-ci.yml", "CI configuration"},
	{TierRefused, MatchBase, ".travis.yml", "CI configuration"},
	{TierRefused, MatchBase, ".drone.yml", "CI configuration"},
	{TierRefused, MatchBase, "azure-pipelines.yml", "CI configuration"},
	{TierRefused, MatchBase, "bitbucket-pipelines.yml", "CI configuration"},
	{TierRefused, MatchBase, "Jenkinsfile", "CI configuration"},
	// Editors and development containers.
	{TierRefused, MatchComponent, ".vscode", "editor tasks and settings"},
	{TierRefused, MatchComponent, ".idea", "editor run configurations"},
	{TierRefused, MatchComponent, ".zed", "editor tasks and settings"},
	{TierRefused, MatchComponent, ".devcontainer", "commands run when a development container starts"},
	// Coding agents: their settings, their tool servers and the instruction
	// files they read as part of their prompt.
	{TierRefused, MatchComponent, ".claude", "agent settings, hooks and commands"},
	{TierRefused, MatchComponent, ".cursor", "agent settings and rules"},
	{TierRefused, MatchComponent, ".codex", "agent settings"},
	{TierRefused, MatchComponent, ".gemini", "agent settings"},
	{TierRefused, MatchComponent, ".continue", "agent settings"},
	{TierRefused, MatchComponent, ".windsurf", "agent settings and rules"},
	{TierRefused, MatchComponent, ".clinerules", "instructions an agent obeys"},
	{TierRefused, MatchBase, ".mcp.json", "tool servers an agent starts"},
	{TierRefused, MatchBase, "AGENTS.md", "instructions an agent obeys"},
	{TierRefused, MatchBase, "CLAUDE.md", "instructions an agent obeys"},
	{TierRefused, MatchBase, "GEMINI.md", "instructions an agent obeys"},
	{TierRefused, MatchBase, ".cursorrules", "instructions an agent obeys"},
	{TierRefused, MatchBase, ".windsurfrules", "instructions an agent obeys"},
	{TierRefused, MatchBase, ".aider.conf.yml", "agent settings"},

	// Build manifests: they run when the project is built or tested.
	{TierHighlighted, MatchBase, "Makefile", "build recipe"},
	{TierHighlighted, MatchBase, "GNUmakefile", "build recipe"},
	{TierHighlighted, MatchBase, "*.mk", "build recipe"},
	{TierHighlighted, MatchBase, "justfile", "build recipe"},
	{TierHighlighted, MatchBase, "Taskfile.yml", "build recipe"},
	{TierHighlighted, MatchBase, "CMakeLists.txt", "build recipe"},
	{TierHighlighted, MatchBase, "meson.build", "build recipe"},
	{TierHighlighted, MatchBase, "BUILD", "build recipe"},
	{TierHighlighted, MatchBase, "BUILD.bazel", "build recipe"},
	{TierHighlighted, MatchBase, "WORKSPACE", "build recipe"},
	{TierHighlighted, MatchBase, "Dockerfile", "image build recipe"},
	{TierHighlighted, MatchBase, "Dockerfile.*", "image build recipe"},
	{TierHighlighted, MatchBase, "docker-compose.yml", "services started for development"},
	{TierHighlighted, MatchBase, "compose.yaml", "services started for development"},
	{TierHighlighted, MatchBase, "package.json", "scripts run by the package manager"},
	{TierHighlighted, MatchBase, ".npmrc", "package manager configuration"},
	{TierHighlighted, MatchBase, ".yarnrc.yml", "package manager configuration"},
	{TierHighlighted, MatchBase, ".pnpmfile.cjs", "code run by the package manager"},
	{TierHighlighted, MatchBase, "go.mod", "module dependencies"},
	{TierHighlighted, MatchBase, "go.work", "module dependencies"},
	{TierHighlighted, MatchBase, "Cargo.toml", "build dependencies and scripts"},
	{TierHighlighted, MatchBase, "build.rs", "code run at build time"},
	{TierHighlighted, MatchComponent, ".cargo", "build configuration and command aliases"},
	{TierHighlighted, MatchBase, "pyproject.toml", "build backend and dependencies"},
	{TierHighlighted, MatchBase, "setup.py", "code run at install time"},
	{TierHighlighted, MatchBase, "setup.cfg", "build configuration"},
	{TierHighlighted, MatchBase, "conftest.py", "code run by the test runner"},
	{TierHighlighted, MatchBase, "tox.ini", "commands run by the test runner"},
	{TierHighlighted, MatchBase, "noxfile.py", "code run by the test runner"},
	{TierHighlighted, MatchBase, "requirements*.txt", "dependencies"},
	{TierHighlighted, MatchBase, "Gemfile", "dependencies and code run by the package manager"},
	{TierHighlighted, MatchBase, "Rakefile", "build recipe"},
	{TierHighlighted, MatchBase, "build.gradle", "build recipe"},
	{TierHighlighted, MatchBase, "build.gradle.kts", "build recipe"},
	{TierHighlighted, MatchBase, "settings.gradle", "build recipe"},
	{TierHighlighted, MatchBase, "pom.xml", "build recipe"},
	{TierHighlighted, MatchBase, "*.csproj", "build recipe"},
	{TierHighlighted, MatchBase, "composer.json", "scripts run by the package manager"},
	{TierHighlighted, MatchBase, "flake.nix", "build recipe"},
	{TierHighlighted, MatchBase, "shell.nix", "build recipe"},
}

// Classify returns the tier of a path and the rule that put it there. The
// strictest rule that matches wins, and among those the first of the table.
// A path no rule names is TierOrdinary, with the zero Rule.
//
// The path is one from a manifest, relative with "/" between components. A
// backslash separates components too: it does on some of the filesystems a
// project can sit on. An escaped name (ExportEntry.PathEscaped) is
// classified in its quoted form and is never applied anyway.
func Classify(p string) (Tier, Rule) {
	raw := strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' })
	if len(raw) == 0 {
		raw = []string{""}
	}
	parts := make([]string, len(raw))
	forms := map[string]bool{}
	for i, c := range raw {
		parts[i] = Normalise(c)
		if form := formOf(c, parts[i]); form != "" {
			forms[form] = true
		}
	}
	base := parts[len(parts)-1]
	best, bestRule := TierOrdinary, Rule{}
	for _, r := range Rules {
		if r.Tier <= best {
			continue
		}
		matched := false
		switch r.Match {
		case MatchComponent:
			pattern := Normalise(r.Pattern)
			for _, c := range parts {
				if c == pattern {
					matched = true
					break
				}
			}
		case MatchBase:
			matched, _ = path.Match(Normalise(r.Pattern), base)
		case MatchForm:
			matched = forms[r.Pattern]
		}
		if matched {
			best, bestRule = r.Tier, r
		}
	}
	return best, bestRule
}

// Normalise returns one path component as the least discerning filesystem a
// project can sit on would read it: everything from the first colon dropped
// (a stream of the file before it), then the dots and spaces at the end
// dropped, then letters folded to lower case. Folding covers the ASCII
// letters and the three other letters that such filesystems fold onto ASCII
// ones: the dotless i, the long s and the Kelvin sign. No other character is
// touched, so that the case rules of other scripts cannot be used to slip a
// name past the table.
//
// It is the comparison key of the table of sensitive paths and nothing else:
// no path is ever written under a normalised name.
func Normalise(component string) string {
	if i := strings.IndexByte(component, ':'); i >= 0 {
		component = component[:i]
	}
	component = strings.TrimRight(component, ". ")
	var b strings.Builder
	b.Grow(len(component))
	for _, r := range component {
		switch {
		case r >= 'A' && r <= 'Z':
			r += 'a' - 'A'
		case r == 0x0131: // dotless i
			r = 'i'
		case r == 0x017f: // long s
			r = 's'
		case r == 0x212a: // Kelvin sign
			r = 'k'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// formOf returns the Form constant that applies to a component, given as
// written and as normalised, or "" for a name that is compared as a name.
func formOf(written, normalised string) string {
	switch {
	case normalised == "" || normalised == "." || normalised == "..":
		return FormBlank
	case hasIgnorable(written):
		return FormIgnorable
	case shortName(normalised):
		return FormShortName
	}
	return ""
}

// shortName reports whether a normalised component has the shape of a short
// name: a base of at most eight bytes that ends in "~" and digits, and no
// extension or one of at most three bytes.
func shortName(c string) bool {
	base, ext, hasExt := strings.Cut(c, ".")
	if hasExt && (len(ext) > 3 || strings.Contains(ext, ".")) {
		return false
	}
	tilde := strings.LastIndexByte(base, '~')
	if tilde < 1 || tilde == len(base)-1 || len(base) > 8 {
		return false
	}
	for i := tilde + 1; i < len(base); i++ {
		if base[i] < '0' || base[i] > '9' {
			return false
		}
	}
	return true
}

// ignorable lists the code points that are ignored by default when text is
// shown or compared (the Unicode property Default_Ignorable_Code_Point), as
// inclusive ranges: joiners, direction marks, variation selectors and the
// like. The joiners, direction marks and the byte order mark among them are
// the ones HFS+ skips when it compares two names; the rest is here because
// a name that holds one does not look like what it is.
var ignorable = [][2]rune{
	{0x00ad, 0x00ad}, {0x034f, 0x034f}, {0x061c, 0x061c}, {0x115f, 0x1160}, {0x17b4, 0x17b5},
	{0x180b, 0x180f}, {0x200b, 0x200f}, {0x202a, 0x202e}, {0x2060, 0x206f}, {0x3164, 0x3164},
	{0xfe00, 0xfe0f}, {0xfeff, 0xfeff}, {0xffa0, 0xffa0}, {0xfff0, 0xfff8}, {0x1bca0, 0x1bca3},
	{0x1d173, 0x1d17a}, {0xe0000, 0xe0fff},
}

func hasIgnorable(s string) bool {
	for _, r := range s {
		if r < 0x00ad {
			continue
		}
		for _, span := range ignorable {
			if r >= span[0] && r <= span[1] {
				return true
			}
		}
	}
	return false
}

// Names of the files of the client's spool. The spool is a directory of the
// user (layout.User.Spool), mode 0700; each session has a directory in it,
// named after its identifier, and nothing in a spool is ever written by
// root.
const (
	// SpoolImportFile holds the canonical bytes of the import manifest the
	// client computed when it packed the project, replaced after each
	// refresh.
	SpoolImportFile = "import.json"
	// spoolRecordSuffix and spoolStreamSuffix follow the sequence number of
	// an export record in the names of its two files.
	spoolRecordSuffix = ".record.json"
	spoolStreamSuffix = ".changeset"
	// spoolSeqWidth pads sequence numbers so that names sort in chain order.
	spoolSeqWidth = 10
)

// SpoolSessionDir returns the directory of one session inside a spool.
func SpoolSessionDir(spool string, session ids.ID) string {
	return filepath.Join(spool, session.String())
}

// SpoolRecordFile returns the name, inside a session's spool directory, of
// the file that holds the signed export record with the given sequence
// number, as the envelope the service sent.
func SpoolRecordFile(seq uint64) string {
	return fmt.Sprintf("%0*d%s", spoolSeqWidth, seq, spoolRecordSuffix)
}

// SpoolStreamFile returns the name of the file that holds the change-set
// stream of that export.
func SpoolStreamFile(seq uint64) string {
	return fmt.Sprintf("%0*d%s", spoolSeqWidth, seq, spoolStreamSuffix)
}

// ParseSpoolFile reads back a name made by SpoolRecordFile or
// SpoolStreamFile. ok is false for any other name.
func ParseSpoolFile(name string) (seq uint64, stream bool, ok bool) {
	rest, isRecord := strings.CutSuffix(name, spoolRecordSuffix)
	if !isRecord {
		rest, stream = strings.CutSuffix(name, spoolStreamSuffix)
		if !stream {
			return 0, false, false
		}
	}
	if len(rest) != spoolSeqWidth {
		return 0, false, false
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return 0, false, false
		}
	}
	seq, err := strconv.ParseUint(rest, 10, 64)
	return seq, stream, err == nil && seq > 0
}
