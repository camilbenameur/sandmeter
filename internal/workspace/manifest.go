package workspace

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/camilbenameur/sandmeter/internal/changeset"
)

// Limits of the client, the defaults of the matching Options fields.
const (
	// DefaultMaxEntries is the largest number of files, directories and
	// links of a project: the bound of a manifest.
	DefaultMaxEntries = changeset.MaxEntries
	// DefaultMaxBytes is the largest sum of the apparent sizes of the
	// regular files of a project.
	DefaultMaxBytes int64 = 2 << 30
)

// visitFactor bounds the directory entries a walk looks at, left out or not,
// as a multiple of the entry limit: a project may exclude a good deal, and a
// directory of ten million empty names must still end the walk.
const visitFactor = 8

// maxListed bounds the lists of Stats. The counts beside them are exact.
const maxListed = 1000

// mtimeWindow is how much older than the moment a hash was computed the
// times of a file must be for the hash to be trusted without reading the
// file again. File systems record times with a coarse clock: a second write
// in the same tick as the first leaves the time as it was, and nothing in
// the file's metadata says that the content changed.
const mtimeWindow = 2 * time.Second

// Kinds of node of a walk.
const (
	kindFile = iota + 1
	kindDir
	kindSymlink
)

// node is one entry of a project as a walk saw it.
type node struct {
	rel  string
	kind uint8
	// mode is the permission bits, nothing above 0777.
	mode uint32
	size int64
	// mtime, ctime, dev and ino are the stat tuple that tells a refresh
	// whether a file may have changed.
	mtime, ctime int64
	dev, ino     uint64
	target       string
	sum          [32]byte
	// hashedAt is the start of the walk during which sum was computed. It
	// is meaningful for regular files.
	hashedAt time.Time
}

func (n *node) typeName() string {
	switch n.kind {
	case kindDir:
		return changeset.TypeDir
	case kindSymlink:
		return changeset.TypeSymlink
	}
	return changeset.TypeFile
}

// entry returns the manifest entry of n.
func (n *node) entry() changeset.ImportEntry {
	e := changeset.ImportEntry{Path: n.rel, Type: n.typeName(), Mode: n.mode}
	switch n.kind {
	case kindFile:
		e.Size = n.size
		e.SHA256 = hex.EncodeToString(n.sum[:])
	case kindSymlink:
		e.Target = n.target
	}
	return e
}

// encodedSize returns the number of bytes the entry of n takes in the
// canonical bytes of a manifest, comma included. The hash of a file is not
// known yet when a walk asks, but it always takes 64 characters, so the size
// is exact.
func (n *node) encodedSize() int64 {
	b, err := json.Marshal(n.entry())
	if err != nil {
		// A name that cannot be encoded is not in a manifest anyway.
		return int64(len(n.rel) + len(n.target) + 256)
	}
	return int64(len(b)) + 1
}

// sameTuple reports whether two nodes have the same stat tuple.
func (n *node) sameTuple(o *node) bool {
	return n.kind == o.kind && n.size == o.size && n.mtime == o.mtime && n.ctime == o.ctime &&
		n.dev == o.dev && n.ino == o.ino && n.mode == o.mode
}

// trusted reports whether the hash of a cached node may be used for a node
// with the same stat tuple.
func (n *node) trusted() bool {
	newest := max(n.mtime, n.ctime)
	return n.hashedAt.UnixNano()-newest > int64(mtimeWindow)
}

// manifestOf builds the import manifest of the nodes, which are sorted.
func manifestOf(nodes []node) (changeset.Import, error) {
	m := changeset.Import{Format: changeset.ImportFormat, Entries: make([]changeset.ImportEntry, len(nodes))}
	for i := range nodes {
		m.Entries[i] = nodes[i].entry()
	}
	if err := m.Validate(); err != nil {
		return changeset.Import{}, fmt.Errorf("the project cannot be described by a manifest: %w", err)
	}
	return m, nil
}

func sortNodes(nodes []node) {
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].rel < nodes[j].rel })
}

// findNode returns the node at rel in the sorted slice, or nil.
func findNode(nodes []node, rel string) *node {
	i := sort.Search(len(nodes), func(i int) bool { return nodes[i].rel >= rel })
	if i < len(nodes) && nodes[i].rel == rel {
		return &nodes[i]
	}
	return nil
}

// Cache is what Refresh needs to know about the project as it was last
// walked: for every entry the stat tuple and the hash. Its form is private.
// A Cache is not safe for concurrent use and is never modified: Refresh
// returns a new one.
type Cache struct {
	nodes []node
}

// Len returns the number of entries the cache holds.
func (c *Cache) Len() int {
	if c == nil {
		return 0
	}
	return len(c.nodes)
}

// Reasons a path was left out of a pack, the values of Skip.Reason. A path
// is listed once, and what lies below a skipped directory is not looked at.
const (
	// SkipSocket: a socket.
	SkipSocket = "socket"
	// SkipDevice: a block or character device.
	SkipDevice = "device"
	// SkipFIFO: a named pipe.
	SkipFIFO = "fifo"
	// SkipUnreadable: the user cannot read it, or open the directory.
	SkipUnreadable = "unreadable"
	// SkipName: its name is not valid UTF-8, so no manifest can carry it
	// exactly.
	SkipName = "name"
	// SkipTarget: a symbolic link whose target is not valid UTF-8, or is
	// longer than a path may be: no manifest can carry it exactly.
	SkipTarget = "target"
	// SkipVanished: it was there when the directory was read and gone when
	// it was looked at.
	SkipVanished = "vanished"
)

// Skip is one path that was left out of a pack, and why. Nothing is skipped
// silently: the caller shows these to the user.
type Skip struct {
	// Path is the path relative to the project, slash separated, as it is
	// shown to a person: a name that is not valid UTF-8, or that holds a
	// character that does not print (an escape, a line break, a character
	// that reorders text), is given in its quoted ASCII form.
	Path string
	// Reason is one of the Skip constants.
	Reason string
	// Detail says more, in words, for an unreadable path: the error.
	Detail string
}

// Warning is a file that was packed and that looks like it holds a secret.
type Warning struct {
	// Path is the path relative to the project, in the form of Skip.Path.
	Path string
	// Why says what such a file usually holds.
	Why string
}

// Stats counts what a pack or a refresh walked.
type Stats struct {
	// Entries and Bytes are the size of the manifest: the number of
	// entries, and the sum of the sizes of the regular files.
	Entries int64
	Bytes   int64
	// Excluded is the number of paths the exclude patterns left out. A
	// directory counts once, and what it holds is not looked at.
	Excluded int64
	// Skipped lists the paths that were left out for another reason, the
	// first maxListed of them; SkippedTotal counts them all.
	Skipped      []Skip
	SkippedTotal int64
	// Warnings lists the packed files that look like secrets, the first
	// maxListed of them; WarningsTotal counts them all. The table behind it
	// is an aid and not a guarantee.
	Warnings      []Warning
	WarningsTotal int64
}

func (s *Stats) skip(sk Skip) {
	s.SkippedTotal++
	if len(s.Skipped) < maxListed {
		s.Skipped = append(s.Skipped, sk)
	}
}

func (s *Stats) warn(w Warning) {
	s.WarningsTotal++
	if len(s.Warnings) < maxListed {
		s.Warnings = append(s.Warnings, w)
	}
}
