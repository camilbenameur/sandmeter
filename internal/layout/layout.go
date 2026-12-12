// Package layout says where sandmeter keeps things: the directories of the
// root side under its home, the socket, the operator file, and the per-user
// directories of the unprivileged client. It also owns the "format" files
// that give each store a version, and the one rule for reading them.
//
// # The root side
//
// Everything persistent lives under the home directory, which is root's and
// closed to everybody else (mode 0700):
//
//	<home>/images/      the image store
//	<home>/state/       one directory per session, named after its identifier
//	<home>/receipts/    <uid>/<session>/ holding the signed records
//	<home>/keys/        the signing key and its public half
//
// Nothing is kept on /run except the socket. A session directory and a
// receipt directory are named after an identifier the service generated
// (package ids) and after a numeric uid: no name under the home ever comes
// from text a client sent.
//
// # Format files
//
// Each of the four stores has a file named "format" at its top that says
// which version of the store's layout the directory holds. The rule is the
// same for all of them and is implemented once, in Ensure: a directory
// written by a newer sandmeter is refused; one written by an older sandmeter
// is migrated or discarded by the package that owns the store, with a message
// that says which; a build never reads a layout it does not know, and never
// takes for a store a directory that is not one: a link, a directory of
// another user, or one that holds something sandmeter did not write.
//
// Several processes use a home at once: the service starts one worker for
// each connection, and root may run a command of its own beside them. Ensure
// therefore holds an exclusive lock on the store's directory from the moment
// it reads the format until the directory is marked: of two first uses at
// the same instant, one creates or upgrades the store and the other finds it
// done.
//
// # The signing key of the first release
//
// The first release of sandmeter had no keys store. It kept its signing key
// directly in the home, as "receipt.key", with the public half beside it
// (FirstKeyFile, FirstPublicKeyFile). Every record it signed verifies under
// that key and under no other. A home that still holds it is not a home
// without a key: the format rule gives its keys store to the store's owner
// as an older one, and the owner takes that key over or refuses to start,
// with a message. It never creates a second key beside the first: a key is
// not replaced without the operator having decided it.
//
// # The client
//
// The unprivileged client keeps what it fetched from the service in the
// user's own directories, following the XDG base directory convention: see
// User.
package layout

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/ids"
)

// Fixed locations and names of an installation.
const (
	// ConfigFile is the operator file. Only root can write it, and it is
	// refused unless every directory above it is root's too.
	ConfigFile = "/etc/sandmeter/config.toml"
	// DefaultHome is the home directory unless the operator file names
	// another.
	DefaultHome = "/var/lib/sandmeter"
	// SocketDir is the directory of the socket, and Socket the socket the
	// service listens on and the client dials.
	SocketDir = "/run/sandmeter"
	Socket    = SocketDir + "/sandmeter.sock"
	// Group is the group whose members may connect to the socket.
	Group = "sandmeter"

	// EnvSocket names the environment variable that makes the client dial
	// another socket path. It is read by the client only.
	EnvSocket = "SANDMETER_SOCKET"
	// EnvLog names the environment variable that sets the log level
	// ("debug", "info", "warn", "error").
	EnvLog = "SANDMETER_LOG"
)

// The default image.
const (
	// DefaultImage is the image a session gets when it names none and the
	// operator file names no other: one small image, pinned by the digest of
	// its multi-architecture index, on a branch its publisher still supports.
	// The tag in the reference is for the reader; the digest is what is
	// pulled.
	//
	// The digest was read from the registry on 2026-11-24 (Alpine 3.24.4). It
	// changes only together with DefaultImageSupportEnds, in a commit that
	// says where the new value was read.
	DefaultImage = "docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
	// DefaultImageSupportEnds is the day the publisher stops supporting the
	// branch of DefaultImage, as it announced it, in the form 2006-01-02. A
	// scheduled check fails well before that day, so that the default is
	// moved to a supported branch before it stops receiving fixes.
	DefaultImageSupportEnds = "2028-06-01"
)

// Modes of what the root side creates under the home.
const (
	// DirMode is the mode of every directory under the home, the home
	// included: root only.
	DirMode os.FileMode = 0o700
	// FileMode is the mode of every file under the home.
	FileMode os.FileMode = 0o600
)

// The ids of sandboxes on the host.
const (
	// DefaultIDBase is the host id that root of a sandbox maps to unless the
	// operator file sets another. It lies in a range that neither the
	// distributions' subordinate-id allocation nor systemd hands out.
	DefaultIDBase uint32 = 1879048192
	// IDCount is the number of ids of one sandbox: ids 0 to IDCount-1 inside
	// are ids base to base+IDCount-1 on the host.
	IDCount = 65536
	// fetchIDOffset and egressIDOffset place the two service ids just above
	// the sandbox ids: the processes that fetch images and that serve the
	// egress proxy run as base+fetchIDOffset and base+egressIDOffset, ids
	// that no sandbox maps and no account of the host has. They are not
	// exported: nobody adds an offset to a base by hand, ServiceIDs does it
	// and refuses a base from which the sum is not an id.
	fetchIDOffset  = IDCount
	egressIDOffset = IDCount + 1
	// ReservedIDs is how many host ids an installation takes from its base:
	// the sandbox ids and the two service ids.
	ReservedIDs = IDCount + 2
	// MaxID is the largest id a process can have. The value above it, the
	// last one 32 bits hold, is not an id: the kernel reads it as "leave
	// this id unchanged" where an id is set.
	MaxID uint32 = 1<<32 - 2
)

// ServiceIDs checks an id base and returns the two service ids that go with
// it: the id the image fetcher runs under and the id the egress proxy runs
// under.
//
// It is the one check of an id base, for the operator file and for every
// sandbox, and the one place where an offset is added to a base. The base
// must be at least IDCount, so that no id of a sandbox is an id the host
// gives its own accounts, root first of all; and all ReservedIDs ids from
// the base, the two service ids included, must be at most MaxID.
//
// Invariant: no process is started under an id computed by adding to a base
// in 32 bits. A base near the top would pass a check of the sandbox ids
// alone, and the sum for a service id would then be the value that means
// "leave unchanged", or wrap around to 0: the process that was to run
// without privilege would stay root, or become it.
func ServiceIDs(base uint32) (fetch, egress uint32, err error) {
	const highest = uint64(MaxID) - (ReservedIDs - 1)
	switch {
	case base < IDCount:
		return 0, 0, fmt.Errorf("id base %d: ids of a sandbox would be ids of the host's own accounts, root included, below %d", base, IDCount)
	case uint64(base) > highest:
		return 0, 0, fmt.Errorf("id base %d: the %d ids taken from a base (%d of a sandbox and the two service ids above them) do not fit under the largest id, %d; the base is %d at most",
			base, ReservedIDs, IDCount, MaxID, highest)
	}
	return base + fetchIDOffset, base + egressIDOffset, nil
}

// Home is the directory tree of the root side.
type Home struct {
	// Dir is the home directory.
	Dir string
	// StateDir is the state directory: <Dir>/state unless the operator file
	// puts it on another filesystem.
	StateDir string
}

// NewHome returns the tree rooted at dir. state is the state directory, or
// empty for the default inside dir. Both must be absolute, clean paths
// without a colon or a comma: they end up in mount options, where those two
// characters separate fields.
func NewHome(dir, state string) (Home, error) {
	if state == "" {
		state = filepath.Join(dir, "state")
	}
	for name, p := range map[string]string{"home": dir, "state": state} {
		if err := checkDir(p); err != nil {
			return Home{}, fmt.Errorf("%s directory %s: %w", name, strconv.Quote(p), err)
		}
	}
	return Home{Dir: dir, StateDir: state}, nil
}

func checkDir(p string) error {
	switch {
	case !filepath.IsAbs(p):
		return errors.New("the path must be absolute")
	case filepath.Clean(p) != p:
		return errors.New("the path must be clean: no \".\", \"..\", doubled or trailing slash")
	case strings.ContainsAny(p, ":,"):
		return errors.New("the path must not contain a colon or a comma")
	case strings.ContainsRune(p, 0):
		return errors.New("the path must not contain a NUL byte")
	case p == "/":
		return errors.New("the path must not be the root directory")
	}
	return nil
}

// Images returns the directory of the image store.
func (h Home) Images() string { return filepath.Join(h.Dir, "images") }

// State returns the state directory, which holds one directory per session.
func (h Home) State() string { return h.StateDir }

// Receipts returns the directory of the receipts of every user.
func (h Home) Receipts() string { return filepath.Join(h.Dir, "receipts") }

// Keys returns the directory of the signing key.
func (h Home) Keys() string { return filepath.Join(h.Dir, "keys") }

// Names of the two files in which the first release of sandmeter kept its
// signing key, directly in the home and outside any store.
const (
	// FirstKeyFile holds the private key: one line, the standard base64 of
	// the 32-byte Ed25519 seed, mode 0600.
	FirstKeyFile = "receipt.key"
	// FirstPublicKeyFile holds the public half: one line, the standard base64
	// of the 32-byte key. Users of the first release verify with this file.
	FirstPublicKeyFile = "receipt.key.pub"
)

// FirstKey returns where the first release kept its signing key in this
// home, and FirstPublicKey where it kept the public half.
//
// Invariant, held by the owner of the keys store: a home that holds this key
// never gets another one silently. While the keys store holds nothing and
// this file exists, the store is an older store (format 0) and Ensure hands
// it to the owner's upgrade, which does one of two things: it takes the key
// over as the key of the store, under the store's own layout and with its
// public half, leaving the two files where users of the first release look
// for them; or it refuses, and its message names this path and says what
// the operator can do. An owner that has no upgrade for the keys store is
// refused by Ensure. No code path creates a new key in such a home.
func (h Home) FirstKey() string { return filepath.Join(h.Dir, FirstKeyFile) }

// FirstPublicKey returns where the first release kept the public half of
// its signing key: see FirstKey.
func (h Home) FirstPublicKey() string { return filepath.Join(h.Dir, FirstPublicKeyFile) }

// Session returns the directory of one session. The name is the text of an
// identifier, which is a plain file name by construction.
func (h Home) Session(id ids.ID) string { return filepath.Join(h.StateDir, id.String()) }

// UserReceipts returns the directory of the receipts of one user.
func (h Home) UserReceipts(uid uint32) string {
	return filepath.Join(h.Receipts(), strconv.FormatUint(uint64(uid), 10))
}

// SessionReceipts returns the directory that holds the records of one
// session of one user.
func (h Home) SessionReceipts(uid uint32, id ids.ID) string {
	return filepath.Join(h.UserReceipts(uid), id.String())
}

// StoreDir returns the directory of a store.
func (h Home) StoreDir(s Store) string {
	switch s {
	case StoreImages:
		return h.Images()
	case StoreState:
		return h.State()
	case StoreReceipts:
		return h.Receipts()
	case StoreKeys:
		return h.Keys()
	}
	panic("layout: no store " + string(s))
}

// seqWidth is the width of a sequence number in a file name: the names of a
// session's records then sort in the order of the chain.
const seqWidth = 10

// RecordFile returns the name of the file that holds the record with the
// given sequence number and kind, inside the directory of its session:
// "0000000003-command.json".
func RecordFile(seq uint64, kind string) string {
	return fmt.Sprintf("%0*d-%s.json", seqWidth, seq, kind)
}

// IntentFile returns the name of the file that holds the intent written
// before the command with the given sequence number starts:
// "0000000003.intent".
func IntentFile(seq uint64) string {
	return fmt.Sprintf("%0*d.intent", seqWidth, seq)
}

// ParseRecordFile reads back a name made by RecordFile. ok is false for any
// other name: a caller that lists a receipt directory skips what it does not
// recognise and never builds a path from it.
func ParseRecordFile(name string) (seq uint64, kind string, ok bool) {
	rest, found := strings.CutSuffix(name, ".json")
	if !found || len(rest) < seqWidth+2 || rest[seqWidth] != '-' {
		return 0, "", false
	}
	seq, ok = parseSeq(rest[:seqWidth])
	kind = rest[seqWidth+1:]
	for i := 0; i < len(kind); i++ {
		if kind[i] < 'a' || kind[i] > 'z' {
			return 0, "", false
		}
	}
	return seq, kind, ok
}

// ParseIntentFile reads back a name made by IntentFile.
func ParseIntentFile(name string) (seq uint64, ok bool) {
	rest, found := strings.CutSuffix(name, ".intent")
	if !found {
		return 0, false
	}
	return parseSeq(rest)
}

func parseSeq(s string) (uint64, bool) {
	if len(s) != seqWidth {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil && n > 0
}

// Store names one of the versioned stores under the home.
type Store string

// The stores.
const (
	StoreImages   Store = "images"
	StoreState    Store = "state"
	StoreReceipts Store = "receipts"
	StoreKeys     Store = "keys"
)

// Stores lists the stores.
var Stores = []Store{StoreImages, StoreState, StoreReceipts, StoreKeys}

// FormatFile is the name of the file, at the top of a store, that holds its
// format version.
const FormatFile = "format"

// CurrentFormat returns the format version this build reads and writes for a
// store. Version 1 is the first that has a format file; what earlier builds
// wrote has none and counts as version 0.
//
// The owner of a store raises its number here, in the same change that
// teaches the store to migrate or discard the previous one.
func CurrentFormat(s Store) int {
	switch s {
	case StoreImages, StoreState, StoreReceipts, StoreKeys:
		return 1
	}
	panic("layout: no store " + string(s))
}

// Errors of the format rule. Each is wrapped with the directory, what was
// found and what to do.
var (
	// ErrNewerFormat: the directory was written by a newer sandmeter. It is
	// refused, and nothing in it is touched.
	ErrNewerFormat = errors.New("written by a newer sandmeter")
	// ErrOlderFormat: the directory was written by an older sandmeter and
	// nothing migrated or discarded it. It is refused, and nothing in it is
	// touched.
	ErrOlderFormat = errors.New("written by an older sandmeter")
	// ErrUnknownContent: the directory has no format file and holds
	// something that no sandmeter wrote there. It is not an older store: it
	// is not a store. It is refused, nothing in it is touched, and it is
	// never handed to an upgrade that could discard it. (The one exception
	// is the keys store of a home that holds the first release's key: see
	// Ensure.)
	ErrUnknownContent = errors.New("holds files that sandmeter did not write")
	// ErrUnsafeDir: the path is not a directory of its own (it is a symbolic
	// link, or another kind of file), or it belongs to another user. It is
	// refused, untouched.
	ErrUnsafeDir = errors.New("not a directory that belongs to sandmeter")
)

// firstLayout says, for each store, how to recognise what the first release
// of sandmeter wrote there, when stores had no format file yet: the names,
// in the syntax of path.Match, of which one at least is at the top of such a
// directory. That layout is format 0. A store that the first release did not
// keep under this name has no entry: for it, content without a format file
// is never "older".
var firstLayout = map[Store][]string{
	// refs.json and the directories of image configurations and layers.
	StoreImages: {"refs.json", "images", "layers"},
	// One file per receipt, "<session>-<n>.json".
	StoreReceipts: {"*-*.json"},
}

// firstBeside names, for a store, the file that the first release kept
// beside the directory of the store instead of inside one: it had no keys
// store, and its signing key lay directly in the home.
//
// Invariant: a store that holds nothing while that file lies beside it is
// format 0, never a store nobody wrote yet. Read as fresh, the keys store
// would be marked as current with no key in it, its owner would create one,
// and from then on records would be signed by a key that nobody chose.
var firstBeside = map[Store]string{
	StoreKeys: FirstKeyFile,
}

// formatTemp is the pattern of the temporary name under which the format
// file is written before it is renamed. Such a file exists only while its
// writer holds the lock of the store: one that is found by the next holder
// of the lock is what a crash in the middle left behind.
const formatTemp = ".format-*"

// ReadFormat returns the format version of the store in dir:
//
//   - the number in its format file;
//   - -1 when the directory does not exist or holds nothing, which is a
//     store nobody wrote yet. Two things count as nothing, because they are
//     there on a store that was never used: the lost+found directory of a
//     filesystem made for the store, and the temporary file of a write of
//     the format file that did not finish;
//   - 0 when there is no format file and the directory holds what the first
//     release of sandmeter wrote, before stores had one; and, for the keys
//     store, when there is no format file and the signing key of the first
//     release lies beside the directory, in the directory above
//     (FirstKeyFile), whether the directory exists, is empty or holds
//     files: a first upgrade that wrote something and then failed must be
//     tried again, not turned into a refusal;
//   - ErrUnknownContent when there is no format file and the directory holds
//     anything else.
//
// A format file that is not exactly one line "<store> <number>" for this
// store is an error: a build never guesses what a directory holds. ReadFormat
// changes nothing.
//
// It takes no lock, and so is for a caller that only looks: its answer can be
// that of the instant before another process marked the store. A caller that
// acts on the format calls Ensure, which reads it under the store's lock.
func ReadFormat(dir string, s Store) (int, error) {
	fd, err := openDir(dir, 0)
	if errors.Is(err, unix.ENOENT) {
		if name, ok := firstBeside[s]; ok {
			switch _, err := os.Lstat(filepath.Join(filepath.Dir(filepath.Clean(dir)), name)); {
			case err == nil:
				return 0, nil
			case !errors.Is(err, os.ErrNotExist):
				return 0, fmt.Errorf("look for %s beside the %s store %s: %w", name, s, strconv.Quote(dir), err)
			}
		}
		return -1, nil
	}
	if err != nil {
		return 0, fmt.Errorf("open the %s store %s: %w", s, strconv.Quote(dir), err)
	}
	d := &storeDir{fd: fd, path: dir}
	defer d.close()
	return d.readFormat(s)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// openDir opens a directory for reading. flags adds to the flags of the
// open, for a caller that must not follow a link.
func openDir(dir string, flags int) (int, error) {
	for {
		fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|flags, 0)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

// storeDir is the directory of a store, held open. Everything the format
// rule checks, reads and writes goes through this one descriptor, by names
// relative to it: what was checked is what is read, and what was read is
// what is narrowed and marked, whatever becomes of the path in the meantime.
type storeDir struct {
	fd int
	// path is the path the directory was opened by, for messages.
	path string
	// mode holds the permission bits the directory had when it was opened.
	mode uint32
}

func (d *storeDir) close() { unix.Close(d.fd) }

// openat opens an entry of the directory.
func (d *storeDir) openat(name string, flags int, perm uint32) (int, error) {
	for {
		fd, err := unix.Openat(d.fd, name, flags|unix.O_CLOEXEC, perm)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

// names lists the directory.
func (d *storeDir) names() ([]string, error) {
	// A descriptor of its own for the listing: reading a directory moves the
	// position of the descriptor it is read through, and this one is read
	// more than once.
	fd, err := d.openat(".", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, fmt.Errorf("list the store %s: %w", strconv.Quote(d.path), err)
	}
	f := os.NewFile(uintptr(fd), d.path)
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("list the store %s: %w", strconv.Quote(d.path), err)
	}
	return names, nil
}

// kind returns the type bits of an entry of the directory, without
// following a link, and 0 when no entry has that name any more.
func (d *storeDir) kind(name string) (uint32, error) {
	var st unix.Stat_t
	err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("stat %s in the store %s: %w", strconv.Quote(name), strconv.Quote(d.path), err)
	}
	return st.Mode & unix.S_IFMT, nil
}

// nothing reports whether an entry of the directory is one of the two things
// that are there on a store nobody used: the lost+found directory of a
// filesystem made for the store, and the temporary file of a write of the
// format file that did not finish. Only an entry of the right type counts: a
// file named lost+found, or a directory named like a temporary, is content
// like any other. An entry that went away since it was listed is nothing.
func (d *storeDir) nothing(name string) (bool, error) {
	temp, _ := path.Match(formatTemp, name)
	if name != "lost+found" && !temp {
		return false, nil
	}
	kind, err := d.kind(name)
	if err != nil {
		return false, err
	}
	return kind == 0 || (temp && kind == unix.S_IFREG) || (!temp && kind == unix.S_IFDIR), nil
}

// readFormat is ReadFormat on the open directory.
func (d *storeDir) readFormat(s Store) (int, error) {
	// O_NOFOLLOW: the file is ours to write and is never a link. A link here
	// would mean that someone else shaped the directory. O_NONBLOCK: nor is
	// it a FIFO, and opening one must not wait for a writer.
	fd, err := d.openat(FormatFile, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return d.readUnmarked(s)
	}
	if err != nil {
		return 0, fmt.Errorf("format file of %s: %w", strconv.Quote(d.path), err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, fmt.Errorf("format file of %s: %w", strconv.Quote(d.path), err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0, fmt.Errorf("format file of %s: it is not a regular file", strconv.Quote(d.path))
	}
	buf := make([]byte, 64)
	n := 0
	for n < len(buf) {
		m, err := unix.Read(fd, buf[n:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("format file of %s: %w", strconv.Quote(d.path), err)
		}
		if m == 0 {
			break
		}
		n += m
	}
	line := string(buf[:n])
	name, num, ok := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
	v, perr := strconv.Atoi(num)
	if !ok || name != string(s) || perr != nil || v < 1 || strconv.Itoa(v) != num || !strings.HasSuffix(line, "\n") {
		return 0, fmt.Errorf("format file of %s: want one line %q with a version, found %q", strconv.Quote(d.path), string(s)+" <n>", line)
	}
	return v, nil
}

// readUnmarked answers for a directory without a format file.
func (d *storeDir) readUnmarked(s Store) (int, error) {
	names, err := d.names()
	if err != nil {
		return 0, err
	}
	content, first := 0, false
	for _, name := range names {
		nothing, err := d.nothing(name)
		if err != nil {
			return 0, err
		}
		if nothing {
			continue
		}
		content++
		for _, pattern := range firstLayout[s] {
			if ok, _ := path.Match(pattern, name); ok {
				first = true
			}
		}
	}
	if first {
		return 0, nil
	}
	// The file the first release kept beside the store decides, whatever the
	// store holds: an owner's upgrade that wrote into the directory and then
	// failed (a full disk, a crash before the mark) leaves content and no
	// format file, and that directory is still the older store its owner is
	// to be handed again, not a foreign one.
	beside, err := d.firstBeside(s)
	if err != nil {
		return 0, err
	}
	switch {
	case beside:
		return 0, nil
	case content == 0:
		return -1, nil
	}
	return 0, fmt.Errorf("%s has no format file and %w (%s): it is not taken for the %s store. Move the directory away, or give sandmeter an empty one",
		strconv.Quote(d.path), ErrUnknownContent, plural(content, "entry", "entries"), s)
}

// firstBeside reports whether the file the first release kept beside this
// store, if it kept one, is there: in the directory above, whatever kind of
// file it is. What to make of it is the owner's business.
func (d *storeDir) firstBeside(s Store) (bool, error) {
	name, ok := firstBeside[s]
	if !ok {
		return false, nil
	}
	var st unix.Stat_t
	err := unix.Fstatat(d.fd, "../"+name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look for %s beside the %s store %s: %w", name, s, strconv.Quote(d.path), err)
	}
	return true, nil
}

// mark writes the format file of the current format. The file is written
// under a temporary name, synced and renamed, so that a crash leaves either
// the old file or the new one.
//
// The caller holds the lock of the store. There is no exported way to write
// a format file: Ensure is the only writer, so that every write, and every
// removal of a temporary file, happens under that lock.
func (d *storeDir) mark(s Store) error {
	fail := func(err error) error {
		return fmt.Errorf("write the format file of the %s store %s: %w", s, strconv.Quote(d.path), err)
	}
	var (
		tmp string
		fd  int
		err error
	)
	for attempt := 0; ; attempt++ {
		tmp = strings.TrimSuffix(formatTemp, "*") + strconv.FormatUint(rand.Uint64(), 36)
		fd, err = d.openat(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, uint32(FileMode))
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EEXIST) || attempt == 100 {
			return fail(err)
		}
	}
	f := os.NewFile(uintptr(fd), filepath.Join(d.path, tmp))
	written := false
	defer func() {
		if !written {
			_ = unix.Unlinkat(d.fd, tmp, 0)
		}
	}()
	if _, err := fmt.Fprintf(f, "%s %d\n", s, CurrentFormat(s)); err != nil {
		_ = f.Close()
		return fail(err)
	}
	// The mode the file was created with went through the umask.
	if err := f.Chmod(FileMode); err != nil {
		_ = f.Close()
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fail(err)
	}
	if err := f.Close(); err != nil {
		return fail(err)
	}
	if err := unix.Renameat(d.fd, tmp, d.fd, FormatFile); err != nil {
		return fail(err)
	}
	written = true
	if err := unix.Fsync(d.fd); err != nil {
		return fail(err)
	}
	return nil
}

// narrow closes the directory to everybody but its owner, when it is not.
func (d *storeDir) narrow() error {
	if d.mode&0o077 == 0 {
		return nil
	}
	if err := unix.Fchmod(d.fd, uint32(DirMode)); err != nil {
		return fmt.Errorf("close the store %s, which has mode %04o, to other users: %w", strconv.Quote(d.path), d.mode, err)
	}
	d.mode = uint32(DirMode)
	return nil
}

// Ensure applies the format rule to the store in dir and returns nil only
// when dir is a directory of sandmeter's own, closed to everybody else, that
// holds the current format.
//
// First the directory itself. One that does not exist is created with mode
// DirMode. One that exists must be a real directory, not a symbolic link,
// and belong to the user sandmeter runs as: anything else is ErrUnsafeDir
// and nothing is touched. The directories above it are not Ensure's: the
// host probe checks them.
//
// Then its content, read through the descriptor those checks were made on:
//
//   - Nothing in it: it is marked.
//   - The current format: nothing to do. (In both cases, a temporary file
//     that an unfinished write of the format file left behind is removed.)
//   - A newer format: ErrNewerFormat. Nothing in the directory is touched;
//     the message says to upgrade sandmeter or to move the directory away.
//   - An older format, version 0 included: upgrade is called with the
//     version found. It is the store's owner speaking: it migrates the
//     directory in place, or discards what the directory holds, and in both
//     cases logs a message that says which and why. When it returns nil the
//     directory is marked as current. When upgrade is nil, or returns an
//     error, nothing is marked and the error is ErrOlderFormat or the
//     owner's own.
//   - No format file and content that is not a store's: ErrUnknownContent.
//     upgrade is not called: an owner must never be handed, as its own old
//     store, a directory it did not write.
//
// Whether old content may be discarded is the owner's decision and differs
// by store: images can be pulled again, receipts and keys are never
// discarded.
//
// The keys store has one older format that is not in its directory: a home
// in which the first release left its signing key (see FirstKey). While that
// key is there and the keys store has no format file, whatever else it
// holds, the store is format 0 and upgrade is called with 0, for the owner to
// take the key over or to refuse. Marked as a fresh store instead, it would
// get a new key, and the key that signed every record so far would have been
// replaced without a word.
//
// For that reason upgrade must be idempotent, and able to start from a
// directory that holds what an earlier attempt of its own left before it
// failed: it is called again with the same version until it returns nil and
// the store is marked, and it never discards anything it did not write.
//
// Last its mode, and only once the content made the directory sandmeter's:
// it holds nothing, the current format, or an older one that upgrade is
// about to be called for. If the mode then gives anything to the group or to
// others, it is narrowed to DirMode on the same descriptor, before upgrade
// runs and before anything is written: a store kept from a release that
// created it wider, or an empty directory an operator made for it, is closed
// before it is used and not merely reported.
//
// A directory that is refused is left exactly as it was, mode included, and
// one that does not exist is not created: ErrUnsafeDir, ErrUnknownContent,
// ErrNewerFormat, ErrOlderFormat without an upgrade, and a format file that
// cannot be read change nothing. The path of
// a store is the operator's choice, and one that names by mistake a
// directory other users share must not close it to them on the way to
// refusing it.
//
// # The lock
//
// Everything after the checks of the directory itself happens under an
// exclusive lock on that directory (flock), which Ensure takes before it
// reads the format and holds until it returns: reading the format, calling
// upgrade, removing a leftover temporary file and writing the format file.
// Two processes that use a home for the first time at the same instant
// therefore do not undo each other's work: the second waits, then finds the
// store marked and has nothing to do. In particular upgrade runs at most
// once for one old store, however many processes found it old.
//
// upgrade runs under that lock. It must not call Ensure for the same store,
// which would wait for itself for ever, and it should be quick or say in the
// log what it is doing: every other process that needs the store waits for
// it. A lock the owner of a store needs for the store's content is another
// lock, on a file inside the store.
//
// Ensure waits for the lock as long as it takes. EnsureContext gives up when
// its context is done.
func Ensure(dir string, s Store, upgrade func(found int) error) error {
	return EnsureContext(context.Background(), dir, s, upgrade)
}

// EnsureContext is Ensure with a bound on the wait for the lock of the
// store: when ctx is done before the lock could be taken, it returns an
// error that wraps the cause of ctx and says that another process holds the
// store, and nothing in the store was read or changed. Once the lock is
// taken ctx is no longer consulted: a store is never left half marked
// because a caller went away.
func EnsureContext(ctx context.Context, dir string, s Store, upgrade func(found int) error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("the %s store %s was not opened: %w", s, strconv.Quote(dir), context.Cause(ctx))
	}
	// openStore creates a directory that does not exist, and a refusal must
	// not leave one behind: a keys store that its owner gave no upgrade for,
	// in a home that holds the first release's key, is refused before that.
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) && upgrade == nil {
		if name, ok := firstBeside[s]; ok {
			switch _, err := os.Lstat(filepath.Join(filepath.Dir(filepath.Clean(dir)), name)); {
			case err == nil:
				return refuseFirstBeside(dir, s)
			case !errors.Is(err, os.ErrNotExist):
				return fmt.Errorf("look for %s beside the %s store %s: %w", name, s, strconv.Quote(dir), err)
			}
		}
	}
	d, err := openStore(dir)
	if err != nil {
		return err
	}
	// Closing the descriptor releases the lock, on every way out.
	defer d.close()
	if err := d.lock(ctx, s); err != nil {
		return err
	}
	// Invariant: from here to the return, this process is the only one that
	// reads the format of this store in order to act on it, and the only one
	// that creates, renames or removes a file whose name begins with
	// ".format". What is read below is therefore still true when it is acted
	// upon.
	found, err := d.readFormat(s)
	if err != nil {
		return err
	}
	current := CurrentFormat(s)
	older := found != -1 && found < current
	switch {
	case found > current:
		return fmt.Errorf("%s holds format %d of the %s store and this sandmeter reads up to %d: %w; upgrade sandmeter, or move the directory away to start from an empty one",
			strconv.Quote(dir), found, s, current, ErrNewerFormat)
	case older && upgrade == nil:
		if _, beside := firstBeside[s]; beside && found == 0 {
			return refuseFirstBeside(dir, s)
		}
		return fmt.Errorf("%s holds format %d of the %s store and this sandmeter reads only %d: %w; move the directory away to start from an empty one",
			strconv.Quote(dir), found, s, current, ErrOlderFormat)
	}
	// Invariant: the mode of a directory changes only here, after its content
	// made it sandmeter's: it holds nothing, the format this build reads, or
	// an older one whose owner is about to upgrade it. Every refusal is above
	// this line, and leaves the directory as it was found.
	if err := d.narrow(); err != nil {
		return err
	}
	if older {
		if err := upgrade(found); err != nil {
			return fmt.Errorf("%s holds format %d of the %s store, older than %d: %w", strconv.Quote(dir), found, s, current, err)
		}
	}
	if err := d.removeStaleTemps(); err != nil {
		return err
	}
	if found == current {
		return nil
	}
	return d.mark(s)
}

// refuseFirstBeside is the refusal of a store that is format 0 only because
// the first release's file lies beside it, when its owner gave no upgrade.
func refuseFirstBeside(dir string, s Store) error {
	old := filepath.Join(filepath.Dir(filepath.Clean(dir)), firstBeside[s])
	return fmt.Errorf("the keys store %s has no format file and the home holds the signing key of the first sandmeter release, %s (%w): nothing took that key over, and no second key is created beside it. "+
		"Move the file away only if a new key is what you want: the records signed so far then verify under its public half alone",
		strconv.Quote(dir), strconv.Quote(old), ErrOlderFormat)
}

// openStore opens the directory of a store for the format rule, creating it
// when it does not exist. It changes nothing of a directory that exists.
//
// Invariant: a store is a real directory, owned by the user sandmeter runs
// as. The checks are made on a descriptor opened without following a link,
// and everything that follows goes through that descriptor.
func openStore(dir string) (*storeDir, error) {
	fd, err := openDir(dir, unix.O_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		if err := os.MkdirAll(dir, DirMode); err != nil {
			return nil, err
		}
		fd, err = openDir(dir, unix.O_NOFOLLOW)
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return nil, fmt.Errorf("%s is a symbolic link or is not a directory: %w; a store is a directory of its own. Remove it, or give sandmeter another path",
			strconv.Quote(dir), ErrUnsafeDir)
	}
	if err != nil {
		return nil, fmt.Errorf("open the store %s: %w", strconv.Quote(dir), err)
	}
	d := &storeDir{fd: fd, path: dir}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		d.close()
		return nil, fmt.Errorf("stat the store %s: %w", strconv.Quote(dir), err)
	}
	if euid := uint32(os.Geteuid()); st.Uid != euid {
		d.close()
		return nil, fmt.Errorf("%s belongs to uid %d and sandmeter runs as uid %d: %w; give it to that user with chown, or give sandmeter another path",
			strconv.Quote(dir), st.Uid, euid, ErrUnsafeDir)
	}
	d.mode = st.Mode & 0o7777
	return d, nil
}

// lockWaitMax is the longest pause between two attempts to take the lock of
// a store when the wait can be cancelled.
const lockWaitMax = 50 * time.Millisecond

// lock takes the exclusive lock of the store. The lock belongs to the
// descriptor of the directory: it is released when the descriptor is
// closed, and by the kernel when the process dies, so that a crash never
// leaves a store locked.
//
// With a context that cannot be cancelled the wait is the kernel's own. With
// one that can, the lock is tried again and again, at short intervals, so
// that the wait ends when the context does: a blocked flock cannot be
// interrupted from another goroutine.
func (d *storeDir) lock(ctx context.Context, s Store) error {
	failed := func(err error) error {
		return fmt.Errorf("lock the %s store %s: %w; a store needs a filesystem on which a directory can be locked (flock)", s, strconv.Quote(d.path), err)
	}
	if ctx.Done() == nil {
		for {
			switch err := unix.Flock(d.fd, unix.LOCK_EX); err {
			case nil:
				return nil
			case unix.EINTR:
			default:
				return failed(err)
			}
		}
	}
	wait := time.Millisecond
	for {
		switch err := unix.Flock(d.fd, unix.LOCK_EX|unix.LOCK_NB); err {
		case nil:
			return nil
		case unix.EWOULDBLOCK, unix.EINTR:
		default:
			return failed(err)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("the %s store %s is locked by another sandmeter process, which is creating or upgrading it, and the wait for it ended: %w",
				s, strconv.Quote(d.path), context.Cause(ctx))
		case <-timer.C:
		}
		if wait *= 2; wait > lockWaitMax {
			wait = lockWaitMax
		}
	}
}

// removeStaleTemps removes what a write of the format file that did not
// finish left in the directory: regular files under its temporary name, and
// nothing else. The caller holds the lock of the store, so no such file
// belongs to a write that is still going on.
func (d *storeDir) removeStaleTemps() error {
	names, err := d.names()
	if err != nil {
		return err
	}
	for _, name := range names {
		if stale, _ := path.Match(formatTemp, name); !stale {
			continue
		}
		kind, err := d.kind(name)
		if err != nil {
			return err
		}
		if kind != unix.S_IFREG {
			continue
		}
		if err := unix.Unlinkat(d.fd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("remove the leftover %s from the store %s: %w", strconv.Quote(name), strconv.Quote(d.path), err)
		}
	}
	return nil
}

// User is the set of directories of the unprivileged client, in the user's
// own home. The client creates them with mode 0700 and refuses to use one
// that someone else owns or can write.
type User struct {
	// Spool holds the change sets fetched from the service, one directory
	// per session, until they are applied or discarded.
	Spool string
	// Receipts holds the client's copies of the records it fetched, one
	// directory per session.
	Receipts string
	// KnownKeys holds the public keys of the services this user has pinned.
	KnownKeys string
}

// UserDirs returns the client's directories from the environment, following
// the XDG base directory convention: state under $XDG_STATE_HOME, or
// $HOME/.local/state; the pinned keys under $XDG_CONFIG_HOME, or
// $HOME/.config. A variable that is not an absolute path is ignored, as the
// convention says. getenv is os.Getenv outside tests.
func UserDirs(getenv func(string) string) (User, error) {
	home := getenv("HOME")
	base := func(xdg string, fallback ...string) (string, error) {
		if v := getenv(xdg); filepath.IsAbs(v) {
			return filepath.Join(filepath.Clean(v), "sandmeter"), nil
		}
		if !filepath.IsAbs(home) {
			return "", fmt.Errorf("cannot place sandmeter's files: neither %s nor HOME is an absolute path", xdg)
		}
		return filepath.Join(append(append([]string{home}, fallback...), "sandmeter")...), nil
	}
	state, err := base("XDG_STATE_HOME", ".local", "state")
	if err != nil {
		return User{}, err
	}
	config, err := base("XDG_CONFIG_HOME", ".config")
	if err != nil {
		return User{}, err
	}
	return User{
		Spool:     filepath.Join(state, "spool"),
		Receipts:  filepath.Join(state, "receipts"),
		KnownKeys: filepath.Join(config, "known-keys"),
	}, nil
}
