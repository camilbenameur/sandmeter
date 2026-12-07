// Package image pulls OCI and Docker images and unpacks their layers into
// directories that can be used as overlayfs lower dirs.
//
// # Who touches what
//
// Pulling an image means talking to a registry and decompressing what it
// answers: the bytes of a stranger. None of that happens in the process that
// owns the store. Store.Pull starts the fetcher (FetchMain, in fetch.go,
// the only file of the package that links the registry client) as a process
// of its own, under an id that owns nothing, and reads what it says as
// frames on a pipe. The fetcher decides nothing: the process that pulled
// checks the manifest and the configuration against the digest it asked for,
// checks every layer against the diff id the configuration lists, unpacks
// each layer with package untar and installs it only when all of that
// holds.
//
// # What the isolation of the fetcher holds, and what it does not
//
// The separation above is complete when the process that pulls is root and
// has an id base: the fetcher then runs under an id that owns nothing,
// cannot open the store (its directories are closed to every id but the
// owner's), has no file it may write, and can be bounded by a cgroup and a
// syscall filter. When the process that pulls is an ordinary user, there is
// no id to give: the fetcher runs under the caller's own id, and the store
// is that id's own directory. A compromised registry client can then do to
// the store, and to the rest of the caller's files, what the caller can do:
// remove, rename or change the mode of what it owns (its limit on the size of
// files only stops it from writing to a regular file). That case is for a
// user who pulls what they chose to trust; a service that pulls for others
// is root with an id base, FetchFilter and FetchCgroup. Pull sets
// Image.FetchUnfiltered when no filter was installed, and a caller that
// reports on a pull should say so.
//
// What the fetcher may connect to is bounded too, but not by this package
// alone. It speaks only TLS, and only to the registry that was asked for or
// to a host that answers from a public address: a redirect or a token realm
// that names an address of this machine or of a private network is refused
// where the connection is made. A registry on a private network is
// reachable, and a token service or a blob store of that registry on another
// private host is not. The network policy of the engine (and a filter that
// forbids what the fetcher has no use for) is the layer that covers the
// rest; this package does not, for example, stop the registry's own host
// from resolving to an internal address, which is the operator's choice
// when the registry was allowed.
//
// Who may ask for which image is not decided here: Access holds the rules,
// built from the operator file, and the callers consult it before they call
// Pull or Load.
//
// # The store
//
// The store is one directory, closed to everybody but its owner:
//
//	format                              the format file of package layout
//	refs.json                           canonical reference -> manifest digest
//	refs.lock, store.lock               locks of the file above and of the sweep
//	images/<manifest digest>.json       what an image is: digests, platform, configuration
//	layers/<id base>/sha256/<diff id>   one extracted layer, an overlayfs lower dir
//	layers/<id base>/sha256/<diff id>.complete   its marker, written last
//	layers/<id base>/sha256/<diff id>.lock       held while the layer is extracted
//	layers/<id base>/.tmp-<diff id>-*   a layer being extracted, while its lock above is held
//
// A layer is keyed by the id base it was extracted with, because that is
// what its files are owned by: a layer cannot be told from the same layer
// under another base without reading every inode, and one that a running
// sandbox has mounted must never change under it. A store used with a new
// base simply pulls once more.
//
// A test of another package that needs an image in a store, without a
// registry, writes these by hand (TestAStoreLaidOutByHandLoads is the
// working recipe): "images 1" in the format file; the layer directory and
// next to it its marker, {"format":1,"id_base":0,"id_range":65536,
// "overlay_whiteouts":true}; the image file, {"digest":"sha256:<manifest>",
// "diff_ids":["sha256:<layer>"],"platform":"linux/<arch>","config":{...}};
// and refs.json, {"<canonical reference>":"sha256:<manifest>"}.
package image

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/untar"
)

// Store keeps pulled images on disk.
//
// Every field but Root and IDShift is optional: its zero value is the
// documented default.
type Store struct {
	// Root is the store directory, such as /var/lib/sandmeter/images. A
	// relative path is made absolute when the store is first used.
	Root string
	// IDShift is the host id that sandbox id 0 maps to, the id base. Files in
	// layers are owned by id+IDShift and the fetcher runs as
	// IDShift+layout.FetchIDOffset. Zero means no shift, which is for a
	// process that is not root: a root process with no id base does not pull.
	IDShift uint32

	// Limits bound what one pull may cost. Zero fields take the defaults.
	Limits Limits
	// FetchFilter is the BPF program of the syscall filter the fetcher
	// installs on itself, in the kernel's layout (the bytes of an array of
	// struct sock_filter). The engine and the image command of the service
	// set it to the program of the default profile. Empty, the fetcher
	// runs unfiltered, and the Image that Pull returns says so. The
	// isolation of the fetcher from the store holds only for a root parent
	// with an id base: an unprivileged parent starts it under its own id,
	// which owns the store (see the package comment).
	FetchFilter []byte
	// FetchCgroup is, when it is set, a descriptor of the cgroup directory
	// the fetcher is started in, so that its memory and tasks are bounded.
	// The limits the fetcher puts on itself (no new privileges, no core
	// file, no file to write, few descriptors, a data size) do not bound
	// the memory of its decompressors or the processes it could start: a
	// root service that pulls images sets FetchCgroup, with the limits of a
	// leaf cgroup, and FetchFilter, as well as an id base.
	FetchCgroup *os.File
	// FetchUID and FetchGID are the ids the fetcher runs under when the
	// process that pulls is root. Zero means IDShift plus
	// layout.FetchIDOffset, for both.
	FetchUID, FetchGID uint32
	// Spawner starts the fetcher. Nil means ExecSpawner.
	Spawner Spawner
	// HeaderTimeout and IdleTimeout are the time a registry has to send the
	// headers of a response and the time any body may stay silent. Zero
	// means 30 and 60 seconds.
	HeaderTimeout, IdleTimeout time.Duration
	// Timeout is the time one Pull may take from start to end. Zero means
	// DefaultTimeout, an hour; a negative value means none beyond the
	// context's own. The idle timeouts end a registry that goes silent, but
	// one that sends a byte every few seconds satisfies them for as long as
	// it likes, and a pull holds the lock of the layer it extracts.
	Timeout time.Duration
	// TempMaxAge is the age at which a leftover temporary tree is swept.
	// Zero means one hour.
	TempMaxAge time.Duration
	// Insecure lets a pull speak to a registry without TLS. It exists for
	// tests against a registry on the loopback and is never set in a
	// product build.
	Insecure bool

	// The four below are for the tests of this package: a fetcher that does
	// not greet is given this long, the free space is looked at every so
	// many bytes and inodes of an extraction, and statfs is how it is looked
	// at. Zero and nil mean 15 seconds, 64 MiB, 1024 inodes and
	// unix.Statfs.
	helloTimeout time.Duration
	floorEvery   int64
	inodeEvery   int
	statfs       func(path string, st *unix.Statfs_t) error

	mu   sync.Mutex
	root string
}

// Limits bound what a pull may cost. The zero value of each field means its
// default.
type Limits struct {
	// MaxLayers is the number of layers of an image: 127, the most that an
	// overlay of the kernel is asked for.
	MaxLayers int
	// MaxLayerBytes is the file content of one layer: 8 GiB.
	MaxLayerBytes int64
	// MaxImageBytes is the file content that one pull writes: 16 GiB.
	MaxImageBytes int64
	// MaxEntries is the number of entries of one layer: 1,000,000.
	MaxEntries int
	// MaxDepth is the depth of a path in a layer: 256. It also bounds the
	// descriptors that removing such a tree needs.
	MaxDepth int
	// MinFreeBytes and MinFreeInodes are what must remain free on the
	// filesystem of the store after the layers to download are counted at
	// the size their manifest gives: 1 GiB and 50,000 inodes.
	MinFreeBytes  int64
	MinFreeInodes int64
}

func (l Limits) withDefaults() Limits {
	if l.MaxLayers <= 0 {
		l.MaxLayers = 127
	}
	if l.MaxLayerBytes <= 0 {
		l.MaxLayerBytes = 8 << 30
	}
	if l.MaxImageBytes <= 0 {
		l.MaxImageBytes = 16 << 30
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = untar.DefaultMaxEntries
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = untar.DefaultMaxDepth
	}
	if l.MinFreeBytes <= 0 {
		l.MinFreeBytes = 1 << 30
	}
	if l.MinFreeInodes <= 0 {
		l.MinFreeInodes = 50_000
	}
	return l
}

// Image is a pulled image.
type Image struct {
	// Ref is the reference that was asked for, in its canonical form (see
	// Reference.String). Two tags of one image are two Images with their
	// own Ref and the same Digest.
	Ref string `json:"ref"`
	// Digest is the digest of the manifest of the image for this platform:
	// the content that runs. When the reference named a multi-platform
	// index, IndexDigest is the digest of the index.
	Digest      string `json:"digest"`
	IndexDigest string `json:"index_digest,omitempty"`
	// DiffIDs are the diff ids of the layers, bottom first, as the
	// configuration lists them: the digest of each uncompressed layer. A
	// diff id that occurs twice is listed twice.
	DiffIDs  []string `json:"diff_ids"`
	Platform string   `json:"platform"`
	// Layers are absolute directories, bottom layer first, each once: a
	// layer that the image stacks twice appears where its topmost
	// occurrence is.
	Layers []string `json:"layers"`
	Config Config   `json:"config"`
	// IDBase is the id base the layers were extracted for.
	IDBase uint32 `json:"id_base"`

	// FetchUnfiltered is set by Pull when the fetcher ran without a syscall
	// filter, which is the case when Store.FetchFilter is empty.
	FetchUnfiltered bool `json:"fetch_unfiltered,omitempty"`
	// Extracted describes the layers this Pull extracted: none for a layer
	// the store already had, and none from Load.
	Extracted []LayerStats `json:"extracted,omitempty"`
}

// Config is the part of the image config a sandbox needs to start a process.
type Config struct {
	Env        []string `json:"env,omitempty"`
	Entrypoint []string `json:"entrypoint,omitempty"`
	Cmd        []string `json:"cmd,omitempty"`
	WorkingDir string   `json:"working_dir,omitempty"`
	User       string   `json:"user,omitempty"`
}

// LayerStats says what the extraction of one layer did.
type LayerStats struct {
	// DiffID is the layer.
	DiffID string `json:"diff_id"`
	// Entries and Bytes are the entries and the file content written.
	Entries int   `json:"entries"`
	Bytes   int64 `json:"bytes"`
	// Squashed counts the entries whose owner was outside the id range of
	// the sandbox and became the nobody of the range.
	Squashed int `json:"squashed,omitempty"`
	// Sparse counts the entries stored as sparse files, extracted in full.
	Sparse int `json:"sparse,omitempty"`
	// Xattrs counts the extended attributes the layer carried, none of
	// which is applied.
	Xattrs int `json:"xattrs,omitempty"`
	// Skipped counts the entries that were not extracted, by reason.
	Skipped map[string]int `json:"skipped,omitempty"`
}

// ErrPullAgain is the error of Load for an image the store knows and cannot
// use as it stands: a layer is missing, or was extracted for another id
// base, or in another way. The image is not damaged for good: pulling it
// again makes it usable.
var ErrPullAgain = errors.New("the image has to be pulled again")

// markerFormat is the version of the layer marker.
const markerFormat = 1

// layerMarker is the content of a ".complete" file. It records how the layer
// was built so a later run can tell whether the cached copy is usable.
type layerMarker struct {
	Format  int    `json:"format"`
	IDBase  uint32 `json:"id_base"`
	IDRange uint32 `json:"id_range"`
	// Overlay is true for a layer with real overlayfs whiteouts, which only
	// root can make; false for one that records them.
	Overlay       bool           `json:"overlay_whiteouts"`
	Entries       int            `json:"entries"`
	Bytes         int64          `json:"bytes"`
	Squashed      int            `json:"squashed,omitempty"`
	Skipped       map[string]int `json:"skipped,omitempty"`
	WhiteoutPaths []string       `json:"whiteouts,omitempty"`
	OpaquePaths   []string       `json:"opaques,omitempty"`
}

// imageFile is what the store keeps of an image under its manifest digest.
// It holds no reference, and no directory: those depend on who asked and on
// the id base, and the same image is asked for under many.
type imageFile struct {
	Digest      string   `json:"digest"`
	IndexDigest string   `json:"index_digest,omitempty"`
	DiffIDs     []string `json:"diff_ids"`
	Platform    string   `json:"platform"`
	Config      Config   `json:"config"`
}

// open makes the store ready and returns its absolute root. It runs at the
// start of every operation and does its work once.
//
// Invariant: the root is a directory of the user the process runs as, that
// nobody else can enter, and its format is the one this build reads. A path
// that is not that is an error with its fix; a mode that is too wide is
// narrowed (layout.Ensure).
func (s *Store) open() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root != "" {
		return s.root, nil
	}
	if s.Root == "" {
		return "", errors.New("the image store has no directory: set Store.Root")
	}
	abs, err := filepath.Abs(s.Root)
	if err != nil {
		return "", fmt.Errorf("make the store path absolute: %w", err)
	}
	// Invariant: one process at a time makes the store ready. Two processes
	// that open a store that is still empty would meet in the writing of the
	// format file (one removes the other's temporary file as a leftover), and
	// two that find the first release's layout would both discard it. The
	// lock is on the store directory itself, so it needs no file of its own
	// and the kernel releases it if the process dies.
	unlock, err := lockDirectory(abs)
	if err != nil {
		return "", fmt.Errorf("image store: %w", err)
	}
	defer unlock()
	if err := layout.Ensure(abs, layout.StoreImages, discardFirstRelease(abs)); err != nil {
		return "", fmt.Errorf("image store: %w", err)
	}
	for _, d := range []string{"images", "layers"} {
		if err := mkdirPrivate(filepath.Join(abs, d)); err != nil {
			return "", err
		}
	}
	s.root = abs
	return abs, nil
}

// lockDirectory takes an exclusive flock on the directory dir, creating it
// closed to everybody but its owner when it is not there, and returns the
// function that releases it.
//
// A path that cannot be opened as a directory without following a link is
// not locked: layout.Ensure, which runs next, says what is wrong with it,
// in words that name the fix.
func lockDirectory(dir string) (func(), error) {
	if err := os.MkdirAll(dir, layout.DirMode); err != nil {
		if _, lerr := os.Lstat(dir); lerr != nil {
			return nil, fmt.Errorf("create %s: %w", dir, err)
		}
		// Something is there that is not a directory: Ensure says so.
		return func() {}, nil
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return func() {}, nil
	}
	for {
		err = unix.Flock(fd, unix.LOCK_EX)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("lock %s: %w", dir, err)
	}
	return func() { unix.Close(fd) }, nil
}

// discardFirstRelease is the store's answer to a directory the first
// release wrote: its layers sit in a layout that does not say which id base
// they belong to, so nothing in it can be trusted to be usable, and images
// can be pulled again. It removes what that release wrote, and nothing else.
func discardFirstRelease(root string) func(found int) error {
	return func(found int) error {
		slog.Warn("image store of an earlier layout discarded; images will be pulled again",
			"dir", root, "format", found)
		for _, name := range []string{"refs.json", "images", "layers", "refs.json.lock"} {
			if err := removeTree(filepath.Join(root, name)); err != nil {
				return fmt.Errorf("discard %s of the earlier layout: %w", name, err)
			}
		}
		return nil
	}
}

// mkdirPrivate creates dir with mode 0700, whatever the umask, if it is not
// there, and returns an error if it is there and is not a directory.
func mkdirPrivate(dir string) error {
	err := os.Mkdir(dir, 0o700)
	switch {
	case err == nil:
		// The umask only ever removes bits; this puts back what it took.
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("set the mode of %s: %w", dir, err)
		}
	case errors.Is(err, fs.ErrExist):
		fi, serr := os.Lstat(dir)
		if serr != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not a directory; remove it, or give sandmeter another store", dir)
		}
	default:
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return nil
}

// baseDir is the directory of the layers of one id base.
func (s *Store) baseDir(root string) string {
	return filepath.Join(root, "layers", strconv.FormatUint(uint64(s.IDShift), 10))
}

// layerDir is where the layer with the diff id hex is, for this id base.
func (s *Store) layerDir(root, hex string) string {
	return filepath.Join(s.baseDir(root), "sha256", hex)
}

// Load returns a previously pulled image without touching the network. ref
// is a reference the store was asked to pull, or a digest reference such as
// "name@sha256:..." whose repository the store holds under another tag or
// digest and whose digest is that image's manifest, or the index it came
// from. A digest that the store holds only under another repository is not
// found.
//
// An image that is known and cannot be used as it stands (a layer is gone,
// or was extracted for another id base) is ErrPullAgain. One the store does
// not know is fs.ErrNotExist.
func (s *Store) Load(ref string) (Image, error) {
	r, err := ParseReference(ref)
	if err != nil {
		return Image{}, err
	}
	root, err := s.open()
	if err != nil {
		return Image{}, err
	}
	refs, err := s.readRefs(context.Background(), root)
	if err != nil {
		return Image{}, err
	}
	digest, ok := refs[r.Key()]
	if !ok {
		if r.Digest != "" {
			digest, ok = s.knownUnderName(root, refs, r)
		}
		if !ok {
			return Image{}, fmt.Errorf("image %s is not in the store: %w", r, fs.ErrNotExist)
		}
	}
	hex, err := digestHex(digest)
	if err != nil {
		return Image{}, fmt.Errorf("the store holds a bad digest for %s: %w", r, err)
	}
	f, err := s.readImageFile(root, hex)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Image{}, fmt.Errorf("image %s is not in the store: %w", r, fs.ErrNotExist)
		}
		return Image{}, fmt.Errorf("read the image %s: %w", r, err)
	}
	img := Image{
		Ref:         r.String(),
		Digest:      f.Digest,
		IndexDigest: f.IndexDigest,
		DiffIDs:     f.DiffIDs,
		Platform:    f.Platform,
		Config:      f.Config,
		IDBase:      s.IDShift,
	}
	dirs, err := s.layerDirs(root, f.DiffIDs)
	if err != nil {
		return Image{}, err
	}
	for i, dir := range dirs {
		if !s.reusable(dir) {
			return Image{}, s.pullAgain(root, r, f.DiffIDs[i])
		}
	}
	img.Layers = topmost(dirs)
	return img, nil
}

// knownUnderName resolves a reference that names a digest the store has no
// reference for, such as "name@sha256:..." after "name:tag" was pulled. It
// returns the digest of the manifest, and only when some reference of the
// store has the same repository and leads to that digest: the manifest
// itself, or the index that listed it.
//
// Invariant: a digest is never looked up on its own. The rules of who may
// use an image (Access) are written over names, so an image that was pulled
// under one name must not be reachable under another by anybody who knows
// its digest: the digest of a public image is no secret, and the one that
// comes back would carry a name the run did not use.
func (s *Store) knownUnderName(root string, refs map[string]string, r Reference) (string, bool) {
	for key, d := range refs {
		kr, err := ParseReference(key)
		if err != nil || kr.Name() != r.Name() {
			continue
		}
		if d == r.Digest {
			return d, true
		}
		hex, err := digestHex(d)
		if err != nil {
			continue
		}
		if f, err := s.readImageFile(root, hex); err == nil && f.IndexDigest == r.Digest {
			return d, true
		}
	}
	return "", false
}

// pullAgain explains why an image of the store needs to be pulled again.
func (s *Store) pullAgain(root string, r Reference, diff string) error {
	hex := strings.TrimPrefix(diff, "sha256:")
	var other []string
	if bases, err := os.ReadDir(filepath.Join(root, "layers")); err == nil {
		for _, b := range bases {
			if b.Name() == strconv.FormatUint(uint64(s.IDShift), 10) {
				continue
			}
			if _, err := os.Stat(filepath.Join(root, "layers", b.Name(), "sha256", hex+".complete")); err == nil {
				other = append(other, b.Name())
			}
		}
	}
	if len(other) > 0 {
		sort.Strings(other)
		return fmt.Errorf("%w: image %s was extracted for the id base %s and this store is used with %d; pull it again to extract it for that base",
			ErrPullAgain, r, strings.Join(other, ", "), s.IDShift)
	}
	return fmt.Errorf("%w: layer %s of image %s is missing or incomplete; pull it again", ErrPullAgain, diff, r)
}

// layerDirs maps diff ids to the directories of their layers, checking
// every one of them for the form of a digest first.
func (s *Store) layerDirs(root string, diffs []string) ([]string, error) {
	dirs := make([]string, len(diffs))
	for i, d := range diffs {
		hex, err := digestHex(d)
		if err != nil {
			return nil, fmt.Errorf("layer %d: %w", i, err)
		}
		dirs[i] = s.layerDir(root, hex)
	}
	return dirs, nil
}

// topmost removes the repeated directories of a stack, keeping the
// occurrence nearest the top: an overlay with a lower directory listed
// twice does not mount, and what the lower occurrence shows is shown by the
// upper one in any case.
func topmost(dirs []string) []string {
	seen := make(map[string]bool, len(dirs))
	out := make([]string, 0, len(dirs))
	for i := len(dirs) - 1; i >= 0; i-- {
		if !seen[dirs[i]] {
			seen[dirs[i]] = true
			out = append(out, dirs[i])
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (s *Store) readImageFile(root, hex string) (imageFile, error) {
	var f imageFile
	data, err := os.ReadFile(filepath.Join(root, "images", hex+".json"))
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return f, fmt.Errorf("decode: %w", err)
	}
	if f.Digest != "sha256:"+hex {
		return f, fmt.Errorf("the file holds the digest %q", f.Digest)
	}
	for _, d := range f.DiffIDs {
		if _, err := digestHex(d); err != nil {
			return f, err
		}
	}
	return f, nil
}

func (s *Store) readMarker(dir string) (layerMarker, error) {
	var m layerMarker
	data, err := os.ReadFile(dir + ".complete")
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(data, &m)
}

// whiteoutMode picks the mode for new extractions: real whiteouts when
// running as root, records otherwise.
func whiteoutMode() untar.WhiteoutMode {
	if os.Geteuid() == 0 {
		return untar.WhiteoutOverlay
	}
	return untar.WhiteoutRecord
}

// reusable reports whether the layer in dir is complete and is what this
// process would extract: the same id base and range, and whiteouts that
// serve the process (a layer with recorded whiteouts is no overlay lower dir,
// so root does not use one).
//
// Pull and Load apply this one test.
func (s *Store) reusable(dir string) bool {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return false
	}
	m, err := s.readMarker(dir)
	if err != nil {
		return false
	}
	if m.Format != markerFormat || m.IDBase != s.IDShift || m.IDRange != layout.IDCount {
		return false
	}
	return m.Overlay || whiteoutMode() == untar.WhiteoutRecord
}

// Listed is one image of the store, as List describes it.
type Listed struct {
	// Refs are the references that name the image, sorted.
	Refs []string
	// Digest is the digest of the manifest.
	Digest   string
	Platform string
	// Layers is the number of layers, repeated ones counted.
	Layers int
	// Bytes is the file content of the layers extracted for the id base of
	// the store; zero when the image has to be pulled again for it.
	Bytes int64
	// IDBase is the id base of the store.
	IDBase uint32
	// Usable says that Load would return the image.
	Usable bool
}

// List describes the images of the store, ordered by their first reference.
func (s *Store) List() ([]Listed, error) {
	root, err := s.open()
	if err != nil {
		return nil, err
	}
	refs, err := s.readRefs(context.Background(), root)
	if err != nil {
		return nil, err
	}
	byDigest := map[string][]string{}
	for ref, d := range refs {
		byDigest[d] = append(byDigest[d], ref)
	}
	var out []Listed
	for d, names := range byDigest {
		hex, err := digestHex(d)
		if err != nil {
			continue
		}
		f, err := s.readImageFile(root, hex)
		if err != nil {
			continue
		}
		sort.Strings(names)
		l := Listed{Refs: names, Digest: f.Digest, Platform: f.Platform, Layers: len(f.DiffIDs), IDBase: s.IDShift, Usable: true}
		dirs, err := s.layerDirs(root, f.DiffIDs)
		if err != nil {
			continue
		}
		seen := map[string]bool{}
		for _, dir := range dirs {
			if !s.reusable(dir) {
				l.Usable = false
				continue
			}
			if m, err := s.readMarker(dir); err == nil && !seen[dir] {
				l.Bytes += m.Bytes
			}
			seen[dir] = true
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Refs[0] < out[j].Refs[0] })
	return out, nil
}

// readRefs returns the references of the store. A refs file that does not
// decode is moved aside, with a warning, and the store goes on with an empty
// one: what it named can be pulled again.
func (s *Store) readRefs(ctx context.Context, root string) (map[string]string, error) {
	refs, err := decodeRefs(filepath.Join(root, "refs.json"))
	if err == nil {
		return refs, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]string{}, nil
	}
	var damaged *damagedError
	if !errors.As(err, &damaged) {
		return nil, err
	}
	unlock, err := lockFile(ctx, filepath.Join(root, "refs.lock"))
	if err != nil {
		return nil, err
	}
	defer unlock()
	return s.readRefsLocked(root)
}

// damagedError is the error of a refs file that is there and cannot be read
// as one.
type damagedError struct{ err error }

func (e *damagedError) Error() string { return e.err.Error() }
func (e *damagedError) Unwrap() error { return e.err }

func decodeRefs(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var refs map[string]string
	if err := json.Unmarshal(data, &refs); err != nil || refs == nil {
		if err == nil {
			err = errors.New("the file is not an object")
		}
		return nil, &damagedError{fmt.Errorf("decode %s: %w", path, err)}
	}
	return refs, nil
}

// readRefsLocked is readRefs for a caller that holds refs.lock.
func (s *Store) readRefsLocked(root string) (map[string]string, error) {
	path := filepath.Join(root, "refs.json")
	refs, err := decodeRefs(path)
	var damaged *damagedError
	switch {
	case err == nil:
		return refs, nil
	case errors.Is(err, fs.ErrNotExist):
		return map[string]string{}, nil
	case !errors.As(err, &damaged):
		return nil, err
	}
	aside := path + ".corrupt-" + strconv.FormatInt(time.Now().Unix(), 10)
	if rerr := os.Rename(path, aside); rerr != nil {
		return nil, fmt.Errorf("%w; and it could not be moved aside: %v", err, rerr)
	}
	slog.Warn("the references of the image store could not be read; moved aside, images named in them will be pulled again",
		"file", aside, "error", err)
	return map[string]string{}, nil
}

// updateRefs sets one reference, under the lock of the file: the file is
// read, changed and replaced as one step, so that two processes that pull at
// the same time both keep their references.
func (s *Store) updateRefs(ctx context.Context, root, key, digest string) error {
	unlock, err := lockFile(ctx, filepath.Join(root, "refs.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	refs, err := s.readRefsLocked(root)
	if err != nil {
		return err
	}
	refs[key] = digest
	data, err := json.MarshalIndent(refs, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(root, "refs.json"), data)
}

// writeFileAtomic replaces path with data so that a reader sees the old file
// or the new one, and a crash after it returns loses neither: the new file
// is synced before the rename and the directory after.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(layout.FileMode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// lockFile takes an exclusive flock on the file at path, creating it, and
// waits for it as long as ctx allows. The returned function releases it.
//
// A lock file that a sweep removed while somebody waited on it would be a
// lock on nothing: after the lock is taken, the descriptor is checked to
// still be the file the path names, and the wait starts over if it is not.
func lockFile(ctx context.Context, path string) (func(), error) {
	for {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, layout.FileMode)
		if err != nil {
			return nil, fmt.Errorf("open lock %s: %w", path, err)
		}
		for {
			err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
			if err == nil {
				break
			}
			if err != unix.EWOULDBLOCK && err != unix.EINTR {
				f.Close()
				return nil, fmt.Errorf("lock %s: %w", path, err)
			}
			select {
			case <-ctx.Done():
				f.Close()
				return nil, fmt.Errorf("wait for the lock %s: %w", path, ctx.Err())
			case <-time.After(20 * time.Millisecond):
			}
		}
		var held, now unix.Stat_t
		if unix.Fstat(int(f.Fd()), &held) == nil && unix.Stat(path, &now) == nil && held.Ino == now.Ino && held.Dev == now.Dev {
			return func() { f.Close() }, nil
		}
		f.Close()
	}
}

// removeTree removes a tree that was extracted from a layer.
//
// A layer may hold directories that their owner cannot enter, and a tree of
// them cannot be removed until they can: the first attempt is plain, and
// when it fails for lack of permission every directory is opened up and the
// removal is repeated. The depth that untar allows (Limits.MaxDepth) bounds
// the descriptors the removal needs, one per level.
func removeTree(path string) error {
	err := os.RemoveAll(path)
	if err == nil || !errors.Is(err, fs.ErrPermission) {
		return err
	}
	_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if d != nil && d.IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(path)
}

// sweep removes the temporary trees and lock files that earlier pulls left
// behind, those older than the age that Store.TempMaxAge sets (one hour). It
// runs at the start of a pull, under the lock of the store, so that two
// sweeps do not meet.
//
// Invariant: a tree that is being extracted is never removed. Its age says
// nothing about that: the time of a directory changes only when an entry is
// added to it, and a large layer on a slow link takes longer than an hour to
// extract below a single top directory. What says it is the lock of the
// layer, which the process that extracts holds from before it creates the
// tree until after it has installed or removed it, and the name of the tree
// says which layer that is. A tree whose layer lock somebody holds is left
// alone, whatever its age; one whose name does not say is judged by its age
// alone.
func (s *Store) sweep(ctx context.Context, root string) error {
	age := s.TempMaxAge
	if age <= 0 {
		age = time.Hour
	}
	unlock, err := lockFile(ctx, filepath.Join(root, "store.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	cutoff := time.Now().Add(-age)
	// The files that a write that was cut short leaves (see writeFileAtomic):
	// next to refs.json, among the images, and next to the layer markers.
	sweepTempFiles(root, cutoff, time.Now().Add(-corruptKeep))
	sweepTempFiles(filepath.Join(root, "images"), cutoff, time.Time{})
	bases, err := os.ReadDir(filepath.Join(root, "layers"))
	if err != nil {
		return err
	}
	for _, b := range bases {
		if !b.IsDir() {
			continue
		}
		base := filepath.Join(root, "layers", b.Name())
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), ".tmp-") {
				continue
			}
			fi, err := e.Info()
			if err != nil || !fi.ModTime().Before(cutoff) {
				continue
			}
			s.sweepTree(base, e.Name())
		}
		sweepLocks(filepath.Join(base, "sha256"), cutoff)
		sweepTempFiles(filepath.Join(base, "sha256"), cutoff, time.Time{})
	}
	return nil
}

// sweepTree removes the temporary tree name of the layers directory base,
// unless the layer it belongs to is being extracted by a live process.
func (s *Store) sweepTree(base, name string) {
	path := filepath.Join(base, name)
	if hex, ok := tempTreeLayer(name); ok {
		lock, err := os.OpenFile(filepath.Join(base, "sha256", hex+".lock"), os.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		switch {
		case err == nil:
			defer lock.Close()
			// The lock is held while the tree goes: a pull that starts
			// meanwhile waits for it, and makes a tree of its own.
			if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				return
			}
		case errors.Is(err, fs.ErrNotExist):
			// No lock file: nobody holds the lock.
		default:
			return
		}
	}
	if err := removeTree(path); err != nil {
		slog.Warn("could not remove a leftover temporary layer", "dir", path, "error", err)
	}
}

// tempTreePrefix is the start of the name of the tree a layer is extracted
// in; the diff id and a random suffix follow.
const tempTreePrefix = ".tmp-"

// tempTreeLayer returns the hexadecimal diff id in the name of a temporary
// tree, and false for a name that does not carry one.
func tempTreeLayer(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, tempTreePrefix)
	if !ok || len(rest) < 65 || rest[64] != '-' {
		return "", false
	}
	if _, err := digestHex("sha256:" + rest[:64]); err != nil {
		return "", false
	}
	return rest[:64], true
}

// corruptKeep is how long a refs.json that could not be read stays beside
// the new one, for whoever wants to know what happened to it.
const corruptKeep = 7 * 24 * time.Hour

// sweepTempFiles removes from dir the regular files that writeFileAtomic
// named and did not rename, because the process died between the two, and
// that were last written before cutoff: ".<name>.tmp-<random>". With a
// corruptCutoff that is not zero it also removes the copies of refs.json that
// were moved aside because they could not be read, when they are older.
//
// Invariant: a temporary file that a live process is about to rename is
// young; the age is what tells it from a leftover.
func sweepTempFiles(dir string, cutoff, corruptCutoff time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		name := e.Name()
		limit := time.Time{}
		switch {
		case strings.HasPrefix(name, ".") && strings.Contains(name, ".tmp-"):
			limit = cutoff
		case !corruptCutoff.IsZero() && strings.HasPrefix(name, "refs.json.corrupt-"):
			limit = corruptCutoff
		default:
			continue
		}
		if fi, err := e.Info(); err != nil || !fi.ModTime().Before(limit) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("could not remove a leftover temporary file", "file", filepath.Join(dir, name), "error", err)
		}
	}
}

// sweepLocks removes the lock files of a directory of layers that nobody
// holds and that were last used before cutoff.
func sweepLocks(dir string, cutoff time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".lock") {
			continue
		}
		if fi, err := e.Info(); err != nil || !fi.ModTime().Before(cutoff) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		f, err := os.OpenFile(path, os.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		// Only a lock that is free is removed, and it is removed while
		// held: a process that opened it a moment ago finds, once it has
		// the lock, that the name no longer leads to its file, and starts
		// again.
		if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil {
			_ = os.Remove(path)
		}
		f.Close()
	}
}

// platform is the platform of this host's images.
func platform() string { return "linux/" + runtime.GOARCH }
