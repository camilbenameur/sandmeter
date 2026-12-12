//go:build linux

package layers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/fsx"
	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

const (
	// XattrNamespace is the namespace of the extended attributes the overlay
	// keeps its own marks in, in the layers of a Tree: the overlay is mounted
	// by root without the userxattr option, so the kernel reads and writes
	// "trusted.overlay.*" and treats "user.overlay.*" as ordinary data that
	// a sandbox may have written. Whoever reads the layers honours marks in
	// this namespace and in no other.
	XattrNamespace = "trusted"

	// MaxDepth is the longest chain of snapshots a writable layer may sit
	// on. The number of layers that fit in the mount options may bound the
	// chain earlier, depending on the image; that bound is computed when a
	// snapshot is asked for.
	MaxDepth = 64
	// MaxStored is the largest number of snapshots a Tree keeps, on all
	// branches together.
	MaxStored = 1024

	// overlayMaxLowers is the kernel's own bound on lower layers.
	overlayMaxLowers = 500

	// pinned are the options every overlay of this package is mounted
	// with. index and metacopy would make the content of a layer depend on
	// marks in another one, and redirect_dir would let a directory of the
	// writable layer stand for one elsewhere: the layers are read from the
	// host side, and renamed between mounts, on the promise that each one
	// means what it holds. "nofollow" and not "off": on kernels built to
	// always follow redirects, "off" still follows them. xino is left to the
	// kernel, which then keeps one device number for the whole overlay when
	// the layers are on several filesystems.
	pinned = "index=off,metacopy=off,redirect_dir=nofollow,xino=auto"

	// defaultHostname is the host name of a sandbox that was given none.
	defaultHostname = "sandbox"

	upperMode os.FileMode = 0o755
)

// Errors of a Tree.
var (
	// ErrHostMountNamespace is returned by Mount, and by Create with a
	// memory-backed writable layer, when the process is in the mount
	// namespace of the host, or cannot tell.
	ErrHostMountNamespace = errors.New("this process is in the mount namespace of the host, where sandmeter mounts nothing: call state.EnterPrivateMountNS when the program starts, or run the service from its unit, which gives it a mount namespace of its own")
	// ErrSharedMounts is returned by Mount, and by Create with a
	// memory-backed writable layer, when the process has a mount namespace
	// of its own but the mount that holds the tree's directory still shares
	// its mount events with the host's: a mount made here would appear
	// there.
	ErrSharedMounts = errors.New("the mounts of this process's namespace are shared with the host's: make them slaves first, as state.EnterPrivateMountNS does (mount --make-rslave /)")
	// ErrMounted is returned by an operation that needs the tree at rest
	// while the overlay is mounted.
	ErrMounted = errors.New("the overlay is mounted: this is done between two commands")
	// ErrNotMounted is returned by Mounted.OpenRoot after Unmount.
	ErrNotMounted = errors.New("the overlay is not mounted")
	// ErrClosed is returned by every operation on a Tree after Close.
	ErrClosed = errors.New("the layers of this session are closed")
	// ErrTooManyLayers is returned when the lower layers of a mount would
	// not fit in the mount options, or a chain of snapshots would be longer
	// than MaxDepth, or more snapshots than MaxStored would be kept. Nothing
	// was changed.
	ErrTooManyLayers = errors.New("too many layers")
)

// Upper says where the writable layer of a Tree lives: Disk or Tmpfs.
type Upper interface{ upper() }

// Disk keeps the writable layer in the tree's directory, on the filesystem
// that holds it, without a quota of its own.
type Disk struct{}

// Tmpfs keeps the writable layer, its snapshots included, in memory: on a
// tmpfs mounted on the rw directory of the tree for as long as the Tree
// lives. Bytes and Inodes are its hard quota, both an amount or both
// explicitly none; with none, only the memory limit of whoever writes bounds
// it. The mount is the one mount a session keeps between commands. It is
// made in the private mount namespace of the process, and its content is
// that process's memory: when the process dies, the layer is gone.
type Tmpfs struct {
	Bytes, Inodes sandbox.Limit
}

func (Disk) upper()  {}
func (Tmpfs) upper() {}

// Config is what a Tree is made of.
type Config struct {
	// Image lists the image's layer directories, bottom layer first. A
	// directory listed twice is used once, at its topmost place.
	Image []string
	// Workspace is the directory of the workspace layer, or empty.
	Workspace string
	// IDBase is the host id of the sandbox's root: the base layer and the
	// writable layer belong to it.
	IDBase uint32
	// Hostname is written to /etc/hostname and resolves, in /etc/hosts, to
	// a loopback address. Empty means "sandbox".
	Hostname string
	// Upper is where the writable layer lives. Nil means Disk.
	Upper Upper
	// OwnMountNamespace is the statement of a process that made a mount
	// namespace of its own and made every mount of it a slave (the worker
	// of the service, which starts in one). It is for programs that cannot
	// look at process 1: the packaged unit drops CAP_SYS_PTRACE, and
	// without it the kernel refuses a process the namespace links and the
	// mount table of process 1. When it is set the tree compares nothing
	// with process 1: it reads its own mount table only, and refuses a
	// mount that holds the tree's directory and still shares its events
	// with other namespaces (ErrSharedMounts). Whether the process really
	// is in a namespace of its own is then the caller's word; the table
	// shows only the sharing.
	//
	// The caller sets it from its own knowledge of how it started, never
	// from a file the operator edits or a request: a program that sets it
	// in the host's mount namespace with slave mounts mounts into the
	// host's table.
	OwnMountNamespace bool
}

// baseDirs are the directories every sandbox root needs, created in the
// base layer so that creating them never shows up as a change the sandbox
// made.
var baseDirs = []struct {
	name string
	perm os.FileMode
}{
	{"dev", 0o755}, {"proc", 0o755}, {"sys", 0o755}, {"tmp", os.ModeSticky | 0o777}, {"workspace", 0o755}, {"etc", 0o755},
}

// hostname is what a host name may look like: it is written into a file of
// lines and fields.
var hostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,62}[A-Za-z0-9])?$`)

// Tree is the layers of one session on disk. It is safe for concurrent use;
// its operations exclude one another.
type Tree struct {
	mu   sync.Mutex
	h    host
	dir  string
	cfg  Config
	page int // the size of the mount options the kernel takes
	// patience is how long an unmount that the kernel calls busy is tried
	// again, and retry the pause between two tries.
	patience, retry time.Duration

	// parents maps each snapshot to the one under it; the zero identifier
	// stands for the image. head is what the writable layer sits on. Both
	// live in memory only: a Tree is not found again after its process.
	parents map[ids.ID]ids.ID
	head    ids.ID

	mounted *Mounted
	tmpfs   bool // a tmpfs is mounted on rw
	links   int  // how many links l/0, l/1, ... exist
	closed  bool
	// broken is the first error that left the directories in a state this
	// Tree no longer knows. Every later operation returns it.
	broken error

	// The removal of discarded layers, in the background.
	trashed  uint64
	trash    sync.WaitGroup
	stop     context.CancelFunc
	bg       context.Context
	trashMu  sync.Mutex
	trashErr []error
}

// Create makes the directories of a session's layers inside dir and returns
// the Tree at rest: nothing is mounted, unless cfg.Upper is Tmpfs.
//
// dir is the directory of the session, or one inside it. It is created,
// with mode 0700, when it does not exist; when it does, its owner and mode
// are left alone, and it must not hold layers already. dir ends up in mount
// options: it must be an absolute, clean path without a comma, a colon or a
// backslash.
//
// Every directory and file is created with an explicit mode and owner,
// whatever the umask: the base layer and the writable layer belong to
// cfg.IDBase, everything else to the caller. When Create fails it removes
// what it made.
func Create(dir string, cfg Config) (*Tree, error) {
	return create(linux{}, dir, cfg)
}

func create(h host, dir string, cfg Config) (_ *Tree, err error) {
	if err := check(dir, &cfg); err != nil {
		return nil, fmt.Errorf("create the layers of a session: %w", err)
	}
	// The kernel prints a mount point with its symbolic links resolved, and
	// the read-back of the mount compares paths: the tree lives at the real
	// path of its directory, as the host that has /var/lib on another
	// volume, behind a link, needs.
	dir, err = resolveDir(dir)
	if err != nil {
		return nil, fmt.Errorf("create the layers of a session: %w", err)
	}
	fail := func(err error) error { return fmt.Errorf("create the layers in %s: %w", strconv.Quote(dir), err) }
	bg, stop := context.WithCancel(context.Background())
	t := &Tree{
		h: h, dir: dir, cfg: cfg, page: h.pageSize(), parents: map[ids.ID]ids.ID{}, bg: bg, stop: stop,
		patience: unmountPatience, retry: unmountRetry,
	}

	// Before anything is created: the option string of the smallest mount.
	// If the image alone does not fit, no command could ever run.
	if _, err := t.options(len(t.lowers(ids.ID{}))); err != nil {
		stop()
		return nil, fail(err)
	}
	for _, name := range []string{"base", "rw", "l", "root"} {
		if _, serr := os.Lstat(filepath.Join(dir, name)); !errors.Is(serr, os.ErrNotExist) {
			stop()
			return nil, fail(fmt.Errorf("%s exists already: a directory takes the layers of one session, once", strconv.Quote(name)))
		}
	}
	madeDir := false
	defer func() {
		if err == nil {
			return
		}
		stop()
		if cerr := t.discard(madeDir); cerr != nil {
			err = errors.Join(err, cerr)
		}
	}()
	if _, serr := os.Lstat(dir); errors.Is(serr, os.ErrNotExist) {
		if err := h.mkdir(dir, 0o700, -1, -1); err != nil {
			return nil, fail(err)
		}
		madeDir = true
	}
	if err := t.makeBase(); err != nil {
		return nil, fail(err)
	}
	for _, d := range []string{"rw", "l", "root"} {
		if err := h.mkdir(t.path(d), 0o700, -1, -1); err != nil {
			return nil, fail(err)
		}
	}
	if tm, ok := cfg.Upper.(Tmpfs); ok {
		if err := t.mountTmpfs(tm); err != nil {
			return nil, fail(err)
		}
	}
	for _, d := range []string{"rw/snap", "rw/trash"} {
		if err := h.mkdir(t.path(d), 0o700, -1, -1); err != nil {
			return nil, fail(err)
		}
	}
	base := int(cfg.IDBase)
	if err := h.mkdir(t.path("rw/upper"), upperMode, base, base); err != nil {
		return nil, fail(err)
	}
	if err := h.mkdir(t.path("rw/work"), 0o755, -1, -1); err != nil {
		return nil, fail(err)
	}
	return t, nil
}

// check validates what Create was given and fills the defaults.
func check(dir string, cfg *Config) error {
	if err := checkDirName(dir); err != nil {
		return err
	}
	if len(cfg.Image) == 0 {
		return errors.New("the image has no layer")
	}
	layers := append([]string{}, cfg.Image...)
	if cfg.Workspace != "" {
		layers = append(layers, cfg.Workspace)
	}
	for _, l := range layers {
		if !filepath.IsAbs(l) || filepath.Clean(l) != l {
			return fmt.Errorf("the layer %s is not an absolute, clean path", strconv.Quote(l))
		}
		fi, err := os.Lstat(l)
		if err != nil {
			return fmt.Errorf("the layer %s: %w", strconv.Quote(l), err)
		}
		if !fi.IsDir() {
			return fmt.Errorf("the layer %s is not a directory", strconv.Quote(l))
		}
	}
	// Root of a sandbox is never root of the host, nor an id of one of its
	// accounts.
	if cfg.IDBase < sandbox.IDCount {
		return fmt.Errorf("the id base %d is an id of the host's own accounts: the layers of a sandbox are never given to one", cfg.IDBase)
	}
	// The largest id, 2^32-1, means "leave unchanged" to chown: a range that
	// reaches it, or goes past it and wraps, would leave layers with the
	// owner they were made with, root's.
	if uint64(cfg.IDBase)+sandbox.IDCount-1 > math.MaxUint32-1 {
		return fmt.Errorf("the id base %d leaves no room for the %d ids of a sandbox under the largest id", cfg.IDBase, sandbox.IDCount)
	}
	if cfg.Hostname == "" {
		cfg.Hostname = defaultHostname
	}
	if !hostname.MatchString(cfg.Hostname) {
		return fmt.Errorf("the host name %s is not made of letters, digits, hyphens and dots, at most %d of them", strconv.Quote(cfg.Hostname), sandbox.MaxHostnameBytes)
	}
	switch u := cfg.Upper.(type) {
	case nil:
		cfg.Upper = Disk{}
	case Disk:
	case Tmpfs:
		if !u.Bytes.Valid() || !u.Inodes.Valid() || u.Bytes.None != u.Inodes.None {
			return fmt.Errorf("the quota of the memory-backed layer is %+v bytes and %+v inodes: both are positive amounts, or both explicitly none", u.Bytes, u.Inodes)
		}
	default:
		return fmt.Errorf("unknown kind of writable layer %T", u)
	}
	return nil
}

// checkDirName refuses a directory that cannot be written into mount
// options.
func checkDirName(dir string) error {
	// The directory is written into the mount options, where a comma ends an
	// option, a colon ends a lower layer and a backslash escapes.
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || strings.ContainsAny(dir, ",:\\\x00") {
		return fmt.Errorf("the directory %s is not an absolute, clean path without a comma, a colon or a backslash", strconv.Quote(dir))
	}
	return nil
}

// resolveDir returns the path of dir with every symbolic link in it
// resolved. dir may not exist yet: its parent then has to.
func resolveDir(dir string) (string, error) {
	real, err := filepath.EvalSymlinks(dir)
	if errors.Is(err, os.ErrNotExist) {
		var parent string
		if parent, err = filepath.EvalSymlinks(filepath.Dir(dir)); err == nil {
			real = filepath.Join(parent, filepath.Base(dir))
		}
	}
	if err != nil {
		return "", fmt.Errorf("find the real path of the directory %s: %w", strconv.Quote(dir), err)
	}
	if err := checkDirName(real); err != nil {
		return "", fmt.Errorf("the directory %s, which is really %s: %w", strconv.Quote(dir), strconv.Quote(real), err)
	}
	return real, nil
}

func (t *Tree) path(elem ...string) string {
	return filepath.Join(append([]string{t.dir}, elem...)...)
}

// makeBase writes the base layer: the directories every root needs and the
// three files the host provides. The host name resolves inside the sandbox
// without a resolver: programs that look up their own name find it.
func (t *Tree) makeBase() error {
	id := int(t.cfg.IDBase)
	if err := t.h.mkdir(t.path("base"), 0o755, id, id); err != nil {
		return err
	}
	for _, d := range baseDirs {
		if err := t.h.mkdir(t.path("base", d.name), d.perm, id, id); err != nil {
			return err
		}
	}
	for name, content := range map[string]string{
		"etc/hosts":       "127.0.0.1 localhost\n::1 localhost\n127.0.1.1 " + t.cfg.Hostname + "\n",
		"etc/hostname":    t.cfg.Hostname + "\n",
		"etc/resolv.conf": "",
	} {
		if err := t.writeBaseFile(t.path("base", name), content, id); err != nil {
			return err
		}
	}
	return nil
}

// writeBaseFile creates a file of the base layer with mode 0644, whatever
// the umask, owned by the sandbox's root.
func (t *Tree) writeBaseFile(path, content string, id int) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return t.h.chown(path, id, id)
}

// mountTmpfs mounts the memory-backed filesystem of the writable layer.
func (t *Tree) mountTmpfs(tm Tmpfs) error {
	if err := t.requirePrivate(); err != nil {
		return err
	}
	// 0 means "no limit" to tmpfs, for both.
	size, _ := tm.Bytes.Get()
	inodes, _ := tm.Inodes.Get()
	data := fmt.Sprintf("size=%d,nr_inodes=%d,mode=0700", size, inodes)
	if err := t.h.mount("tmpfs", t.path("rw"), "tmpfs", unix.MS_NODEV|unix.MS_NOSUID, data); err != nil {
		return fmt.Errorf("mount the memory-backed writable layer (tmpfs with %s): %w", data, err)
	}
	t.tmpfs = true
	return nil
}

// requirePrivate returns ErrHostMountNamespace unless a mount made now
// stays out of the host's mount table.
//
// Invariant: this package mounts only in a mount namespace that is not the
// host's. There a mount is invisible to every other user of the machine and
// is taken down by the kernel when the process dies. A process that cannot
// tell where it is does not mount.
//
// A namespace of its own is not enough: one made with CLONE_NEWNS keeps the
// peer groups of the host's mounts until it makes them slaves, and a mount
// made on a shared mount is copied to every peer. So the mount that holds
// the tree's directory must not be in a peer group that the host's own
// table also has.
//
// A caller that cannot look at process 1 says so with
// Config.OwnMountNamespace, and then only its own table is read.
func (t *Tree) requirePrivate() error {
	if t.cfg.OwnMountNamespace {
		return t.requireSlaveMounts()
	}
	private, err := t.h.private()
	if err != nil {
		return fmt.Errorf("%w (%v)", ErrHostMountNamespace, err)
	}
	if !private {
		return ErrHostMountNamespace
	}
	own, err := t.h.mountinfo()
	if err != nil {
		return fmt.Errorf("%w: read the mount table: %w", ErrSharedMounts, err)
	}
	host, err := t.h.hostMountinfo()
	if err != nil {
		return fmt.Errorf("%w: read the mount table of process 1: %w", ErrSharedMounts, err)
	}
	mount, groups, ok := sharedGroups(string(own), t.dir)
	if !ok {
		return fmt.Errorf("%w: no mount of this process's table holds %s", ErrSharedMounts, strconv.Quote(t.dir))
	}
	hostGroups := map[string]bool{}
	for _, g := range allSharedGroups(string(host)) {
		hostGroups[g] = true
	}
	for _, g := range groups {
		if hostGroups[g] {
			return fmt.Errorf("%w: the mount %s that holds %s is in peer group %s, which the host's mounts are in too", ErrSharedMounts, strconv.Quote(mount), strconv.Quote(t.dir), g)
		}
	}
	return nil
}

// requireSlaveMounts is requirePrivate for a caller that says it made the
// mount namespace itself (Config.OwnMountNamespace) and cannot read process
// 1.
//
// Invariant: the mount that holds the tree's directory has no "shared:"
// field in this process's own table. A mount made below a shared one is
// copied to every peer, the host's included, however private the namespace
// looks; without the table of process 1 no peer group can be told from the
// host's, so any sharing is refused. What is read is the process's own
// table and nothing of process 1, which the unit's capabilities keep it
// from reading.
func (t *Tree) requireSlaveMounts() error {
	own, err := t.h.mountinfo()
	if err != nil {
		return fmt.Errorf("%w: read the mount table: %w", ErrSharedMounts, err)
	}
	mount, groups, ok := sharedGroups(string(own), t.dir)
	if !ok {
		return fmt.Errorf("%w: no mount of this process's table holds %s", ErrSharedMounts, strconv.Quote(t.dir))
	}
	if len(groups) > 0 {
		return fmt.Errorf("%w: the mount %s that holds %s is shared (peer group %s) although the caller says every mount of its namespace is a slave", ErrSharedMounts, strconv.Quote(mount), strconv.Quote(t.dir), strings.Join(groups, ", "))
	}
	return nil
}

// discard undoes a Create that failed.
func (t *Tree) discard(madeDir bool) error {
	var errs []error
	if t.tmpfs {
		if err := t.unmountPath(context.Background(), t.path("rw")); err != nil {
			errs = append(errs, err)
		}
		t.tmpfs = false
	}
	d, err := os.Open(t.dir)
	if errors.Is(err, os.ErrNotExist) {
		return errors.Join(errs...)
	}
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, name := range []string{"base", "rw", "l", "root"} {
		if err := fsx.RemoveTree(context.Background(), d, name); err != nil {
			errs = append(errs, err)
		}
	}
	d.Close()
	if madeDir && len(errs) == 0 {
		if err := os.Remove(t.dir); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// usable returns the error that keeps the tree from being used, if any.
func (t *Tree) usable() error {
	switch {
	case t.closed:
		return ErrClosed
	case t.broken != nil:
		return fmt.Errorf("the layers of this session are in a state that could not be repaired, after: %w", t.broken)
	}
	return nil
}

// atRest returns the error that keeps a between-commands operation from
// running, if any.
func (t *Tree) atRest() error {
	if err := t.usable(); err != nil {
		return err
	}
	if t.mounted != nil {
		return ErrMounted
	}
	return nil
}

// lower is one read-only layer of a mount.
type lower struct {
	dir  string
	kind sandbox.LayerKind
	snap ids.ID
}

// lowers returns the read-only layers of a writable layer that sits on
// head, topmost first: the chain of snapshots from head down, the workspace
// layer, the base layer, and the image layers from top to bottom. A
// directory that occurs twice is kept at its topmost place only: the kernel
// refuses a mount that names a lower layer twice, and an image can.
func (t *Tree) lowers(head ids.ID) []lower {
	var out []lower
	seen := map[string]bool{}
	add := func(l lower) {
		if !seen[l.dir] {
			seen[l.dir] = true
			out = append(out, l)
		}
	}
	for id := head; !id.IsZero(); id = t.parents[id] {
		add(lower{dir: t.snapDir(id), kind: sandbox.LayerSnapshot, snap: id})
	}
	if t.cfg.Workspace != "" {
		add(lower{dir: t.cfg.Workspace, kind: sandbox.LayerWorkspace})
	}
	add(lower{dir: t.path("base"), kind: sandbox.LayerImage})
	for i := len(t.cfg.Image) - 1; i >= 0; i-- {
		add(lower{dir: t.cfg.Image[i], kind: sandbox.LayerImage})
	}
	return out
}

func (t *Tree) snapDir(id ids.ID) string { return t.path("rw", "snap", id.String()) }

// depth returns how many snapshots lie under a writable layer on head.
func (t *Tree) depth(head ids.ID) int {
	n := 0
	for id := head; !id.IsZero(); id = t.parents[id] {
		n++
	}
	return n
}

// Head returns what the writable layer sits on, and so what its content is
// a change to: the image, or a snapshot.
func (t *Tree) Head() sandbox.Base {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.base(t.head)
}

func (t *Tree) base(id ids.ID) sandbox.Base {
	if id.IsZero() {
		return sandbox.ImageBase
	}
	return sandbox.Base{Kind: sandbox.BaseSnapshot, Snapshot: id}
}

// Lineage returns the chain of snapshots the writable layer sits on, newest
// first. It is empty when the writable layer sits on the image. Snapshots on
// other branches, which Restore left behind, are not in it.
func (t *Tree) Lineage() []ids.ID {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []ids.ID
	for id := t.head; !id.IsZero(); id = t.parents[id] {
		out = append(out, id)
	}
	return out
}

// Layers returns where the layers are on disk, for whoever compares them:
// the writable layer, and the read-only layers under it in the order the
// overlay resolves a name. The base layer of this package is listed among
// the image layers, above the image's own. It fails with ErrMounted while
// the overlay is mounted: the directories may only be read at rest.
func (t *Tree) Layers() (sandbox.LayerView, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.atRest(); err != nil {
		return sandbox.LayerView{}, err
	}
	v := sandbox.LayerView{Upper: t.path("rw", "upper"), Base: t.base(t.head), XattrPrefix: XattrNamespace + ".overlay."}
	for _, l := range t.lowers(t.head) {
		v.Lowers = append(v.Lowers, sandbox.Layer{Dir: l.dir, Kind: l.kind, Snapshot: l.snap})
	}
	return v, nil
}

// attrs are the owner and mode of the root directory of a layer, which is
// what the root directory of the sandbox shows.
type attrs struct {
	uid, gid int
	perm     os.FileMode
}

func statAttrs(dir string) (attrs, error) {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return attrs{}, &os.PathError{Op: "lstat", Path: dir, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return attrs{}, fmt.Errorf("%s is not a directory", strconv.Quote(dir))
	}
	perm := os.FileMode(st.Mode & 0o777)
	if st.Mode&unix.S_ISVTX != 0 {
		perm |= os.ModeSticky
	}
	if st.Mode&unix.S_ISGID != 0 {
		perm |= os.ModeSetgid
	}
	if st.Mode&unix.S_ISUID != 0 {
		perm |= os.ModeSetuid
	}
	return attrs{uid: int(st.Uid), gid: int(st.Gid), perm: perm}, nil
}

// step is one reversible change to the directories.
type step struct {
	what       string
	do, revert func() error
}

// run performs the steps in order. When one fails, those already done are
// undone in reverse order and the error of the failed step is returned.
//
// Invariant: after run the directories are either as every step left them,
// or as they were before the first. If a step cannot be undone, neither
// holds: the tree is marked broken, with the first error, and nothing is
// ever mounted from it again.
func (t *Tree) run(steps []step) error {
	for i, s := range steps {
		err := s.do()
		if err == nil {
			continue
		}
		err = fmt.Errorf("%s: %w", s.what, err)
		for j := i - 1; j >= 0; j-- {
			if rerr := steps[j].revert(); rerr != nil {
				t.broken = err
				return fmt.Errorf("%w; and undoing %q failed, so the layers are left half changed: %w", err, steps[j].what, rerr)
			}
		}
		return err
	}
	return nil
}

// copyXattrs gives the directory to the extended attributes of the directory
// from, those of the overlay's own marks excepted. They are what the root
// directory of a sandbox shows besides its owner and mode: an access control
// list, a default one that every new file inherits, a security label. An
// attribute that the filesystem of to cannot hold is left out; from may be
// empty, which copies nothing.
func copyXattrs(from, to string) error {
	if from == "" {
		return nil
	}
	size, err := unix.Llistxattr(from, nil)
	if err != nil && !errors.Is(err, unix.ENOTSUP) {
		return fmt.Errorf("list the extended attributes of %s: %w", strconv.Quote(from), err)
	}
	if size <= 0 {
		return nil
	}
	list := make([]byte, size)
	if size, err = unix.Llistxattr(from, list); err != nil {
		return fmt.Errorf("list the extended attributes of %s: %w", strconv.Quote(from), err)
	}
	for _, name := range strings.Split(string(list[:size]), "\x00") {
		if name == "" || strings.HasPrefix(name, XattrNamespace+".overlay.") {
			continue
		}
		n, err := unix.Lgetxattr(from, name, nil)
		if errors.Is(err, unix.ENODATA) {
			continue // gone since the list was made
		}
		if err != nil {
			return fmt.Errorf("read the extended attribute %s of %s: %w", name, strconv.Quote(from), err)
		}
		value := make([]byte, n)
		if n, err = unix.Lgetxattr(from, name, value); err != nil {
			return fmt.Errorf("read the extended attribute %s of %s: %w", name, strconv.Quote(from), err)
		}
		if err := unix.Lsetxattr(to, name, value[:n], 0); err != nil && !errors.Is(err, unix.ENOTSUP) {
			return fmt.Errorf("set the extended attribute %s of %s: %w", name, strconv.Quote(to), err)
		}
	}
	return nil
}

// replaceUpper returns the steps that move the writable layer to moved,
// start an empty one with the given owner and mode and the extended
// attributes of the directory xattrFrom, and start an empty work directory
// beside it, the old one going to the trash name workTrash.
func (t *Tree) replaceUpper(moved string, a attrs, xattrFrom, workTrash string) []step {
	upper, work := t.path("rw", "upper"), t.path("rw", "work")
	return []step{
		{"move the writable layer away",
			func() error { return t.h.rename(upper, moved) },
			func() error { return t.h.rename(moved, upper) }},
		{"create an empty writable layer",
			func() error { return t.h.mkdir(upper, a.perm, a.uid, a.gid) },
			func() error { return os.Remove(upper) }},
		{"copy the extended attributes of the root directory",
			func() error { return copyXattrs(xattrFrom, upper) },
			func() error { return nil }},
		{"move the work directory away",
			func() error { return t.h.rename(work, workTrash) },
			func() error { return t.h.rename(workTrash, work) }},
		{"create an empty work directory",
			func() error { return t.h.mkdir(work, 0o755, -1, -1) },
			func() error { return os.Remove(work) }},
	}
}

// trashName returns a fresh name in the trash directory.
func (t *Tree) trashName() string {
	t.trashed++
	return strconv.FormatUint(t.trashed, 10)
}

// Snapshot freezes the writable layer and starts an empty one on top of it.
// The snapshot becomes the head, and its identifier is returned. The new
// writable layer has the owner and the mode of the one it replaces, so that
// the root directory of the sandbox looks the same after the snapshot as
// before it.
//
// It works only between two commands (ErrMounted otherwise) and consists of
// renames: it takes the same time whatever the layer holds. Everything is
// checked before anything is renamed: with ErrTooManyLayers nothing changed.
// The new layer's root directory also has the extended attributes of the old
// one's, the overlay's own marks left out: its access control lists and
// security label.
//
// Precondition: no process of the command uses the overlay any more. The
// tree cannot know: the sandbox holds its own copy of the mount, which stays
// valid after Unmount. The caller ends the command's cgroup leaf and waits
// until it is empty before it unmounts and before it calls this.
func (t *Tree) Snapshot() (ids.ID, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.atRest(); err != nil {
		return ids.ID{}, fmt.Errorf("snapshot: %w", err)
	}
	if len(t.parents) >= MaxStored {
		return ids.ID{}, fmt.Errorf("snapshot: %w: this session holds %d snapshots, the most it may", ErrTooManyLayers, MaxStored)
	}
	if d := t.depth(t.head); d >= MaxDepth {
		return ids.ID{}, fmt.Errorf("snapshot: %w: the writable layer already sits on a chain of %d snapshots, the longest allowed; restore an earlier one to branch off", ErrTooManyLayers, d)
	}
	// One more lower layer than now: the layer being frozen.
	if _, err := t.options(len(t.lowers(t.head)) + 1); err != nil {
		return ids.ID{}, fmt.Errorf("snapshot: %w", err)
	}
	id, err := ids.New()
	if err != nil {
		return ids.ID{}, fmt.Errorf("snapshot: %w", err)
	}
	a, err := statAttrs(t.path("rw", "upper"))
	if err != nil {
		return ids.ID{}, fmt.Errorf("snapshot: %w", err)
	}
	workTrash := t.path("rw", "trash", t.trashName())
	if err := t.run(t.replaceUpper(t.snapDir(id), a, t.snapDir(id), workTrash)); err != nil {
		return ids.ID{}, fmt.Errorf("snapshot: %w", err)
	}
	t.parents[id] = t.head
	t.head = id
	t.empty(filepath.Base(workTrash))
	return id, nil
}

// Restore discards the writable layer and starts an empty one on top of to:
// the image, or a snapshot of this Tree (sandbox.ErrUnknownSnapshot for any
// other). Snapshots taken after that one are kept, on their own branch. The
// new writable layer has the owner and the mode that the root directory had
// in the layer it now sits on.
//
// It works only between two commands (ErrMounted otherwise), under the same
// precondition as Snapshot: no process of the command is left. The switch is
// a rename and takes the same time whatever was written. The discarded
// layer is then removed in the background, which takes as long as it has
// files: Close waits for it.
func (t *Tree) Restore(to sandbox.Base) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.atRest(); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	var target ids.ID
	xattrFrom := ""
	a := attrs{uid: int(t.cfg.IDBase), gid: int(t.cfg.IDBase), perm: upperMode}
	switch to.Kind {
	case sandbox.BaseImage:
		if !to.Snapshot.IsZero() {
			return fmt.Errorf("restore: the image and a snapshot are named at once")
		}
	case sandbox.BaseSnapshot:
		if _, ok := t.parents[to.Snapshot]; !ok || to.Snapshot.IsZero() {
			return fmt.Errorf("restore: %w", sandbox.ErrUnknownSnapshot)
		}
		target, xattrFrom = to.Snapshot, t.snapDir(to.Snapshot)
		var err error
		if a, err = statAttrs(t.snapDir(target)); err != nil {
			return fmt.Errorf("restore: %w", err)
		}
	default:
		return fmt.Errorf("restore: %q is not a kind of base", to.Kind)
	}
	if _, err := t.options(len(t.lowers(target))); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	upperTrash, workTrash := t.path("rw", "trash", t.trashName()), t.path("rw", "trash", t.trashName())
	if err := t.run(t.replaceUpper(upperTrash, a, xattrFrom, workTrash)); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	t.head = target
	t.empty(filepath.Base(upperTrash))
	t.empty(filepath.Base(workTrash))
	return nil
}

// empty removes an entry of the trash directory in the background.
//
// What is in the trash was written by the sandbox: it is removed with
// fsx.RemoveTree, relative to the trash directory, and never by path.
func (t *Tree) empty(name string) {
	t.trash.Add(1)
	go func() {
		defer t.trash.Done()
		err := func() error {
			d, err := os.Open(t.path("rw", "trash"))
			if err != nil {
				return err
			}
			defer d.Close()
			return fsx.RemoveTree(t.bg, d, name)
		}()
		if err != nil {
			slog.Warn("a discarded layer could not be removed", "dir", t.dir, "err", err)
			t.trashMu.Lock()
			t.trashErr = append(t.trashErr, fmt.Errorf("remove a discarded layer: %w", err))
			t.trashMu.Unlock()
		}
	}()
}

// Close releases what the Tree holds besides its directories: the overlay,
// if it is still mounted, the tmpfs of a memory-backed writable layer, and
// the removals of discarded layers that still run in the background, which
// it waits for. The directories stay, for the owner of the session to
// remove; a memory-backed layer is gone with its tmpfs.
//
// ctx bounds the wait: when it ends, the removals are stopped where they
// are. Every error is returned. Close is idempotent; after it every other
// operation returns ErrClosed.
func (t *Tree) Close(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	var errs []error
	if t.mounted != nil {
		if err := t.unmountLocked(ctx, t.mounted); err != nil {
			errs = append(errs, err)
		}
	}
	done := make(chan struct{})
	go func() { t.trash.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		t.stop()
		<-done
	}
	t.stop()
	t.trashMu.Lock()
	errs = append(errs, t.trashErr...)
	t.trashErr = nil
	t.trashMu.Unlock()
	if t.tmpfs {
		if err := t.unmountPath(ctx, t.path("rw")); err != nil {
			errs = append(errs, err)
		}
		t.tmpfs = false
	}
	t.closed = true
	return errors.Join(errs...)
}
