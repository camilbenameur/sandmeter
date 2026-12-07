//go:build linux

package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/fsx"
	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/layout"
)

// Names of the registry's own files. The first is at the top of the state
// directory, beside the format file; the others are in the directory of a
// session, where a backend must not use them.
const (
	registryLockFile = "lock"
	sessionLockFile  = "lock"
	busyFile         = "busy"
	ownerFile        = "owner"
	stampFile        = "orphaned"
)

// ownFiles are the registry's files in the directory of a session, in the
// order they are removed when the session is: the stamp last, so that a
// removal that stops half-way still says that the session needs no notice.
var ownFiles = []string{busyFile, ownerFile, sessionLockFile, stampFile}

// Registry is the set of sessions under one state directory. It is safe for
// concurrent use, and several processes may have the same directory open:
// everything they must agree on is a file or a lock.
type Registry struct {
	root string
	// dir is the open state directory: removals go through it, relative to
	// the descriptor.
	dir *os.File
	log *slog.Logger
	// statfs, now and writeAtomic are replaced by the tests, and the hooks
	// are set by them: Create calls afterMkdir when the directory of a new
	// session exists and its lock is not held yet, and removeSession calls
	// beforeOwnFile before it removes each of the registry's own files.
	statfs        func(path string, st *unix.Statfs_t) error
	now           func() time.Time
	writeAtomic   func(dir *os.File, name string, data []byte, perm os.FileMode) error
	afterMkdir    func()
	beforeOwnFile func(name string)
}

// Options are the options of Open.
type Options struct {
	// Logger receives what the sweep could not do. Default: slog.Default().
	Logger *slog.Logger
}

// Open returns the registry of the state directory root, which is the state
// directory of package layout. The directory is created when it does not
// exist, with mode 0700, and the format rule of package layout is applied to
// it: a directory that is not a store of sandmeter's own, a link or a
// directory of another user included, is refused; a store written by a newer
// sandmeter is refused; a directory that is the user's and open to others is
// closed to them, as that rule says.
//
// A directory that holds anything a state store does not is refused before
// any of that, and left exactly as it was: Open never changes the mode of a
// directory that turns out not to be sandmeter's.
func Open(root string, opts Options) (*Registry, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, fmt.Errorf("state directory %s: want an absolute, clean path", strconv.Quote(root))
	}
	if err := refuseForeign(root); err != nil {
		return nil, err
	}
	// There is no earlier format of this store to migrate from: the first
	// release kept its state under /run, which did not survive a reboot.
	if err := layout.Ensure(root, layout.StoreState, nil); err != nil {
		return nil, fmt.Errorf("state directory: %w", err)
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open the state directory %s: %w", strconv.Quote(root), err)
	}
	r := &Registry{root: root, dir: os.NewFile(uintptr(fd), root), log: opts.Logger, statfs: unix.Statfs, now: time.Now, writeAtomic: fsx.WriteFileAtomic}
	if r.log == nil {
		r.log = slog.Default()
	}
	// The registry lock exists from now on, so that taking it never has to
	// create it.
	lock, err := r.lockRegistry(unix.LOCK_SH)
	if err != nil {
		r.dir.Close()
		return nil, err
	}
	lock()
	return r, nil
}

// refuseForeign refuses a directory that exists and is not a state store,
// before anything is changed on it.
//
// Invariant: Open changes nothing on a directory it does not then use. The
// format rule narrows the mode of a store that is open to other users, which
// is right for a store and would be damage on a directory somebody pointed
// at by mistake, such as a shared temporary directory. So the questions that
// rule asks (a real directory, of this user, holding a store or nothing) are
// asked here first, read-only.
func refuseForeign(root string) error {
	var st unix.Stat_t
	err := unix.Lstat(root, &st)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("state directory %s: %w", strconv.Quote(root), err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("state directory %s is a symbolic link or is not a directory: it is not used. Remove it, or give sandmeter another path", strconv.Quote(root))
	}
	if euid := uint32(os.Geteuid()); st.Uid != euid {
		return fmt.Errorf("state directory %s (mode %04o) belongs to uid %d and sandmeter runs as uid %d: it is not used, and was left as it is. Give sandmeter a directory of its own",
			strconv.Quote(root), st.Mode&0o7777, st.Uid, euid)
	}
	if _, err := layout.ReadFormat(root, layout.StoreState); err != nil {
		return fmt.Errorf("state directory (mode %04o), left as it is: %w", st.Mode&0o7777, err)
	}
	return nil
}

// Root returns the state directory.
func (r *Registry) Root() string { return r.root }

// Close releases the registry's descriptor of the state directory. Sessions
// created through it stay as they are and stay usable, Remove included: each
// holds a descriptor of the state directory of its own.
func (r *Registry) Close() error { return r.dir.Close() }

// lockRegistry takes the registry lock, shared or exclusive, waiting for
// whoever holds it, and returns the function that gives it back.
//
// Invariant: a session directory without a held lock file inside exists
// only while its creator, or whoever removes it, holds this lock shared.
// The sweep decides what is an orphan while holding it exclusively, so it
// never sees a session that is half made or half removed, and never takes
// one for abandoned.
func (r *Registry) lockRegistry(how int) (unlock func(), err error) {
	return r.lockRegistryAt(r.dir, how)
}

// lockRegistryAt is lockRegistry through the open state directory dir: the
// registry's own, or the copy of it that a session holds.
func (r *Registry) lockRegistryAt(dir *os.File, how int) (unlock func(), err error) {
	fd, err := unix.Openat(int(dir.Fd()), registryLockFile, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open the lock of the state directory %s: %w", strconv.Quote(r.root), err)
	}
	if err := flock(fd, how); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("lock the state directory %s: %w", strconv.Quote(r.root), err)
	}
	return func() { unix.Close(fd) }, nil
}

// flock is flock(2), tried again when a signal interrupts it.
func flock(fd, how int) error {
	for {
		err := unix.Flock(fd, how)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// record is the content of a session's owner file.
type record struct {
	ID      string    `json:"id"`
	Owner   uint32    `json:"owner"`
	Created time.Time `json:"created"`
}

// stamp is the content of a session's stamp file.
type stamp struct {
	// At is when the session was released, or first found without an owner
	// and reported.
	At time.Time `json:"at"`
	// Released says that the owner itself gave the session up, in order:
	// nobody needs to be told, and nothing needs to be kept.
	Released bool `json:"released"`
}

// Session is a session directory that this process owns: it holds the lock
// that tells every other process that the session is alive. It is safe for
// concurrent use.
type Session struct {
	r       *Registry
	id      ids.ID
	dir     string
	owner   uint32
	created time.Time
	// lock is the open, locked lock file. The kernel releases the lock when
	// the descriptor is closed, which it does itself when the process dies.
	// The descriptor is closed by Close, or by the garbage collector once the
	// Session is unreachable: whoever owns the session keeps the Session for
	// as long as it does.
	lock *os.File
	// state is this session's own descriptor of the state directory, a copy
	// of the registry's, so that removing the session does not depend on the
	// registry being open. Close closes it.
	state *os.File
}

// CreateOptions are the options of Create.
type CreateOptions struct {
	// Owner is the uid the session belongs to: the user the service acts
	// for, not the uid of the service.
	Owner uint32
	// TraverseGID, when set, lets the members of that group search the
	// directory of the session, and nothing more: it is then created with
	// mode 0710 and that group, not 0700. It is for a runtime that runs as
	// the sandbox's own uid and reaches its root by path.
	//
	// The option changes this directory alone. The state directory above it
	// is closed to everybody but its owner (mode 0700), and Create does not
	// open it: a group member reaches the session only if the caller also
	// makes every directory on the way searchable by the group, or hands the
	// runtime an open descriptor instead of a path. Without that, setting
	// the option changes nothing a group member can do. The group must be a
	// real one: 0xFFFFFFFF, which chown reads as "leave as it is", is
	// refused. Nil keeps the directory root's alone.
	//
	// Use it only with a group that belongs to this one sandbox and to no
	// other. Sandboxes share the group of the common id base, and with it a
	// session that learns the identifier of another one can enter that
	// session's directory: the directory above is then the only barrier, and
	// it must stay 0700 root. The default layout never needs this option.
	TraverseGID *uint32
}

// Create makes a new session: a fresh identifier, its directory with mode
// 0700, the owner record, and the session's lock, held by this process until
// the session is closed or removed. Nothing of the directory depends on the
// umask.
//
// Invariant: the name of a session directory is an identifier that this
// function generated from the system's random source. No name in the state
// directory ever comes from text a client sent.
func (r *Registry) Create(opts CreateOptions) (s *Session, err error) {
	unlock, err := r.lockRegistry(unix.LOCK_SH)
	if err != nil {
		return nil, err
	}
	defer unlock()

	id, err := ids.New()
	if err != nil {
		return nil, err
	}
	stateFd, err := unix.FcntlInt(r.dir.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("create a session: copy the descriptor of the state directory: %w", err)
	}
	state := os.NewFile(uintptr(stateFd), r.root)
	defer func() {
		if err != nil {
			state.Close()
		}
	}()
	dir := filepath.Join(r.root, id.String())
	mode, gid := layout.DirMode, -1
	if opts.TraverseGID != nil {
		if *opts.TraverseGID == math.MaxUint32 {
			return nil, fmt.Errorf("create a session: group %d is not a group id: the system reads it as \"no change\", and the directory would stay root's alone", *opts.TraverseGID)
		}
		// Search permission for the group and no other: it can enter the
		// directory by a name it knows, never list it.
		mode, gid = 0o710, int(*opts.TraverseGID)
	}
	if err := fsx.Mkdir(dir, mode, -1, gid); err != nil {
		return nil, fmt.Errorf("create a session: %w", err)
	}
	defer func() {
		if err != nil {
			// Nothing but our own files is in it yet.
			if rerr := fsx.RemoveTree(context.Background(), r.dir, id.String()); rerr != nil {
				err = errors.Join(err, rerr)
			}
		}
	}()
	if r.afterMkdir != nil {
		r.afterMkdir()
	}
	d, err := os.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("create a session: %w", err)
	}
	defer d.Close()

	// O_EXCL: the file is new, so nobody else can hold a lock on it, and the
	// wait below is at most for a process that is looking whether it is
	// held.
	fd, err := unix.Openat(int(d.Fd()), sessionLockFile, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create the lock of session %s: %w", id, err)
	}
	lock := os.NewFile(uintptr(fd), filepath.Join(dir, sessionLockFile))
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	if err := flock(fd, unix.LOCK_EX); err != nil {
		return nil, fmt.Errorf("lock session %s: %w", id, err)
	}
	created := r.now().UTC()
	b, err := json.Marshal(record{ID: id.String(), Owner: opts.Owner, Created: created})
	if err != nil {
		return nil, err
	}
	if err := fsx.WriteFileAtomic(d, ownerFile, append(b, '\n'), layout.FileMode); err != nil {
		return nil, fmt.Errorf("create a session: %w", err)
	}
	return &Session{r: r, id: id, dir: dir, owner: opts.Owner, created: created, lock: lock, state: state}, nil
}

// ID returns the identifier of the session.
func (s *Session) ID() ids.ID { return s.id }

// Dir returns the directory of the session. It is root's alone. The
// backend keeps what it stores for the session inside it, under any name but
// "lock", "busy", "owner" and "orphaned", which are the registry's.
func (s *Session) Dir() string { return s.dir }

// Owner returns the uid the session belongs to.
func (s *Session) Owner() uint32 { return s.owner }

// Created returns when the session was created.
func (s *Session) Created() time.Time { return s.created }

// Close lets go of the session without removing it: the lock is released
// and the directory stays. From then on the session has no owner, and the
// next sweep treats it as one whose owner died. A session that ended in
// order is removed with Remove instead. Close is idempotent. A closed
// session cannot be removed through its Session: the sweep does it.
func (s *Session) Close() error {
	s.state.Close()
	err := s.lock.Close()
	if errors.Is(err, os.ErrClosed) {
		return nil
	}
	return err
}

// Remove deletes the session: everything in its directory, whatever a
// sandbox made of it, then the directory, then the lock is released. It
// first marks the session as released by its owner, so that if this process
// dies half-way through the removal a sweep finishes it without reporting an
// orphan to anybody.
//
// The mark is a courtesy and never stands in the way: it is a new file, and
// on a filesystem that a sandbox filled, of blocks or of inodes, writing it
// fails, while the removal that frees the space needs no new inode. When it
// cannot be written Remove logs that and removes all the same; if the
// process then dies half-way, the session is reported as an orphan, which
// is harmless.
//
// When Remove fails the session is still locked, and Remove can be called
// again. The mark is taken back first, unless the content is gone and the
// removal got to the registry's own files: the owner that carries on after
// a failed Remove, and then dies, is an owner whose commands may have been
// in flight, and the sweep must report it. Nothing may be mounted inside the
// directory: the removal does not cross onto another filesystem and reports
// the mount point instead.
//
// Remove does not need the Registry the session came from to be open. It
// does need the session itself: after Close the lock is gone, and the
// removal of a directory that anybody may be sweeping is left to the sweep.
func (s *Session) Remove(ctx context.Context) error {
	d, err := os.Open(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return s.Close()
	}
	if err != nil {
		return fmt.Errorf("remove session %s: %w", s.id, err)
	}
	defer d.Close()
	if _, err := s.state.Stat(); errors.Is(err, os.ErrClosed) {
		return fmt.Errorf("remove session %s: it was closed, which gave up its lock: the next sweep removes it", s.id)
	}
	stamped := false
	b, err := json.Marshal(stamp{At: s.r.now().UTC(), Released: true})
	if err == nil {
		err = s.r.writeAtomic(d, stampFile, append(b, '\n'), layout.FileMode)
	}
	if err != nil {
		s.r.log.Warn("the session could not be marked as released before its removal; it is removed all the same", "session", s.id.String(), "err", err)
	} else {
		stamped = true
	}
	ownStarted, err := s.r.removeSession(ctx, s.state, s.id)
	if err != nil {
		if stamped && !ownStarted {
			if uerr := unix.Unlinkat(int(d.Fd()), stampFile, 0); uerr != nil && !errors.Is(uerr, unix.ENOENT) {
				err = errors.Join(err, fmt.Errorf("take back the release mark of session %s: %w", s.id, uerr))
			}
		}
		return err
	}
	return s.Close()
}

// removeSession removes the directory of a session whose lock the caller
// holds, by name in the open state directory state. ownStarted says that it got as far as the registry's own files,
// which is when the session no longer looks like one that a command may be
// running in.
//
// The content that is not the registry's goes first, and may take long.
// The registry's own files and the directory itself go last, under the
// registry lock: once the lock file is gone the directory looks like one
// nobody owns, and the sweep must not see it then. They go in the order of
// ownFiles, the stamp last, and ctx is looked at before each.
func (r *Registry) removeSession(ctx context.Context, state *os.File, id ids.ID) (ownStarted bool, err error) {
	name := id.String()
	fail := func(err error) error { return fmt.Errorf("remove session %s: %w", name, err) }
	fd, err := unix.Openat(int(state.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, fail(err)
	}
	d := os.NewFile(uintptr(fd), filepath.Join(r.root, name))
	defer d.Close()
	for {
		if err := ctx.Err(); err != nil {
			return false, fail(err)
		}
		names, rerr := d.Readdirnames(256)
		for _, n := range names {
			if isOwnFile(n) {
				continue
			}
			if err := fsx.RemoveTree(ctx, d, n); err != nil {
				return false, fail(err)
			}
		}
		if errors.Is(rerr, io.EOF) || (rerr == nil && len(names) == 0) {
			break
		}
		if rerr != nil {
			return false, fail(rerr)
		}
	}
	unlock, err := r.lockRegistryAt(state, unix.LOCK_SH)
	if err != nil {
		return false, fail(err)
	}
	defer unlock()
	ownStarted = true
	for _, n := range ownFiles {
		if err := ctx.Err(); err != nil {
			return ownStarted, fail(err)
		}
		if r.beforeOwnFile != nil {
			r.beforeOwnFile(n)
		}
		if err := fsx.RemoveTree(ctx, d, n); err != nil {
			return ownStarted, fail(err)
		}
	}
	// Whatever appeared meanwhile goes with the directory.
	if err := fsx.RemoveTree(ctx, state, name); err != nil {
		return ownStarted, fail(err)
	}
	return ownStarted, nil
}

func isOwnFile(name string) bool {
	for _, n := range ownFiles {
		if n == name {
			return true
		}
	}
	return false
}

// readRecord reads the owner record of the session directory dir, which is
// named after id. ok is false when there is none that can be trusted: the
// file is missing, is not a regular file, does not parse, or names another
// session.
func readRecord(dir string, id ids.ID) (rec record, ok bool) {
	b, err := readSmall(filepath.Join(dir, ownerFile))
	if err != nil {
		return record{}, false
	}
	if err := json.Unmarshal(b, &rec); err != nil || rec.ID != id.String() {
		return record{}, false
	}
	return rec, true
}

// readStamp reads the stamp of a session directory.
func readStamp(dir string) (st stamp, ok bool) {
	b, err := readSmall(filepath.Join(dir, stampFile))
	if err != nil {
		return stamp{}, false
	}
	if err := json.Unmarshal(b, &st); err != nil || st.At.IsZero() {
		return stamp{}, false
	}
	return st, true
}

// readSmall reads one of the registry's own files: a regular file, opened
// without following a link, of at most a few hundred bytes.
func readSmall(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", strconv.Quote(path))
	}
	return io.ReadAll(io.LimitReader(f, 4096))
}
