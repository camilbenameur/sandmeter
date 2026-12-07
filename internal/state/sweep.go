//go:build linux

package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/layout"
)

// Reclaimer ends the processes of a session and removes its cgroups, knowing
// the session by its identifier alone. *cgroup.Parent is one.
type Reclaimer interface {
	Reclaim(ctx context.Context, id ids.ID) error
}

// Orphan is a session whose owner is gone, as the sweep hands it to
// OnOrphan.
type Orphan struct {
	ID  ids.ID
	Dir string
	// Owner is the uid the session belonged to, and Created when it was
	// made. OwnerKnown is false when the owner record is missing or damaged:
	// the session was never handed to anybody, or the record was lost, and
	// Owner and Created are then zero.
	Owner      uint32
	OwnerKnown bool
	Created    time.Time
}

// SweepOptions say what a sweep does with what it finds.
type SweepOptions struct {
	// Cgroups reclaims the cgroups of an orphan. Nil reclaims none: the
	// caller then knows that no process of a dead owner can be left. A nil
	// pointer inside the interface, such as a *cgroup.Parent that was never
	// set, is an error of the caller and is refused by Sweep.
	Cgroups Reclaimer
	// OnOrphan is called for each orphan, after its cgroups were reclaimed
	// and before its directory is removed: it is where the engine signs the
	// record of a command that was interrupted. When it returns an error the
	// directory is kept as it is and the next sweep calls it again.
	//
	// It is called at least once, and it must be idempotent: the sweep marks
	// the session as reported only after OnOrphan returned nil, so a crash
	// between the two, or a mark that could not be written because the
	// filesystem is full, makes the next sweep call it again for the same
	// session. It must therefore not sign a second record for an
	// identifier it signed one for. Nil means that nobody needs to be told.
	OnOrphan func(Orphan) error
	// RemoveOlderThan is how long the directory of an orphan is kept after
	// it was reported: zero removes it at once, a negative value never. A
	// session that its owner released itself, and whose removal did not
	// finish, is removed whatever this says.
	RemoveOlderThan time.Duration
	// DryRun reports what a sweep would do and changes nothing: no cgroup is
	// reclaimed, OnOrphan is not called, nothing is written or removed.
	DryRun bool
}

// EntryKind says what the sweep took an entry of the state directory for.
type EntryKind string

const (
	// EntryLive is a session whose lock is held: its owner is alive.
	EntryLive EntryKind = "live"
	// EntryOrphan is a session whose lock nobody held.
	EntryOrphan EntryKind = "orphan"
	// EntryForeign is anything else: a name that is not an identifier, or
	// an identifier that is not a directory. It is listed and never touched.
	EntryForeign EntryKind = "foreign"
)

// SweepEntry is what a sweep found under one name, and what it did. In a dry
// run the fields say what it would have done.
type SweepEntry struct {
	Name string
	Kind EntryKind
	// ID is the identifier, for a live session or an orphan.
	ID ids.ID
	// Owner is the uid of the owner record, when there is one.
	Owner      uint32
	OwnerKnown bool
	// The rest is for orphans. CgroupsReclaimed: its cgroups were reclaimed.
	// Reported: OnOrphan returned nil for it, now or in an earlier sweep, or
	// its owner had released it. OrphanedAt: when that was. Removed: its
	// directory was removed. Kept: why it was not, when it was not.
	CgroupsReclaimed bool
	Reported         bool
	OrphanedAt       time.Time
	Removed          bool
	Kept             string
	// Err is what failed for this entry.
	Err string
}

// SweepReport lists every entry of the state directory, sorted by name,
// except the registry's own two files.
type SweepReport struct {
	Entries []SweepEntry
}

// candidate is an orphan found by the sweep, with its lock held.
type candidate struct {
	entry *SweepEntry
	// lock is the orphan's lock file, held by the sweep; nil in a dry run.
	lock *os.File
}

// Sweep reclaims what dead owners left in the state directory.
//
// It lists the directory and sorts every entry into one of three kinds. A
// name that is not an identifier, or is not a real directory, is foreign: it
// is reported and left alone. A session whose lock is held is live: it is
// reported and left alone. A session whose lock the sweep could take is an
// orphan, and for each, in this order:
//
//  1. its cgroups are reclaimed through opts.Cgroups, which ends whatever
//     process is left in them, in the group of the session itself and in
//     that of the worker that made it. If that fails nothing else is done
//     for it;
//  2. opts.OnOrphan is called, unless a stamp says that it succeeded for
//     this session;
//  3. the directory is stamped with the time, and removed once the stamp is
//     older than opts.RemoveOlderThan.
//
// The processes of a session are ended by step 1, whether or not the group
// of its worker has been reclaimed (cgroup.Parent.ReclaimGroups): the order
// of the two does not matter for the sweep. A stamp that cannot be written,
// which is what a full filesystem does, does not keep a directory from being
// removed when it is to be removed at once, since the stamp's only use is to
// remember the report for later.
//
// Invariant: the sweep acts only on a directory that is named after an
// identifier and whose lock it holds. It ends processes through cgroups and
// never signals a process id; it mounts nothing and unmounts nothing; it
// removes trees with fsx.RemoveTree, which follows no link and does not
// leave the filesystem.
//
// The sweep takes one entry at a time. It holds the registry lock only to
// look at an entry and to take its lock, and gives it back before it works
// on an orphan, so a slow removal delays nobody. It holds the lock of one
// orphan at a time: a sweep over thousands of orphans uses one descriptor
// more than usual, not thousands, and only the session it is working on
// looks live to Live, Held and Busy. Two sweeps never handle the same
// session, since each holds its lock. The error joins everything that
// failed, each failure is also logged, and what failed for one entry does
// not stop the others. ctx bounds the whole sweep: what it did not get to is
// left for the next one.
//
// opts.Cgroups must be nil or a usable value. A nil pointer inside a non-nil
// interface is refused: the call on it would panic.
func (r *Registry) Sweep(ctx context.Context, opts SweepOptions) (SweepReport, error) {
	if isNilReclaimer(opts.Cgroups) {
		return SweepReport{}, fmt.Errorf("sweep: SweepOptions.Cgroups holds a nil %T: pass a nil interface to reclaim no cgroups", opts.Cgroups)
	}
	names, err := r.list()
	if err != nil {
		return SweepReport{}, err
	}
	report := SweepReport{Entries: make([]SweepEntry, 0, len(names))}
	var errs []error
	for _, name := range names {
		entry, c, err := r.examine(name, opts.DryRun)
		if err != nil {
			return report, errors.Join(append(errs, err)...)
		}
		if entry == nil {
			continue // removed since the listing
		}
		if c != nil {
			if err := r.reclaim(ctx, opts, c); err != nil {
				entry.Err = err.Error()
				r.log.Warn("sweep: a session without an owner could not be reclaimed", "session", entry.Name, "err", err)
				errs = append(errs, fmt.Errorf("session %s: %w", entry.Name, err))
			}
			if c.lock != nil {
				c.lock.Close()
			}
		}
		report.Entries = append(report.Entries, *entry)
	}
	return report, errors.Join(errs...)
}

// isNilReclaimer says whether c is an interface that holds a nil pointer.
func isNilReclaimer(c Reclaimer) bool {
	if c == nil {
		return false
	}
	v := reflect.ValueOf(c)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return v.IsNil()
	}
	return false
}

// list returns the names in the state directory that the sweep looks at,
// sorted: everything but the registry's own two files.
func (r *Registry) list() ([]string, error) {
	// Under the registry lock, so that no session is listed in the middle of
	// its creation or removal.
	unlock, err := r.lockRegistry(unix.LOCK_EX)
	if err != nil {
		return nil, err
	}
	defer unlock()
	entries, err := os.ReadDir(r.root)
	if err != nil {
		return nil, fmt.Errorf("list the state directory %s: %w", strconv.Quote(r.root), err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if name := e.Name(); name != layout.FormatFile && name != registryLockFile {
			names = append(names, name)
		}
	}
	return names, nil // os.ReadDir sorts by name
}

// examine sorts one entry of the state directory, under the registry lock.
// The candidate is non-nil for an orphan, with its lock held unless the
// sweep is a dry run. A nil entry says that the name is gone.
func (r *Registry) examine(name string, dryRun bool) (*SweepEntry, *candidate, error) {
	unlock, err := r.lockRegistry(unix.LOCK_EX)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	entry := &SweepEntry{Name: name, Kind: EntryForeign}
	dir := filepath.Join(r.root, name)
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); errors.Is(err, unix.ENOENT) {
		return nil, nil, nil
	}
	// Invariant: only a real directory whose name is an identifier is ever
	// taken for a session. Lstat does not follow a symbolic link, whose mode
	// is not a directory's.
	id, perr := ids.Parse(name)
	if perr != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return entry, nil, nil
	}
	entry.ID = id
	if rec, ok := readRecord(dir, id); ok {
		entry.Owner, entry.OwnerKnown = rec.Owner, true
	}
	lock, taken, err := tryLock(dir, dryRun)
	switch {
	case err != nil:
		// Not known to be abandoned: left alone, and said.
		entry.Kind, entry.Err = EntryLive, err.Error()
		r.log.Warn("sweep: the lock of a session could not be examined", "session", name, "err", err)
	case !taken:
		entry.Kind = EntryLive
	default:
		entry.Kind = EntryOrphan
		return entry, &candidate{entry: entry, lock: lock}, nil
	}
	return entry, nil, nil
}

// tryLock tries to take the lock of the session directory dir. taken says
// that nobody held it; the file is then returned locked, or already closed
// again in a dry run. A session without a lock file is one whose creation or
// removal was cut short: the file is created, so that there is something to
// hold.
func tryLock(dir string, dryRun bool) (lock *os.File, taken bool, err error) {
	flags := unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if !dryRun {
		flags |= unix.O_CREAT
	}
	fd, err := unix.Open(filepath.Join(dir, sessionLockFile), flags, 0o600)
	if errors.Is(err, unix.ENOENT) && dryRun {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	err = flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		unix.Close(fd)
		return nil, false, nil
	}
	if err != nil {
		unix.Close(fd)
		return nil, false, err
	}
	if dryRun {
		unix.Close(fd)
		return nil, true, nil
	}
	return os.NewFile(uintptr(fd), filepath.Join(dir, sessionLockFile)), true, nil
}

// reclaim handles one orphan and fills its entry.
func (r *Registry) reclaim(ctx context.Context, opts SweepOptions, c *candidate) error {
	e := c.entry
	dir := filepath.Join(r.root, e.Name)
	if err := ctx.Err(); err != nil {
		e.Kept = "the sweep was stopped before it got to this session"
		return err
	}
	st, stamped := readStamp(dir)
	if stamped {
		e.Reported, e.OrphanedAt = true, st.At
	}

	if opts.DryRun {
		e.CgroupsReclaimed = opts.Cgroups != nil
		if !stamped {
			e.Reported, e.OrphanedAt = true, r.now().UTC()
		}
		if keep := r.retention(opts, st, stamped); keep != "" {
			e.Kept = keep
		} else {
			e.Removed = true
		}
		return nil
	}

	if opts.Cgroups != nil {
		if err := opts.Cgroups.Reclaim(ctx, e.ID); err != nil {
			e.Kept = "its cgroups could not be reclaimed"
			return fmt.Errorf("reclaim its cgroups: %w", err)
		}
		e.CgroupsReclaimed = true
	}

	if !stamped {
		if opts.OnOrphan != nil {
			o := Orphan{ID: e.ID, Dir: dir}
			if rec, ok := readRecord(dir, e.ID); ok {
				o.Owner, o.OwnerKnown, o.Created = rec.Owner, true, rec.Created
			}
			if err := opts.OnOrphan(o); err != nil {
				e.Kept = "it could not be reported"
				return fmt.Errorf("report it: %w", err)
			}
		}
		// Written, and synced, before anything is removed: a removal that
		// stops half-way must not make a later sweep report the session
		// again. When it cannot be written (a full filesystem, which the
		// removal is what frees) and the directory is to go at once, it is
		// not needed.
		st = stamp{At: r.now().UTC()}
		if err := r.writeStamp(dir, st); err != nil {
			if keep := r.retention(opts, st, true); keep != "" {
				e.Reported, e.OrphanedAt = true, st.At
				e.Kept = "it could not be stamped"
				return err
			}
			r.log.Warn("sweep: the stamp of an orphan could not be written; its directory is removed all the same", "session", e.Name, "err", err)
		}
		stamped = true
		e.Reported, e.OrphanedAt = true, st.At
	}

	if keep := r.retention(opts, st, stamped); keep != "" {
		e.Kept = keep
		return nil
	}
	if _, err := r.removeSession(ctx, r.dir, e.ID); err != nil {
		e.Kept = "its directory could not be removed"
		return err
	}
	e.Removed = true
	return nil
}

// retention says why the directory of an orphan is kept for now, or returns
// the empty string when it is to be removed.
func (r *Registry) retention(opts SweepOptions, st stamp, stamped bool) string {
	switch {
	case stamped && st.Released:
		return "" // its owner was removing it
	case opts.RemoveOlderThan < 0:
		return "orphans are kept"
	case opts.RemoveOlderThan == 0:
		return ""
	case !stamped:
		return fmt.Sprintf("orphaned just now, kept for %v", opts.RemoveOlderThan)
	}
	if age := r.now().Sub(st.At); age < opts.RemoveOlderThan {
		return fmt.Sprintf("orphaned %v ago, kept for %v", age.Round(time.Second), opts.RemoveOlderThan)
	}
	return ""
}

func (r *Registry) writeStamp(dir string, st stamp) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return r.writeAtomic(d, stampFile, append(b, '\n'), layout.FileMode)
}
