//go:build linux

package state

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/ids"
)

// ErrBusy is returned by Session.Busy when the session's busy lock is held:
// a command is running in it.
var ErrBusy = errors.New("a command already runs in this session")

// busyPatience is how long Session.Busy keeps trying to take a lock that
// somebody holds. A process that counts running commands holds each busy
// lock for the instant it takes to see whether it is held; a command holds
// it for as long as it runs.
const busyPatience = 100 * time.Millisecond

// Info describes one live session.
type Info struct {
	ID      ids.ID
	Dir     string
	Owner   uint32
	Created time.Time
}

// held reports whether somebody holds the lock on the file name of the
// session directory dir. A file that does not exist is not held.
//
// The look takes the lock shared for an instant when nobody holds it
// exclusively, and gives it back at once: holders use exclusive locks, so
// two lookers never mistake each other for a holder.
func held(dir, name string) (bool, error) {
	fd, err := unix.Open(filepath.Join(dir, name), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	err = flock(fd, unix.LOCK_SH|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return true, nil
	}
	return false, err
}

// sessions lists the entries of the state directory that are session
// directories: a real directory whose name is an identifier.
func (r *Registry) sessions() ([]ids.ID, error) {
	entries, err := os.ReadDir(r.root)
	if err != nil {
		return nil, fmt.Errorf("list the state directory %s: %w", strconv.Quote(r.root), err)
	}
	var out []ids.ID
	for _, e := range entries {
		id, err := ids.Parse(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		out = append(out, id)
	}
	return out, nil
}

// holding lists the sessions of owner in which the lock file name is held,
// by this process or any other, sorted by identifier.
func (r *Registry) holding(owner uint32, name string) ([]Info, error) {
	all, err := r.sessions()
	if err != nil {
		return nil, err
	}
	var out []Info
	for _, id := range all {
		dir := filepath.Join(r.root, id.String())
		rec, ok := readRecord(dir, id)
		if !ok || rec.Owner != owner {
			continue
		}
		h, err := held(dir, name)
		if err != nil {
			return nil, fmt.Errorf("session %s: %w", id, err)
		}
		if h {
			out = append(out, Info{ID: id, Dir: dir, Owner: rec.Owner, Created: rec.Created})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID.String() < out[j].ID.String() })
	return out, nil
}

// Live lists the sessions of the user owner whose lock is held: those whose
// owning process, this one or another, is alive. A session that is being
// created is not listed before Create returns.
func (r *Registry) Live(owner uint32) ([]Info, error) {
	return r.holding(owner, sessionLockFile)
}

// Held returns how many sessions of the user owner are live. It is what a
// limit on sessions per user is checked against, by processes that share no
// memory. To hold such a limit without a race, create the session first and
// count afterwards, removing it again when the count is over the limit: a
// session counts from the moment Create returns, so of two processes that
// create at the same time each sees the other's.
func (r *Registry) Held(owner uint32) (int, error) {
	live, err := r.Live(owner)
	return len(live), err
}

// Busy takes the busy lock of the session for the time of one command, and
// returns the function that gives it back. It fails with ErrBusy when the
// lock is held, which means that a command runs in the session already.
func (s *Session) Busy() (release func(), err error) {
	fd, err := unix.Open(filepath.Join(s.dir, busyFile), unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("session %s: open the busy lock: %w", s.id, err)
	}
	for end := time.Now().Add(busyPatience); ; time.Sleep(time.Millisecond) {
		err = flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(end) {
			break
		}
	}
	if err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("session %s: %w", s.id, ErrBusy)
		}
		return nil, fmt.Errorf("session %s: take the busy lock: %w", s.id, err)
	}
	f := os.NewFile(uintptr(fd), busyFile)
	return func() { f.Close() }, nil
}

// Busy returns how many sessions of the user owner hold their busy lock:
// how many commands that user is running, in this process and every other.
// As with Held, a limit is held by taking the lock first and counting
// afterwards.
func (r *Registry) Busy(owner uint32) (int, error) {
	busy, err := r.holding(owner, busyFile)
	return len(busy), err
}
