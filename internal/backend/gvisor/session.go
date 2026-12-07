//go:build linux

package gvisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// releaseTimeout bounds the release of what a session holds when the caller's
// own context has ended.
const releaseTimeout = 30 * time.Second

// session is one sandbox of the backend. Exec, Snapshot, Restore and Layers
// exclude one another; Stop may come at any time.
type session struct {
	b       *backend
	spec    sandbox.Spec
	mapping Mapping
	// seccomp is the linux.seccomp object of every command, or nil for the
	// profile "off".
	seccomp json.RawMessage

	group cgSession
	tree  layerTree
	floor floorGuard
	// work is the directory of the session's own files: the state of runsc
	// and a bundle per command.
	work string

	mu       sync.Mutex
	busy     bool
	stopping bool
	stopped  bool
	// kill and done belong to the command that runs: kill ends it for a
	// reason, and done is closed when it is over and its teardown is done.
	kill func(sandbox.KillReason)
	done chan struct{}
	seq  int

	// relMu serialises the release steps of two calls of Stop. The fields
	// below are what is still to release, so that a Stop that failed halfway
	// tries only what is left.
	relMu       sync.Mutex
	leftLeaf    cgLeaf
	leftMount   mountedRoot
	treeClosed  bool
	groupGone   bool
	floorClosed bool
}

// ID implements sandbox.Sandbox.
func (s *session) ID() ids.ID { return s.spec.ID }

// makeWorkDirs makes the directory of the session's own files. Under the
// mapping the Sentry and the gofer search it, and the group of the id base
// may; otherwise it is root's alone.
func (s *session) makeWorkDirs() error {
	var gid uint32
	if s.mapping.Used {
		gid = s.spec.IDBase
	}
	s.work = filepath.Join(s.spec.Dir, "gv")
	if err := s.makeDir(s.work, gid); err != nil {
		return err
	}
	// runsc's own state belongs to root, mapping or not: the processes that
	// read it are root's.
	return s.makeDir(filepath.Join(s.work, "state"), 0)
}

// makeDir makes a directory for root alone or, when gid is not zero, for root
// and the members of that group to search.
func (s *session) makeDir(path string, gid uint32) error {
	mode := os.FileMode(0o700)
	if gid != 0 {
		mode = 0o710
	}
	if err := os.Mkdir(path, mode); err != nil {
		return err
	}
	// The umask must not decide the mode, and the group is set once the
	// directory exists.
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	if gid != 0 {
		return s.b.sys.chown(path, 0, int(gid))
	}
	return nil
}

// begin takes the slot of the session for one operation, and for a command
// publishes how to end it. The slot and the publication are one step under
// the lock, and Stop sets its flag and reads kill in one step under the same
// lock: a Stop either sees the command and ends it, or comes first and makes
// begin fail.
func (s *session) begin(kill func(sandbox.KillReason)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return sandbox.ErrStopped
	}
	if s.busy {
		return sandbox.ErrBusy
	}
	s.busy, s.kill, s.done = true, kill, make(chan struct{})
	return nil
}

// end gives the slot back and releases whoever waits for the operation.
func (s *session) end() {
	s.mu.Lock()
	done := s.done
	s.busy, s.kill, s.done = false, nil, nil
	s.mu.Unlock()
	close(done)
}

// nextSeq returns a number that no earlier command of the session had.
func (s *session) nextSeq() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	return s.seq
}

// Stop implements sandbox.Sandbox.
//
// A command that runs is ended first (its Exec answers KillStopped), and its
// teardown is waited for, with the caller's context: then every release step
// runs, whatever the one before it did. The errors are joined and returned,
// and the sandbox is marked stopped only when none failed; what was released
// is not released again, so Stop can be repeated until it succeeds.
func (s *session) Stop(ctx context.Context) error {
	s.mu.Lock()
	s.stopping = true
	kill, done := s.kill, s.done
	s.mu.Unlock()
	if kill != nil {
		kill(sandbox.KillStopped)
	}
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return fmt.Errorf("stop the sandbox: wait for the command to end: %w", ctx.Err())
		}
	}
	s.relMu.Lock()
	defer s.relMu.Unlock()
	s.mu.Lock()
	already := s.stopped
	s.mu.Unlock()
	if already {
		return nil
	}
	if err := s.release(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	return nil
}

// release runs every release step that is still to do: the leaf and the
// mount a command left behind, the layers, the session's group, the guard of
// the free space. Each error is logged and joined.
func (s *session) release(ctx context.Context) error {
	var errs []error
	note := func(what string, err error) {
		slog.Error("gvisor: release", "session", s.spec.ID.String(), "step", what, "err", err)
		errs = append(errs, fmt.Errorf("%s: %w", what, err))
	}
	if l := s.leftLeaf; l != nil {
		if err := l.Kill(ctx); err != nil {
			note("end the processes of the command's group", err)
		} else if err := l.Remove(ctx); err != nil {
			note("remove the command's group", err)
		} else {
			s.leftLeaf = nil
		}
	}
	if m := s.leftMount; m != nil {
		if err := m.Unmount(ctx); err != nil {
			note("unmount the root filesystem", err)
		} else {
			s.leftMount = nil
		}
	}
	if s.tree != nil && !s.treeClosed {
		if err := s.tree.Close(ctx); err != nil {
			note("close the layers", err)
		} else {
			s.treeClosed = true
		}
	}
	if s.group != nil && !s.groupGone {
		if err := s.group.Remove(ctx); err != nil {
			note("remove the session's group", err)
		} else {
			s.groupGone = true
		}
	}
	if s.floor != nil && !s.floorClosed {
		if err := s.floor.Close(); err != nil {
			note("close the free-space guard", err)
		} else {
			s.floorClosed = true
		}
	}
	return errors.Join(errs...)
}

// Snapshot implements sandbox.Sandbox.
func (s *session) Snapshot(ctx context.Context) (ids.ID, error) {
	if err := ctx.Err(); err != nil {
		return ids.ID{}, err
	}
	if err := s.begin(nil); err != nil {
		return ids.ID{}, err
	}
	defer s.end()
	return s.tree.Snapshot()
}

// Restore implements sandbox.Sandbox.
func (s *session) Restore(ctx context.Context, to sandbox.Base) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.begin(nil); err != nil {
		return err
	}
	defer s.end()
	return s.tree.Restore(to)
}

// Layers implements sandbox.Sandbox.
func (s *session) Layers() (sandbox.LayerView, error) {
	if err := s.begin(nil); err != nil {
		return sandbox.LayerView{}, err
	}
	defer s.end()
	return s.tree.Layers()
}
