//go:build linux

package native

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/layers"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// session is one sandbox of the backend: a cgroup, the layers of a root file
// system and, while a command runs, the processes of that command. Between
// two commands it is directories and one cgroup, and nothing runs.
//
// One thing happens at a time: Exec, Snapshot, Restore and Layers answer
// ErrBusy while another is in progress, and everything but Stop answers
// ErrStopped once Stop was called.
type session struct {
	backend *nativeBackend
	spec    sandbox.Spec
	cg      *cgroup.Session
	tree    *layers.Tree
	floor   *floorGuard

	mu      sync.Mutex
	busy    bool
	stopped bool
	run     *runControl
	seq     int
	// broken is set when an overlay could not be unmounted cleanly. The
	// layers are then not touched again: a snapshot or a restore would rename
	// them from under a mount that may still be live.
	broken error

	// digest is the digest of the filter of the profile, worked out once.
	digestOnce sync.Once
	digest     string
	digestErr  error

	// stopMu serializes the release steps of Stop, which can be repeated.
	// closeLayers and removeGroup are the release steps of Stop: the tree's
	// Close and the session cgroup's Remove, replaced in tests.
	closeLayers func(context.Context) error
	removeGroup func(context.Context) error

	stopMu     sync.Mutex
	treeClosed bool
	treeErr    error
	cgRemoved  bool
}

// runControl is how Stop reaches a running command.
type runControl struct {
	stop     chan struct{}
	stopOnce sync.Once
	done     chan struct{}
}

func newRunControl() *runControl {
	return &runControl{stop: make(chan struct{}), done: make(chan struct{})}
}

func (r *runControl) requestStop() { r.stopOnce.Do(func() { close(r.stop) }) }

// ID returns the session identifier.
func (s *session) ID() ids.ID { return s.spec.ID }

// begin takes the session for one operation.
func (s *session) begin() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.stopped:
		return sandbox.ErrStopped
	case s.busy:
		return sandbox.ErrBusy
	case s.broken != nil:
		return fmt.Errorf("the layers of this session are no longer usable, remove the session: %w", s.broken)
	}
	s.busy = true
	return nil
}

func (s *session) end() {
	s.mu.Lock()
	s.busy = false
	s.mu.Unlock()
}

// Snapshot freezes the writable layer.
func (s *session) Snapshot(ctx context.Context) (ids.ID, error) {
	if err := s.begin(); err != nil {
		return ids.ID{}, err
	}
	defer s.end()
	if err := ctx.Err(); err != nil {
		return ids.ID{}, err
	}
	return s.tree.Snapshot()
}

// Restore discards the writable layer and starts a new one on top of to.
func (s *session) Restore(ctx context.Context, to sandbox.Base) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.end()
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.tree.Restore(to)
}

// Layers returns where the layers are.
func (s *session) Layers() (sandbox.LayerView, error) {
	if err := s.begin(); err != nil {
		return sandbox.LayerView{}, err
	}
	defer s.end()
	return s.tree.Layers()
}

// Stop ends the session: a running command is killed (its Exec returns a
// result that says it was stopped), then the layers are released and the
// cgroup is removed. The content of the session's directory stays for the
// engine to remove.
//
// Stop may be repeated. Each release is done once and remembered: the
// layers cannot be closed twice, so a failure of that step is returned again
// by every later call, and the cgroup, which can be removed again, is tried
// again.
func (s *session) Stop(ctx context.Context) error {
	s.mu.Lock()
	s.stopped = true
	rc := s.run
	s.mu.Unlock()
	if rc != nil {
		rc.requestStop()
		select {
		case <-rc.done:
		case <-ctx.Done():
			return fmt.Errorf("wait for the running command to end: %w", ctx.Err())
		}
	}

	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	var errs []error
	if !s.treeClosed {
		s.treeErr = s.closeLayers(ctx)
		s.treeClosed = true
	}
	if s.treeErr != nil {
		errs = append(errs, fmt.Errorf("close the layers: %w", s.treeErr))
	}
	if !s.cgRemoved {
		if err := s.removeGroup(ctx); err != nil {
			errs = append(errs, fmt.Errorf("remove the cgroup of the session: %w", err))
		} else {
			s.cgRemoved = true
		}
	}
	return errors.Join(errs...)
}
