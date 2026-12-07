//go:build linux

package gvisor

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/state"
)

func floorWith(free, files, ffree uint64) *spaceFloor {
	return &spaceFloor{
		dir: "/state", minBytes: 1 << 30, minInodes: 1000,
		statfs: func(_ string, st *unix.Statfs_t) error {
			st.Frsize, st.Bsize, st.Bavail, st.Files, st.Ffree = 4096, 4096, free/4096, files, ffree
			return nil
		},
	}
}

func TestSpaceFloorCheck(t *testing.T) {
	if err := floorWith(2<<30, 1e6, 5000).Check(); err != nil {
		t.Errorf("above the floor: %v", err)
	}
	if err := floorWith(1<<30, 1e6, 1000).Check(); err != nil {
		t.Errorf("exactly at the floor: %v", err)
	}
	if err := floorWith(1<<29, 1e6, 5000).Check(); !errors.Is(err, state.ErrBelowFloor) || !strings.Contains(err.Error(), "bytes free") {
		t.Errorf("under in bytes: %v", err)
	}
	if err := floorWith(2<<30, 1e6, 10).Check(); !errors.Is(err, state.ErrBelowFloor) || !strings.Contains(err.Error(), "inodes free") {
		t.Errorf("under in inodes: %v", err)
	}
	if err := floorWith(2<<30, 0, 0).Check(); err != nil {
		t.Errorf("a filesystem with no inode total has no inode floor: %v", err)
	}
	f := floorWith(2<<30, 1e6, 5000)
	f.statfs = func(string, *unix.Statfs_t) error { return unix.EIO }
	if err := f.Check(); err == nil || errors.Is(err, state.ErrBelowFloor) {
		t.Errorf("a filesystem that cannot be read: %v", err)
	}
	calls := 0
	f.statfs = func(_ string, st *unix.Statfs_t) error {
		if calls++; calls == 1 {
			return unix.EINTR
		}
		st.Frsize, st.Bavail, st.Files, st.Ffree = 4096, 1<<30, 1, 1<<30
		return nil
	}
	if err := f.Check(); err != nil {
		t.Errorf("an interrupted call: %v", err)
	}
}

func TestSpaceFloorIsAlwaysOn(t *testing.T) {
	if _, err := newSpaceFloor("/state", 0, 1); err == nil {
		t.Error("a floor of no bytes")
	}
	if _, err := newSpaceFloor("/state", 1, -1); err == nil {
		t.Error("a floor of no inodes")
	}
}

func TestSpaceFloorWatchReportsTheCrossingOnce(t *testing.T) {
	var free atomic.Uint64
	free.Store(2 << 30)
	f := &spaceFloor{dir: "/state", minBytes: 1 << 30, minInodes: 1, statfs: func(_ string, st *unix.Statfs_t) error {
		st.Frsize, st.Bavail, st.Files, st.Ffree = 4096, free.Load()/4096, 1, 1
		return nil
	}}
	crossed := make(chan error, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go f.Watch(ctx, 5*time.Millisecond, func(err error) { crossed <- err })
	select {
	case <-crossed:
		t.Fatal("reported above the floor")
	case <-time.After(50 * time.Millisecond):
	}
	free.Store(1 << 20)
	select {
	case err := <-crossed:
		if !errors.Is(err, state.ErrBelowFloor) {
			t.Errorf("%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the crossing was not reported")
	}
	select {
	case <-crossed:
		t.Error("reported twice")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestSpaceFloorWatchStaysQuietWhenTheCommandIsOver(t *testing.T) {
	f := floorWith(1<<20, 1, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	f.Watch(ctx, time.Millisecond, func(error) { called = true })
	if called {
		t.Error("a guard whose command is over reported a crossing")
	}
}

// The guard reads the filesystem of the session's directory and changes
// nothing: in particular it leaves the mode of the directory alone, which the
// mapping depends on.
func TestRealSpaceFloorChangesNoMode(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o710); err != nil {
		t.Fatal(err)
	}
	g, err := newSpaceFloor(dir, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o710 {
		t.Errorf("mode %v, %v", info, err)
	}
}
