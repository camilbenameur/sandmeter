//go:build linux

package state

import (
	"context"
	"errors"
	"math"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeStatfs answers statfs with the given numbers.
func fakeStatfs(st unix.Statfs_t) func(string, *unix.Statfs_t) error {
	return func(_ string, out *unix.Statfs_t) error {
		*out = st
		return nil
	}
}

func TestFloorCheck(t *testing.T) {
	const gib = 1 << 30
	for _, tc := range []struct {
		name                string
		st                  unix.Statfs_t
		minBytes, minInodes int64
		below               bool
		says                []string
	}{
		{name: "well above", st: unix.Statfs_t{Frsize: 4096, Bsize: 4096, Bavail: 10 * gib / 4096, Bfree: 11 * gib / 4096, Files: 1e6, Ffree: 5e5},
			minBytes: gib, minInodes: 1e4},
		{name: "exactly at the floor", st: unix.Statfs_t{Frsize: 4096, Bavail: gib / 4096, Files: 1e6, Ffree: 1e4},
			minBytes: gib, minInodes: 1e4},
		{name: "one block under", st: unix.Statfs_t{Frsize: 4096, Bavail: gib/4096 - 1, Files: 1e6, Ffree: 5e5},
			minBytes: gib, minInodes: 1e4, below: true,
			says: []string{"1073737728 bytes free", "1024.0 MiB", "the floor is 1073741824 bytes", "1.0 GiB", "sandmeterd gc"}},
		{name: "what root could still write does not count", st: unix.Statfs_t{Frsize: 4096, Bavail: 0, Bfree: 10 * gib / 4096, Files: 1e6, Ffree: 5e5},
			minBytes: gib, minInodes: 1e4, below: true, says: []string{"0 bytes free"}},
		{name: "out of inodes", st: unix.Statfs_t{Frsize: 4096, Bavail: 10 * gib / 4096, Files: 1e6, Ffree: 9999},
			minBytes: gib, minInodes: 1e4, below: true,
			says: []string{"9999 inodes free of 1000000", "the floor is 10000", "sandmeterd gc"}},
		{name: "a filesystem that counts no inodes has no inode floor", st: unix.Statfs_t{Frsize: 4096, Bavail: 10 * gib / 4096, Files: 0, Ffree: 0},
			minBytes: gib, minInodes: 1e4},
		{name: "no fragment size: the block size is the unit", st: unix.Statfs_t{Frsize: 0, Bsize: 1024, Bavail: 2 * gib / 1024, Files: 10, Ffree: 10},
			minBytes: gib, minInodes: 1},
		{name: "more free space than can be counted", st: unix.Statfs_t{Frsize: 1 << 40, Bavail: 1 << 40, Files: 10, Ffree: 10},
			minBytes: math.MaxInt64, minInodes: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &Floor{root: "/var/lib/sandmeter/state", minBytes: tc.minBytes, minInodes: tc.minInodes, statfs: fakeStatfs(tc.st)}
			err := f.Check()
			if errors.Is(err, ErrBelowFloor) != tc.below || (err != nil) != tc.below {
				t.Fatalf("Check() = %v, want under the floor: %v", err, tc.below)
			}
			for _, want := range append(tc.says, "/var/lib/sandmeter/state") {
				if tc.below && !strings.Contains(err.Error(), want) {
					t.Errorf("the error %q does not say %q", err, want)
				}
			}
		})
	}
}

// TestFloorFailsClosed: a guard that was not given a floor, or cannot read
// the filesystem, does not answer "fine".
func TestFloorFailsClosed(t *testing.T) {
	plenty := fakeStatfs(unix.Statfs_t{Frsize: 4096, Bavail: 1 << 30, Files: 1e6, Ffree: 1e6})
	for _, f := range []*Floor{
		{root: "/x", minBytes: 0, minInodes: 100, statfs: plenty},
		{root: "/x", minBytes: 100, minInodes: 0, statfs: plenty},
		{root: "/x", minBytes: -1, minInodes: -1, statfs: plenty},
	} {
		if err := f.Check(); err == nil || errors.Is(err, ErrBelowFloor) {
			t.Errorf("a floor of %d bytes and %d inodes: %v, want an error about the floor itself", f.minBytes, f.minInodes, err)
		}
	}
	f := &Floor{root: "/x", minBytes: 1, minInodes: 1, statfs: func(string, *unix.Statfs_t) error { return unix.EIO }}
	if err := f.Check(); !errors.Is(err, unix.EIO) {
		t.Errorf("a filesystem that cannot be read: %v", err)
	}
	// An interrupted call is made again.
	calls := 0
	f.statfs = func(_ string, st *unix.Statfs_t) error {
		if calls++; calls < 3 {
			return unix.EINTR
		}
		return plenty("", st)
	}
	if err := f.Check(); err != nil || calls != 3 {
		t.Errorf("after two interruptions: %v, %d calls", err, calls)
	}
}

// TestFloorOfARegistryReadsItsFilesystem: the guard of a real registry looks
// at the filesystem of the state directory.
func TestFloorOfARegistryReadsItsFilesystem(t *testing.T) {
	r := openRegistry(t)
	if err := r.Floor(1, 1).Check(); err != nil {
		t.Errorf("a floor of one byte and one inode on the test's own filesystem: %v", err)
	}
	if err := r.Floor(math.MaxInt64, 1).Check(); !errors.Is(err, ErrBelowFloor) {
		t.Errorf("a floor no filesystem can meet: %v", err)
	}
	asked := ""
	r.statfs = func(path string, st *unix.Statfs_t) error {
		asked = path
		return unix.Statfs(path, st)
	}
	_ = r.Floor(1, 1).Check()
	if asked != r.Root() {
		t.Errorf("the guard read %q, want the state directory %q", asked, r.Root())
	}
	if _, err := os.Stat(r.Root()); err != nil {
		t.Fatal(err)
	}
}

func TestFloorWatch(t *testing.T) {
	var free atomic.Uint64
	free.Store(1000)
	f := &Floor{root: "/x", minBytes: 500, minInodes: 1, statfs: func(_ string, st *unix.Statfs_t) error {
		*st = unix.Statfs_t{Frsize: 1, Bavail: free.Load(), Files: 10, Ffree: 10}
		return nil
	}}

	// The floor is crossed while the watch runs: one call, then it returns.
	crossed := make(chan error, 4)
	returned := make(chan struct{})
	go func() {
		f.Watch(context.Background(), time.Millisecond, func(err error) { crossed <- err })
		close(returned)
	}()
	select {
	case err := <-crossed:
		t.Fatalf("the watch reported a crossing above the floor: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	free.Store(499)
	select {
	case err := <-crossed:
		if !errors.Is(err, ErrBelowFloor) {
			t.Errorf("the watch reported %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not report the crossing")
	}
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not return after the crossing")
	}
	if len(crossed) != 0 {
		t.Error("the watch reported the crossing more than once")
	}

	// The context ends first: no call.
	free.Store(1000)
	ctx, cancel := context.WithCancel(context.Background())
	returned = make(chan struct{})
	go func() {
		f.Watch(ctx, 0, func(err error) { crossed <- err })
		close(returned)
	}()
	cancel()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not return when its context ended")
	}
	if len(crossed) != 0 {
		t.Errorf("a watch whose context ended reported %v", <-crossed)
	}
}

func TestHuman(t *testing.T) {
	for n, want := range map[uint64]string{
		0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 1536: "1.5 KiB", 1 << 20: "1.0 MiB", 5 << 30: "5.0 GiB",
		1 << 40: "1.0 TiB", math.MaxUint64: "16.0 EiB",
	} {
		if got := human(n); got != want {
			t.Errorf("human(%d) = %q, want %q", n, got, want)
		}
	}
}
