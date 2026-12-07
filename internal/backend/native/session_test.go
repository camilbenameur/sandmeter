//go:build linux

package native

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/sandbox/sandboxtest"
)

// fakeSession is a session whose release steps are counted and can fail.
type fakeSession struct {
	*session
	closes, removes atomic.Int32
	closeErr        atomic.Pointer[error]
	removeErr       atomic.Pointer[error]
}

func newFakeSession(t *testing.T) *fakeSession {
	t.Helper()
	f := &fakeSession{session: &session{spec: sandboxtest.NewSpec(t)}}
	f.closeLayers = func(context.Context) error {
		f.closes.Add(1)
		if e := f.closeErr.Load(); e != nil {
			return *e
		}
		return nil
	}
	f.removeGroup = func(context.Context) error {
		f.removes.Add(1)
		if e := f.removeErr.Load(); e != nil {
			return *e
		}
		return nil
	}
	return f
}

func TestExecRefusesWhatWasNeverAttempted(t *testing.T) {
	f := newFakeSession(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		argv []string
		opts sandbox.ExecOptions
		want error
	}{
		{"no command", nil, sandbox.ExecOptions{}, sandbox.ErrInvalid},
		{"nul in an argument", []string{"echo", "a\x00"}, sandbox.ExecOptions{}, sandbox.ErrInvalid},
		{"invalid utf-8 in the environment", []string{"true"}, sandbox.ExecOptions{Env: []string{"A=\xff"}}, sandbox.ErrInvalid},
		{"timeout over the wall limit", []string{"true"}, sandbox.ExecOptions{Timeout: 2 * time.Hour}, sandbox.ErrUnsupported},
	} {
		res, err := f.Exec(ctx, tc.argv, tc.opts)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
		if res.Status != "" {
			t.Errorf("%s: a result %+v came with the refusal", tc.name, res)
		}
	}
	// Nothing was built and the session is free again.
	if rc, err := f.beginRun(); err != nil {
		t.Errorf("the session stayed busy after refusals: %v", err)
	} else {
		f.endRun(rc)
	}

	expired, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.Exec(expired, []string{"true"}, sandbox.ExecOptions{}); !errors.Is(err, context.Canceled) {
		t.Errorf("an expired context: %v", err)
	}
}

func TestOneThingAtATime(t *testing.T) {
	f := newFakeSession(t)
	rc, err := f.beginRun()
	if err != nil {
		t.Fatal(err)
	}
	// Commands are never queued.
	if _, err := f.Exec(context.Background(), []string{"true"}, sandbox.ExecOptions{}); !errors.Is(err, sandbox.ErrBusy) {
		t.Errorf("a second Exec: %v, want ErrBusy", err)
	}
	if _, err := f.Snapshot(context.Background()); !errors.Is(err, sandbox.ErrBusy) {
		t.Errorf("Snapshot during a command: %v, want ErrBusy", err)
	}
	if err := f.Restore(context.Background(), sandbox.ImageBase); !errors.Is(err, sandbox.ErrBusy) {
		t.Errorf("Restore during a command: %v, want ErrBusy", err)
	}
	if _, err := f.Layers(); !errors.Is(err, sandbox.ErrBusy) {
		t.Errorf("Layers during a command: %v, want ErrBusy", err)
	}
	f.endRun(rc)
}

func TestStopIsIdempotentAndRetryable(t *testing.T) {
	ctx := context.Background()
	f := newFakeSession(t)
	if err := f.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if f.closes.Load() != 1 || f.removes.Load() != 1 {
		t.Errorf("released %d and %d times, want once each", f.closes.Load(), f.removes.Load())
	}
	// ErrStopped is what every other operation answers once Stop was called.
	if _, err := f.Exec(ctx, []string{"true"}, sandbox.ExecOptions{}); !errors.Is(err, sandbox.ErrStopped) {
		t.Errorf("Exec after Stop: %v", err)
	}
	if _, err := f.Snapshot(ctx); !errors.Is(err, sandbox.ErrStopped) {
		t.Errorf("Snapshot after Stop: %v", err)
	}
	if err := f.Restore(ctx, sandbox.ImageBase); !errors.Is(err, sandbox.ErrStopped) {
		t.Errorf("Restore after Stop: %v", err)
	}
	if _, err := f.Layers(); !errors.Is(err, sandbox.ErrStopped) {
		t.Errorf("Layers after Stop: %v", err)
	}
}

func TestStopRetriesTheCgroupAndRemembersTheLayers(t *testing.T) {
	ctx := context.Background()

	t.Run("the cgroup would not go", func(t *testing.T) {
		f := newFakeSession(t)
		boom := errors.New("the cgroup is busy")
		f.removeErr.Store(&boom)
		if err := f.Stop(ctx); !errors.Is(err, boom) {
			t.Fatalf("first Stop: %v", err)
		}
		f.removeErr.Store(nil)
		if err := f.Stop(ctx); err != nil {
			t.Fatalf("second Stop: %v", err)
		}
		if f.closes.Load() != 1 || f.removes.Load() != 2 {
			t.Errorf("layers closed %d times and cgroup removed %d times, want 1 and 2", f.closes.Load(), f.removes.Load())
		}
	})

	t.Run("the layers would not close", func(t *testing.T) {
		// A tree cannot be closed twice: the failure is returned again, and
		// the other step is not held back by it.
		f := newFakeSession(t)
		boom := errors.New("the overlay is busy")
		f.closeErr.Store(&boom)
		for i := 0; i < 2; i++ {
			if err := f.Stop(ctx); !errors.Is(err, boom) {
				t.Fatalf("Stop %d: %v", i+1, err)
			}
		}
		if f.closes.Load() != 1 {
			t.Errorf("the layers were closed %d times", f.closes.Load())
		}
		if f.removes.Load() != 1 {
			t.Errorf("the cgroup was removed %d times, want once", f.removes.Load())
		}
	})
}

func TestStopEndsARunningCommandAndWaitsForIt(t *testing.T) {
	f := newFakeSession(t)
	rc, err := f.beginRun()
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- f.Stop(context.Background()) }()

	select {
	case <-rc.stop:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not ask the running command to end")
	}
	select {
	case err := <-stopped:
		t.Fatalf("Stop returned (%v) before the command had ended", err)
	case <-time.After(50 * time.Millisecond):
	}
	if f.closes.Load() != 0 {
		t.Error("the layers were closed under a running command")
	}
	f.endRun(rc)
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the command ended")
	}
}

func TestStopGivesUpWithItsContextAndCanBeRepeated(t *testing.T) {
	f := newFakeSession(t)
	rc, err := f.beginRun()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := f.Stop(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Stop with a deadline: %v", err)
	}
	if f.closes.Load() != 0 || f.removes.Load() != 0 {
		t.Error("something was released although the command was still running")
	}
	f.endRun(rc)
	if err := f.Stop(context.Background()); err != nil {
		t.Fatalf("the repeated Stop: %v", err)
	}
	if f.closes.Load() != 1 || f.removes.Load() != 1 {
		t.Errorf("released %d and %d times", f.closes.Load(), f.removes.Load())
	}
}

func TestABrokenSessionRunsNothingMore(t *testing.T) {
	f := newFakeSession(t)
	f.broken = errors.New("the overlay could not be unmounted")
	if _, err := f.Exec(context.Background(), []string{"true"}, sandbox.ExecOptions{}); err == nil {
		t.Error("a command was started on layers that could not be unmounted")
	}
	if _, err := f.Snapshot(context.Background()); err == nil {
		t.Error("a snapshot was taken of layers that could not be unmounted")
	}
	if err := f.Restore(context.Background(), sandbox.ImageBase); err == nil {
		t.Error("a restore was done on layers that could not be unmounted")
	}
	// Stop still releases what it can.
	if err := f.Stop(context.Background()); err != nil {
		t.Errorf("Stop of a broken session: %v", err)
	}
	if f.closes.Load() != 1 {
		t.Error("the layers were not closed")
	}
}
