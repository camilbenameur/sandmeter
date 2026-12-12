package hostprobe

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestRunWaitsForAnAbandonedTrialToUndoItself: a mount trial cut at its
// deadline is not stopped by being abandoned. Run must not return, and the
// worker go on to its first session, while the trial is still unmounting
// below the state directory.
func TestRunWaitsForAnAbandonedTrialToUndoItself(t *testing.T) {
	f := newFake()
	o := f.options()
	o.timeout = 40 * time.Millisecond
	o.drain = 5 * time.Second
	var cleaned atomic.Bool
	// The trial sees its context end, then spends longer on its cleanup than
	// the grace the check has to answer.
	slow := func(ctx context.Context) {
		<-ctx.Done()
		time.Sleep(grace + 150*time.Millisecond)
		cleaned.Store(true)
	}
	o.host.MountOverlay = func(ctx context.Context, _ string) (MountReadBack, error) {
		slow(ctx)
		return MountReadBack{}, ctx.Err()
	}

	r := runOptions(t, o)
	if !cleaned.Load() {
		t.Error("Run returned while the trial was still undoing itself")
	}
	c := want(t, r, CheckOverlay, Unknown, "did not finish within")
	if c.Detail != "the check did not finish within 40ms" {
		t.Errorf("the check of a trial that finished while it was waited for says %q", c.Detail)
	}
}

// TestAbandonedTrialThatNeverEndsIsSaid: where the trial cannot be waited
// for, the check says so, since nobody else would report what it leaves.
func TestAbandonedTrialThatNeverEndsIsSaid(t *testing.T) {
	f := newFake()
	o := f.options()
	o.timeout = 40 * time.Millisecond
	o.drain = 100 * time.Millisecond
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	o.host.MountTmpfsUpper = func(context.Context, string) error {
		<-release
		return nil
	}
	// A read-only check that is stuck is not a mount trial: nothing waits
	// for it and nothing is said about a scratch directory.
	o.host.SeccompAction = func(uint32) error {
		<-release
		return nil
	}

	start := time.Now()
	r := runOptions(t, o)
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the run took %v", took)
	}
	want(t, r, CheckTmpfsUpper, Unknown, "did not finish within", "still running when the probe returned", "scratch directory")
	c := r.Lookup(CheckSeccomp)
	if c.Outcome != Unknown || c.Detail != "the check did not finish within 40ms" {
		t.Errorf("a stuck read-only check: %s, %q", c.Outcome, c.Detail)
	}
	// The other trial finished and is not blamed.
	want(t, r, CheckOverlay, Yes)
}
