//go:build linux

package gvisor

import (
	"testing"
	"time"
)

// A kill that arrives before the container exists does nothing: it is asked
// again until the run is gone, and the processes are then left alone.
func TestStopRunAsksUntilTheRunIsGone(t *testing.T) {
	gone := make(chan struct{})
	asked, forced := 0, false
	stopRun(gone, time.Millisecond, 100, func() {
		if asked++; asked == 3 {
			close(gone)
		}
	}, func() { forced = true })
	if asked != 3 || forced {
		t.Errorf("asked %d times, forced %v; want 3 and no force", asked, forced)
	}
}

func TestStopRunForcesARunThatStays(t *testing.T) {
	asked, forced := 0, 0
	stopRun(make(chan struct{}), time.Millisecond, 4, func() { asked++ }, func() { forced++ })
	if asked != 4 || forced != 1 {
		t.Errorf("asked %d times, forced %d times; want 4 and 1", asked, forced)
	}
}
