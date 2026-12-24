package gvisor

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"time"
)

// A kill that arrives before the container exists does nothing, so the kill
// has to be tried again until the command has ended.
func TestRunKillableRepeatsTheKill(t *testing.T) {
	defer setKillGrace(time.Hour)()
	for name, c := range map[string]struct {
		wall, cancel time.Duration
		timedOut     bool
	}{
		"wall limit": {wall: 10 * time.Millisecond, timedOut: true},
		"cancelled":  {cancel: 200 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if c.cancel > 0 {
				time.AfterFunc(c.cancel, cancel)
			}
			cmd := exec.Command("sleep", "20")
			kills := 0
			start := time.Now()
			timedOut, waitErr, err := runKillable(ctx, cmd, c.wall, func() {
				// The first two find no container.
				if kills++; kills > 2 {
					_ = cmd.Process.Kill()
				}
			}, func() { t.Error("forced within the grace") })
			if err != nil {
				t.Fatal(err)
			}
			if took := time.Since(start); took > 10*time.Second || waitErr == nil {
				t.Fatalf("the command ran for %v and ended with %v", took, waitErr)
			}
			if timedOut != c.timedOut {
				t.Errorf("timedOut = %v, want %v", timedOut, c.timedOut)
			}
		})
	}
}

func setKillGrace(d time.Duration) (restore func()) {
	old := killGrace
	killGrace = d
	return func() { killGrace = old }
}

// A kill that never ends the command is backed by force, but not at once: the
// command is first given the time to end with its own status.
func TestRunKillableForcesOnlyAfterTheGrace(t *testing.T) {
	defer setKillGrace(500 * time.Millisecond)()
	cmd := exec.Command("sleep", "20")
	var first, forced time.Time
	_, waitErr, err := runKillable(context.Background(), cmd, 10*time.Millisecond, func() {
		if first.IsZero() {
			first = time.Now()
		}
	}, func() {
		forced = time.Now()
		_ = cmd.Process.Kill()
	})
	if err != nil || waitErr == nil || forced.IsZero() {
		t.Fatalf("err %v, wait %v, forced %v", err, waitErr, !forced.IsZero())
	}
	if after := forced.Sub(first); after < killGrace {
		t.Errorf("forced %v after the first kill, want at least %v", after, killGrace)
	}
}

func TestRunKillableStartsNothingOnceCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cmd := exec.Command("sleep", "20")
	kill := func() { _ = cmd.Process.Kill() }
	_, _, err := runKillable(ctx, cmd, 0, kill, kill)
	if !errors.Is(err, context.Canceled) || cmd.Process != nil {
		t.Fatalf("err = %v, started = %v", err, cmd.Process != nil)
	}
}
