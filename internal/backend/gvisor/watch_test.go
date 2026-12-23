//go:build linux

package gvisor

import (
	"context"
	"errors"
	"testing"
	"time"
)

var errNotRegistered = errors.New("loading container: file does not exist")

func TestWatchKillsUntilTheCommandEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		name  string
		ctx   context.Context
		wall  time.Duration
		takes int // the kill that works; 0 for none, which leaves force
		want  string
	}{
		{"cancel before the container is registered", ctx, 0, 3, "cancelled"},
		{"wall limit before the container is registered", context.Background(), time.Millisecond, 3, "wall-timeout"},
		{"runsc never kills", ctx, 0, 0, "cancelled"},
	} {
		done := make(chan struct{})
		kills, forced := 0, false
		kill := func() error {
			if kills++; kills != c.takes {
				return errNotRegistered
			}
			close(done)
			return nil
		}
		force := func() error { forced = true; return nil }
		got := watch(c.ctx, c.wall, done, kill, force, time.Millisecond, 50*time.Millisecond)
		if got != c.want || forced != (c.takes == 0) {
			t.Errorf("%s: %q after %d kills, forced %v", c.name, got, kills, forced)
		}
	}
}

// A command that ended on its own was not killed, whatever fired meanwhile.
func TestWatchReportsNoKillThatDidNotHappen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	kill := func() error { close(done); return errNotRegistered }
	force := func() error { t.Error("forced a command that had ended"); return nil }
	if got := watch(ctx, 0, done, kill, force, time.Millisecond, time.Minute); got != "" {
		t.Errorf("killed = %q", got)
	}
}
