//go:build integration && linux

package native_test

import (
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// These tests were written to run on the root job of the CI and were not run
// where they were written.

// A command can make process 1 crash with a fault signal queued by
// rt_sigqueueinfo, which the Go runtime takes for a real fault. That is a
// known limit: the sandbox ends, and the command chose how. What it must not
// get is a dump of the init's goroutines, which would show it the host's
// binary: the init's standard error is the command's.
func TestAFaultSignalQueuedToTheInitShowsNoDump(t *testing.T) {
	r := newRig(t)
	sb := r.start(nil)
	res, out := helper(t, sb, sandbox.ExecOptions{Timeout: 30 * time.Second}, "sigqueue-init")
	if !strings.HasPrefix(out.out.String(), "sent") {
		t.Fatalf("the helper's call answered %q: the filter refuses it, and the test proves nothing", out.out.String())
	}
	for _, leak := range []string{"goroutine ", ".go:", "runtime."} {
		if strings.Contains(out.err.String(), leak) || strings.Contains(out.out.String(), leak) {
			t.Errorf("the command's output holds %q: the init printed a dump\nstderr: %s", leak, out.err.String())
		}
	}
	// Whatever happened to the init, the command did not end by itself, and
	// the result says that something other than the command ended it.
	if res.Status == sandbox.StatusExited {
		t.Errorf("result %s exit %d: a command that sleeps an hour cannot have exited", res.Status, res.ExitCode)
	}
	t.Logf("the init's end: status %s, reason %q, error %q", res.Status, res.KillReason, res.Error)
	// The session is not damaged.
	res, _ = helper(t, sb, sandbox.ExecOptions{}, "exit", "0")
	wantExited(t, res, 0)
}
