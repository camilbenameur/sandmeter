//go:build linux

package native

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

func TestExecDoesNotStartACancelledCommand(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	missing := filepath.Join(t.TempDir(), "missing")
	s := &Sandbox{b: &Backend{opts: Options{CgroupParent: missing}}, id: "test", stack: &busyFS{}}
	if _, err := s.Exec(ctx, []string{"true"}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

func TestReadStart(t *testing.T) {
	const failure = "init: exec /bin/nothing: no such file or directory"
	for name, tc := range map[string]struct {
		report   string
		started  bool
		setupErr string
	}{
		"the init died":            {"", false, ""},
		"the preparation failed":   {failure, false, failure},
		"the command was executed": {startMark, true, ""},
		"the execve failed":        {startMark + failure, false, failure},
	} {
		if started, setupErr := readStart([]byte(tc.report)); started != tc.started || setupErr != tc.setupErr {
			t.Errorf("%s: started %v, error %q; want %v, %q", name, started, setupErr, tc.started, tc.setupErr)
		}
	}
}

// An init that a limit ended can be gone before the parent has sent its
// configuration: the run goes on to read why, instead of "broken pipe".
func TestSendConfigToAnInitThatIsGone(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	defer w.Close()
	if err := sendConfig(w, initConfig{}); err != nil {
		t.Errorf("no reader left: %v", err)
	}
	w.Close()
	if err := sendConfig(w, initConfig{}); err == nil {
		t.Error("a configuration that could not be written was taken for sent")
	}
}

// The parent can also fail on the network of an init that a limit ended.
func TestWhyThePreparationWasAbandoned(t *testing.T) {
	ctx := context.Background()
	limits := sandbox.Limits{Wall: time.Second}
	failure := errors.New("native: network: no such process")
	if err := abandoned(ctx, false, limits, sandbox.CgroupStats{}, failure); err != failure {
		t.Errorf("no limit was reached: %v, want the failure of the parent", err)
	}
	if err := abandoned(ctx, true, limits, sandbox.CgroupStats{}, failure); err == nil || !strings.Contains(err.Error(), "limits.wall (1s)") {
		t.Errorf("after the time limit: %v, want it to name limits.wall", err)
	}
}

func TestWhyTheCommandDidNotStart(t *testing.T) {
	live := context.Background()
	cancelled, cancel := context.WithCancel(live)
	cancel()
	limits := sandbox.Limits{MemoryBytes: 4 << 20, PIDs: 1, Wall: time.Second}
	crash := []byte("runtime: failed to create new OS thread\nfatal error: newosproc\n")
	for name, tc := range map[string]struct {
		ctx      context.Context
		timedOut bool
		stats    sandbox.CgroupStats
		want     string
	}{
		"time limit":   {live, true, sandbox.CgroupStats{}, "limits.wall (1s)"},
		"memory limit": {live, false, sandbox.CgroupStats{OOMKills: 1}, "limits.memory (4194304 bytes)"},
		"task limit":   {live, false, sandbox.CgroupStats{PIDsMaxHits: 20}, "limits.pids (1)"},
		"cancel":       {cancelled, false, sandbox.CgroupStats{}, "context canceled"},
		"crash":        {live, false, sandbox.CgroupStats{}, `status 2, stderr "runtime: failed to create new OS thread"`},
	} {
		err := notStarted(tc.ctx, tc.timedOut, limits, tc.stats, 2, crash)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want it to say %q", name, err, tc.want)
		}
		if got := errors.Is(err, context.Canceled); got != (name == "cancel") {
			t.Errorf("%s: errors.Is(err, context.Canceled) = %v", name, got)
		}
	}
}
