//go:build linux

package gvisor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

// fakeRunsc stands in for runsc. Its "run" does what the test says, with
// two words for what runsc writes in its logs: "fails MESSAGE" and "ends
// WAIT-STATUS".
const fakeRunsc = `#!/bin/sh
for a in "$@"; do
	case "$before" in
	--log) log=$a ;;
	--debug-log) debug=$a ;;
	esac
	case "$a" in run | kill) sub=$a ;; esac
	before=$a
done
echo "$@" > "$0.$sub"
fails() {
	echo "$1" >&2
	printf '{"msg":"%s","level":"error","time":"2026-12-29T10:00:00Z"}' "$1" >> "${log:-/dev/null}"
}
ends() { echo "I1229 10:00:00.000000       1 cli.go:1] Exiting with status: $1" >> "${debug:-/dev/null}"; }
if [ "$sub" = kill ]; then
	kill -9 "$(cat "$0.pid")"
	exit
fi
`

// startFake runs the body as "runsc run", in a group whose files are those of
// a quiet command except for the ones given. It returns the path of the fake
// too, next to which each sub-command leaves its arguments.
func startFake(t *testing.T, ctx context.Context, body string, wall time.Duration, group map[string]string) (string, sandbox.Result, error) {
	t.Helper()
	fake := filepath.Join(t.TempDir(), "runsc")
	if err := os.WriteFile(fake, []byte(fakeRunsc+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cg := &cgroup.Group{Path: t.TempDir()}
	for name, data := range map[string]string{"memory.events": "oom_kill 0", "cpu.stat": "usage_usec 1", "pids.events": "max 0"} {
		if v, ok := group[name]; ok {
			data = v
		}
		if err := os.WriteFile(filepath.Join(cg.Path, name), []byte(data+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := &Sandbox{b: &Backend{opts: Options{OutputLimit: 1 << 20}, path: fake}, spec: sandbox.Spec{Limits: sandbox.Limits{Wall: wall}}}
	res, err := s.runRunsc(ctx, []string{"--root", "/state"}, t.TempDir(), "test-1", cg)
	return fake, res, err
}

func TestAFailureOfRunscIsAnError(t *testing.T) {
	for name, c := range map[string]struct {
		body string
		want []string
	}{
		"logged":             {`fails 'starting container: failed to load /nosuch'; exit 128`, []string{"failed to load /nosuch"}},
		"logged twice":       {`fails 'the gofer failed'; fails 'the sandbox failed'; exit 128`, []string{"the gofer failed", "the sandbox failed"}},
		"logged, not JSON":   {`echo oops >> "${log:-/dev/null}"; ends 0`, []string{"runsc failed"}},
		"before its logs":    {`echo 'flag provided but not defined: -log' >&2; exit 2`, []string{"status 2", "flag provided but not defined: -log"}},
		"killed":             {`kill -9 $$`, []string{"status 137"}},
		"without a trace":    {`exit 0`, []string{"status 0"}},
		"status of a string": {`echo 'Exiting with status: 0' >&2; exit 0`, []string{"status 0"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, res, err := startFake(t, t.Context(), "echo printed; "+c.body, 0, nil)
			if err == nil {
				t.Fatalf("no error, exit %d, killed %q", res.ExitCode, res.Killed)
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not say %q", err, want)
				}
			}
			if string(res.Stdout) != "printed\n" {
				t.Errorf("stdout %q was not kept", res.Stdout)
			}
		})
	}
}

func TestTheStatusOfTheCommandIsKept(t *testing.T) {
	for name, c := range map[string]struct {
		body string
		want int
	}{
		"0":   {`ends 0; exit 0`, 0},
		"2":   {`ends 512; exit 2`, 2},
		"128": {`ends 32768; exit 128`, 128},
		"137": {`ends 9; exit 137`, 137},
		"a command that imitates runsc": {
			`echo '{"msg":"failed","level":"error"}' >&2; echo 'FATAL ERROR: failed' >&2; ends 1792; exit 7`, 7},
	} {
		t.Run(name, func(t *testing.T) {
			_, res, err := startFake(t, t.Context(), c.body, 0, nil)
			if err != nil || res.ExitCode != c.want || res.Killed != "" {
				t.Errorf("exit %d, killed %q, error %v, want exit %d", res.ExitCode, res.Killed, err, c.want)
			}
		})
	}
}

// What the sandbox did to the command comes before what runsc says of it: a
// runsc whose container is killed can report that as a failure.
func TestALimitIsNotAFailureOfRunsc(t *testing.T) {
	const wait = `echo $$ > "$0.pid"; exec sleep 20`
	t.Run("oom", func(t *testing.T) {
		_, res, err := startFake(t, t.Context(), `fails 'the sandbox is gone'; exit 128`, 0, map[string]string{"memory.events": "oom_kill 1"})
		if err != nil || res.Killed != "oom" {
			t.Errorf("killed %q, error %v", res.Killed, err)
		}
	})
	t.Run("wall limit", func(t *testing.T) {
		fake, res, err := startFake(t, t.Context(), `fails 'the sandbox is gone'; `+wait, 500*time.Millisecond, nil)
		if err != nil || res.Killed != "wall-timeout" {
			t.Errorf("killed %q, error %v", res.Killed, err)
		}
		// The logs are those of the one process whose end is read.
		args, err := os.ReadFile(fake + ".kill")
		if err != nil || strings.Contains(string(args), "log") {
			t.Errorf("runsc kill was given %q (%v)", args, err)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// Not before runsc has started: a call cancelled earlier is an error.
		time.AfterFunc(500*time.Millisecond, cancel)
		_, res, err := startFake(t, ctx, `fails 'the sandbox is gone'; `+wait, 0, nil)
		if err != nil || res.Killed != "cancelled" {
			t.Errorf("killed %q, error %v", res.Killed, err)
		}
	})
}
