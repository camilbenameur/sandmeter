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
// three words for what runsc writes in its logs: "fails MESSAGE", "warns
// MESSAGE" and "ends WAIT-STATUS".
const fakeRunsc = `#!/bin/sh
for a in "$@"; do
	case "$before" in
	--log) log=$a ;;
	--debug-log) debug=$a ;;
	--panic-log) panic=$a ;;
	esac
	case "$a" in run | kill) sub=$a ;; esac
	before=$a
done
echo "$@" > "$0.$sub"
fails() {
	echo "$1" >&2
	printf '{"msg":"%s","level":"error","time":"2026-12-29T10:00:00Z"}' "$1" >> "${log:-/dev/null}"
}
warns() { echo "W1229 10:00:00.000000       1 sandbox.go:1] $1" >> "${debug:-/dev/null}"; }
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

// runsc ends with the status of its Sentry when it lost it.
func TestADeadSentryIsAnError(t *testing.T) {
	const lost = `warns 'Wait RPC to container "test-1" failed: EOF. Will try waiting on the sandbox process instead.'; `
	for name, c := range map[string]struct {
		body, pids string
		wantErr    string
		want       int
	}{
		"killed":                        {body: lost + `ends 9; exit 137`, wantErr: "signal 9"},
		"crashed":                       {body: lost + `echo 'fatal error: sentry bug' >> "${panic:-/dev/null}"; ends 512; exit 2`, wantErr: "fatal error: sentry bug"},
		"at the task limit":             {body: lost + `echo 'runtime: failed to create new OS thread' >> "${panic:-/dev/null}"; ends 512; exit 2`, pids: "max 5", want: 2},
		"ended before the wait, with 0": {body: lost + `echo 'a warning' >> "${panic:-/dev/null}"; ends 0; exit 0`},
		"ended before the wait, with 2": {body: lost + `ends 512; exit 2`, want: 2},
	} {
		t.Run(name, func(t *testing.T) {
			group := map[string]string{}
			if c.pids != "" {
				group["pids.events"] = c.pids
			}
			_, res, err := startFake(t, t.Context(), c.body, 0, group)
			switch {
			case c.wantErr == "" && (err != nil || res.ExitCode != c.want):
				t.Errorf("exit %d, error %v, want exit %d", res.ExitCode, err, c.want)
			case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
				t.Errorf("exit %d, error %v, want %q", res.ExitCode, err, c.wantErr)
			}
		})
	}
}

func TestTheLastOutputIsQuotedPastTheOutputLimit(t *testing.T) {
	// More than the 1 MiB that startFake keeps, then what runsc says last.
	const body = `head -c 1100000 /dev/zero | tr '\0' x >&2; echo >&2; echo 'panic: runsc gave up' >&2; exit 2`
	_, res, err := startFake(t, t.Context(), body, 0, nil)
	if err == nil || !strings.Contains(err.Error(), "panic: runsc gave up") {
		t.Errorf("error does not quote the last line: %v", err)
	}
	if !res.StderrTruncated || len(res.Stderr) != 1<<20 {
		t.Errorf("stderr: %d bytes, truncated %v", len(res.Stderr), res.StderrTruncated)
	}
}

// The debug log is the one of "runsc run" alone: the Sentry writes to its own
// as long as the command makes it work.
func TestTheDebugLogIsThatOfRunscRunAlone(t *testing.T) {
	fake, _, err := startFake(t, t.Context(), `ends 0; exit 0`, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	args, err := os.ReadFile(fake + ".run")
	if err != nil || !strings.Contains(string(args), "--debug-command run ") {
		t.Errorf("runsc run was given %q (%v)", args, err)
	}
}

func TestTheEndOfALongDebugLogIsRead(t *testing.T) {
	const body = `head -c 200000 /dev/zero | tr '\0' x >> "$debug"; echo >> "$debug"; ends 768; exit 3`
	_, res, err := startFake(t, t.Context(), body, 0, nil)
	if err != nil || res.ExitCode != 3 {
		t.Errorf("exit %d, error %v, want exit 3", res.ExitCode, err)
	}
}

func TestNoMoreThan64KiBOfALogIsRead(t *testing.T) {
	bundle := t.TempDir()
	data := "first" + strings.Repeat("x", 100<<10) + "last"
	if err := os.WriteFile(filepath.Join(bundle, debugLog), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, end := range []bool{false, true} {
		got, err := readPart(bundle, debugLog, end)
		if err != nil || len(got) != 64<<10 {
			t.Errorf("end %v: %d bytes, error %v", end, len(got), err)
		}
	}
}

func TestAMessageOfRunscIsOneShortLine(t *testing.T) {
	// The \n and \u001b are for the JSON of the log to decode.
	const body = `fails 'first\nsecond\u001b[31m'"$(head -c 5000 /dev/zero | tr '\0' x)"; exit 128`
	_, _, err := startFake(t, t.Context(), body, 0, nil)
	if err == nil {
		t.Fatal("no error")
	}
	msg := err.Error()
	if len(msg) > 1100 || strings.ContainsAny(msg, "\n\x1b") || !strings.Contains(msg, "first second [31m") {
		t.Errorf("error of %d bytes: %.80q", len(msg), msg)
	}
}
