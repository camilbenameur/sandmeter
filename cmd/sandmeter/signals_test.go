package main

import (
	"context"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/interrupt"
)

const signalHelper = "SANDMETER_TEST_SIGNALS"

// runSignalHelper starts this test binary again as the given helper, with a
// standard output that nobody reads.
func runSignalHelper(t *testing.T, helper string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	r.Close()
	var stderr strings.Builder
	cmd := exec.Command(os.Args[0], "-test.run=^TestSignalHelper$")
	cmd.Env = append(os.Environ(), signalHelper+"="+helper)
	cmd.Stdout, cmd.Stderr = w, &stderr
	if err := cmd.Run(); err != nil {
		t.Errorf("%s: %v\n%s", helper, err, stderr.String())
	}
}

// A broken pipe and a hangup must leave the process alive to stop its
// sandbox, and a command run under nohup must stay immune to the hangup.
func TestSignalsLetTheSandboxBeStopped(t *testing.T) {
	helpers := []string{"broken-pipe", "nohup", "child"}
	// Tests run under nohup pass the ignored hangup on to the helpers, where
	// it rightly cancels nothing.
	if !signal.Ignored(syscall.SIGHUP) {
		helpers = append(helpers, "hangup")
	}
	for _, helper := range helpers {
		runSignalHelper(t, helper)
	}
}

// TestSignalHelper is the body of the processes above, not a test.
func TestSignalHelper(t *testing.T) {
	helper := os.Getenv(signalHelper)
	switch helper {
	case "":
		return
	case "exec":
		// Stands in for the sandbox init: a Go process that execs the command.
		t.Fatal(syscall.Exec("/bin/sh", []string{"sh", "-c",
			`while read -r name value; do if [ "$name" = SigIgn: ]; then echo "$value" >&2; fi; done </proc/$$/status`}, nil))
	case "nohup":
		signal.Ignore(syscall.SIGHUP)
	}
	ctx, stop := interrupt.Context()
	defer stop()
	switch helper {
	case "broken-pipe":
		if _, err := os.Stdout.Write([]byte("x")); err == nil {
			t.Fatal("the write to a pipe without a reader succeeded")
		}
	case "hangup", "nohup":
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			if helper == "nohup" {
				t.Fatal("a hangup cancelled a command that ignored it")
			}
		case <-time.After(500 * time.Millisecond):
			if helper == "hangup" {
				t.Fatal("a hangup did not cancel the command")
			}
		}
	case "child":
		// The sandboxed command must still die of a broken pipe.
		cmd := exec.CommandContext(context.Background(), os.Args[0], "-test.run=^TestSignalHelper$")
		cmd.Env = append(os.Environ(), signalHelper+"=exec")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		mask, err := strconv.ParseUint(strings.TrimSpace(string(out)), 16, 64)
		if err != nil {
			t.Fatalf("%v: %q", err, out)
		}
		if mask&(1<<(syscall.SIGPIPE-1)) != 0 {
			t.Fatalf("the command starts with SIGPIPE ignored (SigIgn %x)", mask)
		}
	}
}
