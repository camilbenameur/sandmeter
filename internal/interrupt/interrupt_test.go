package interrupt

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

const childEnv = "SANDMETER_TEST_INTERRUPT"

// child runs the named test again in a process of its own, with a standard
// output nobody reads, and returns how that process ended.
func child(t *testing.T, name string) error {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	r.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^"+name+"$")
	cmd.Env = append(os.Environ(), childEnv+"=1")
	cmd.Stdout = w
	return cmd.Run()
}

// A command whose output pipe was closed has to live long enough to tear its
// sandbox down.
func TestClosedOutputPipeIsAWriteError(t *testing.T) {
	if os.Getenv(childEnv) != "" {
		_, stop := Context()
		defer stop()
		if _, err := os.Stdout.Write([]byte("x")); !errors.Is(err, syscall.EPIPE) {
			os.Exit(3)
		}
		os.Exit(0)
	}
	if err := child(t, t.Name()); err != nil {
		t.Fatalf("writing to a closed pipe: %v", err)
	}
}

func TestHangupCancels(t *testing.T) {
	if os.Getenv(childEnv) != "" {
		signal.Reset(syscall.SIGHUP)
		ctx, stop := Context()
		defer stop()
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			os.Exit(3)
		}
		select {
		case <-ctx.Done():
			os.Exit(0)
		case <-time.After(30 * time.Second):
			os.Exit(4)
		}
	}
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("SIGHUP is ignored here")
	}
	if err := child(t, t.Name()); err != nil {
		t.Fatalf("SIGHUP: %v", err)
	}
}

// Under nohup a hangup stays ignored.
func TestIgnoredHangupStaysIgnored(t *testing.T) {
	if os.Getenv(childEnv) != "" {
		signal.Ignore(syscall.SIGHUP)
		_, stop := Context()
		defer stop()
		if !signal.Ignored(syscall.SIGHUP) {
			os.Exit(3)
		}
		os.Exit(0)
	}
	if err := child(t, t.Name()); err != nil {
		t.Fatalf("ignored SIGHUP: %v", err)
	}
}
