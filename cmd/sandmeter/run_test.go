package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/engine"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/receipt"
)

type stubRun struct {
	runErr, stopErr error
	stops           int
}

func (s *stubRun) Run(context.Context, []string) (engine.Output, error) {
	return engine.Output{}, s.runErr
}

func (s *stubRun) Stop(context.Context) error {
	s.stops++
	return s.stopErr
}

func TestRunThenStopReportsAFailedStop(t *testing.T) {
	for _, runErr := range []error{nil, errors.New("exec failed")} {
		s := &stubRun{runErr: runErr, stopErr: errors.New("device busy")}
		var stderr strings.Builder
		_, err := runThenStop(context.Background(), s, []string{"true"}, &stderr)
		if !errors.Is(err, runErr) || s.stops != 1 {
			t.Errorf("err %v (want %v), %d stops", err, runErr, s.stops)
		}
		if !strings.Contains(stderr.String(), "stop sandbox: device busy") {
			t.Errorf("stderr %q does not report the failed stop", stderr.String())
		}
	}
}

// TestRunExitsWithTheStatusOfTheCommand: a script or an agent reads the status
// of "sandmeter run" as the status of what it ran, and the receipt signs it.
func TestRunExitsWithTheStatusOfTheCommand(t *testing.T) {
	for _, status := range []int{0, 7} {
		standInHome(t, sandbox.Result{ExitCode: status})
		out := filepath.Join(t.TempDir(), "receipt.json")
		code, _, stderr := runCLI("run", "-q", "-image", standInImage, "-receipt", out, "--", "false")
		if code != status {
			t.Fatalf("exit %d, want %d; stderr:\n%s", code, status, stderr)
		}
		pub, err := receipt.LoadPublicKey(keyPath() + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := receipt.Verify(data, pub)
		if err != nil {
			t.Fatal(err)
		}
		if rec.ExitCode != status {
			t.Errorf("the receipt says exit %d, want %d", rec.ExitCode, status)
		}
	}
}
