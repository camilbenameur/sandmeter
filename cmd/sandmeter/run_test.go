package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/engine"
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
