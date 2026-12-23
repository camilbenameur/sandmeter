//go:build linux

package gvisor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/layers"
)

func TestAFailedStopCanBeRetried(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs an unmount that is refused, which root's are not")
	}
	ctx := context.Background()
	s := &Sandbox{b: &Backend{opts: Options{StateDir: t.TempDir()}}, stack: &layers.Stack{}}
	nullNetns := filepath.Join(s.b.opts.StateDir, "runsc", "null-netns")
	if err := os.MkdirAll(nullNetns, 0o700); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.Stop(ctx); err == nil {
			t.Fatal("the refused unmount was not reported")
		}
	}
	if _, err := s.Exec(ctx, []string{"true"}); err == nil {
		t.Error("Exec was accepted after Stop")
	}
	if err := os.Remove(nullNetns); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestExecDoesNotStartACancelledCommand(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Sandbox{b: &Backend{}, dir: filepath.Join(t.TempDir(), "missing"), stack: &layers.Stack{}}
	if _, err := s.Exec(ctx, []string{"true"}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}
