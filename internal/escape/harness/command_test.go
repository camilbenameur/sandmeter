package harness

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/client"
	"github.com/camilbenameur/sandmeter/internal/exit"
)

func TestCommandSaysItIsNotBuiltYet(t *testing.T) {
	called := false
	var connect client.Connect = func(context.Context) (client.Client, error) {
		called = true
		return nil, errors.New("must not be called")
	}
	var stdout, stderr bytes.Buffer
	status := Command(context.Background(), connect, []string{"-image", "x"}, &stdout, &stderr)
	if status != exit.HostCannotRun {
		t.Errorf("status %d, want %d", status, exit.HostCannotRun)
	}
	if !strings.Contains(stderr.String(), "the escape harness for the service is not built in this version") {
		t.Errorf("stderr %q", stderr.String())
	}
	if stdout.Len() != 0 || called {
		t.Errorf("stdout %q, connect called %v: nothing was to be done", stdout.String(), called)
	}
}
