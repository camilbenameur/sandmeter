package main

import (
	"bytes"
	"errors"
	"strings"
	"syscall"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, syscall.ENOSPC }

// A caller who redirects the output of run has to learn that it is incomplete.
func TestWriteOutputSaysWhatWasCut(t *testing.T) {
	var out, errb bytes.Buffer
	err := writeOutput(&out, &errb, sandbox.Result{Stdout: []byte("abc"), StdoutTruncated: true})
	if err != nil || out.String() != "abc" {
		t.Fatalf("err %v, stdout %q", err, out.String())
	}
	if want := "stdout was cut: only its first 3 bytes"; !strings.Contains(errb.String(), want) {
		t.Errorf("stderr %q does not say %q", errb.String(), want)
	}
	if strings.Contains(errb.String(), "stderr was cut") {
		t.Errorf("stderr was not cut: %q", errb.String())
	}
}

func TestWriteOutputReturnsWriteErrors(t *testing.T) {
	var errb bytes.Buffer
	err := writeOutput(fullDisk{}, &errb, sandbox.Result{Stdout: []byte("abc")})
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunStatusWhenTheOutputIsLost(t *testing.T) {
	var errb bytes.Buffer
	if err := runStatus(0, "", syscall.ENOSPC, &errb); !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("a command that succeeded, output lost: %v", err)
	}
	var ex exitError
	if err := runStatus(7, "", syscall.ENOSPC, &errb); !errors.As(err, &ex) || ex.code != 7 {
		t.Errorf("the command's status is not kept: %v", err)
	}
	if !strings.Contains(errb.String(), syscall.ENOSPC.Error()) {
		t.Errorf("the lost output is not said: %q", errb.String())
	}
}
