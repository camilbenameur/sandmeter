//go:build integration

package state

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// The tests of this file start the real re-execution of
// EnterPrivateMountNS, which the tests of its decisions do not: a helper is
// started in the mount namespace of the host (through nsenter, since this
// test binary is itself in a namespace of its own), calls
// EnterPrivateMountNS, and the process it starts in a new namespace does
// what SANDMETER_STATE_ROOT_TEST_MODE says.

// enterHelperProcess starts the helper in the mount namespace of the host
// with the given mode, standard input and output as pipes, and kills it when
// the test ends.
type enterHelperProcess struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	out    <-chan string
	stderr *strings.Builder
}

func startEnterHelper(t *testing.T, mode string) *enterHelperProcess {
	t.Helper()
	testhost.Require(t, testhost.Root)
	testhost.AssertClean(t)
	nsenter, err := exec.LookPath("nsenter")
	if err != nil {
		t.Fatalf("this test needs nsenter (util-linux) to start a process in the mount namespace of the host: %v", err)
	}
	cmd := exec.Command(nsenter, "--mount=/proc/1/ns/mnt", "--", publicCopy(t), "-test.run=NONE")
	cmd.Env = append(os.Environ(), rootHelperEnv+"=enter", "SANDMETER_STATE_ROOT_TEST_MODE="+mode)
	h := &enterHelperProcess{cmd: cmd, stderr: &strings.Builder{}}
	cmd.Stderr = h.stderr
	if h.stdin, err = cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h.out = lines(stdout)
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	return h
}

// expect reads lines until one starts with prefix and returns the rest of it.
func (h *enterHelperProcess) expect(t *testing.T, prefix string) string {
	t.Helper()
	var seen []string
	for {
		line, ok := nextLine(h.out)
		if !ok {
			_ = h.cmd.Process.Kill()
			t.Fatalf("no line starting with %q within %v; seen %q\nstandard error:\n%s", prefix, helperTimeout, seen, h.stderr.String())
		}
		seen = append(seen, line)
		if rest, found := strings.CutPrefix(line, prefix); found {
			return rest
		}
	}
}

// wait waits for the helper to end, and returns its exit status, 128 plus the
// signal when a signal ended it.
func (h *enterHelperProcess) wait(t *testing.T) int {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- h.cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(helperTimeout):
		_ = h.cmd.Process.Kill()
		t.Fatalf("the helper did not end within %v\nstandard error:\n%s", helperTimeout, h.stderr.String())
	}
	if ws, ok := h.cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return h.cmd.ProcessState.ExitCode()
}

// TestRootEnterPrivateMountNSStartsTheProgramAgain: a process in the host's
// mount namespace that calls EnterPrivateMountNS leaves with the status of
// the process it started in a new namespace, which is another process, in
// another namespace, with the same standard streams.
func TestRootEnterPrivateMountNSStartsTheProgramAgain(t *testing.T) {
	t.Run("the exit status", func(t *testing.T) {
		h := startEnterHelper(t, "exit7")
		if got := h.expect(t, ""); !strings.HasSuffix(got, " private=false") {
			t.Fatalf("the helper started in a private namespace already (%q): the test would prove nothing", got)
		}
		before := strings.Fields(h.expect(t, ""))
		if len(before) != 2 || before[1] != "private=true" {
			t.Fatalf("the second line, from the process in the new namespace, is %q, want its pid and private=true", before)
		}
		if got := h.wait(t); got != 7 {
			t.Errorf("the helper exited with %d, want 7: the status of the process in the new namespace", got)
		}
	})

	t.Run("a different process and the standard streams", func(t *testing.T) {
		h := startEnterHelper(t, "echo")
		first := strings.Fields(h.expect(t, ""))
		second := strings.Fields(h.expect(t, ""))
		if len(first) != 2 || len(second) != 2 || first[0] == second[0] {
			t.Fatalf("the process ids before and after: %q and %q, want two different ones", first, second)
		}
		if _, err := fmt.Fprintln(h.stdin, "hello through the supervisor"); err != nil {
			t.Fatal(err)
		}
		if got := h.expect(t, "echo: "); got != "hello through the supervisor" {
			t.Errorf("the line that came back: %q", got)
		}
		if got := h.wait(t); got != 0 {
			t.Errorf("the helper exited with %d, want 0", got)
		}
	})

	t.Run("what the new process inherits", func(t *testing.T) {
		h := startEnterHelper(t, "inherit")
		got := h.expect(t, "inherit ")
		if want := `fd="/dev/null" guard=""`; got != want {
			t.Errorf("the new process reports %q, want %q: a descriptor that is not close-on-exec passes to it, and the variable that marks it is removed before EnterPrivateMountNS returns", got, want)
		}
		if code := h.wait(t); code != 0 {
			t.Errorf("the helper exited with %d, want 0", code)
		}
	})

	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(sig.String()+" reaches the process in the new namespace", func(t *testing.T) {
			h := startEnterHelper(t, "wait")
			h.expect(t, "ready")
			// Sent to the supervisor alone: only a relay can bring it to the
			// process that waits, which does not handle it and so dies of it.
			if err := h.cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			if got := h.wait(t); got != 128+int(sig) {
				t.Errorf("the helper exited with %d, want %d: 128 plus the signal, the death of the process it supervised", got, 128+int(sig))
			}
		})
	}

	t.Run("the process in the new namespace does not outlive the supervisor", func(t *testing.T) {
		h := startEnterHelper(t, "wait")
		h.expect(t, "") // the supervisor's own line
		second := strings.Fields(h.expect(t, ""))
		if len(second) != 2 {
			t.Fatalf("the line of the process in the new namespace is %q, want its pid and private=true", second)
		}
		childPID, err := strconv.Atoi(second[0])
		if err != nil || childPID == h.cmd.Process.Pid {
			t.Fatalf("pid of the process in the new namespace: %q (%v), supervisor %d", second[0], err, h.cmd.Process.Pid)
		}
		h.expect(t, "ready")
		if err := h.cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = h.cmd.Wait()
		if !gone(childPID, 15*time.Second) {
			_ = syscall.Kill(childPID, syscall.SIGKILL)
			t.Errorf("the process in the new namespace, %d, is still there after its supervisor was killed: Pdeathsig does not work", childPID)
		}
	})
}
