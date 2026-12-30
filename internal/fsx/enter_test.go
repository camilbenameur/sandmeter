//go:build linux

package fsx

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

// nsHost is a mountNSHost whose answers the test sets and whose calls it
// records.
type nsHost struct {
	own        bool
	euid       int
	private    bool
	privateErr error
	guard      string
	pid        int
	listenPID  string
	slaveErr   error
	reexecCode int
	reexecErr  error

	calls []string
	exit  *int
}

func (n *nsHost) host() mountNSHost {
	return mountNSHost{
		own:     n.own,
		euid:    func() int { return n.euid },
		private: func() (bool, error) { n.calls = append(n.calls, "private"); return n.private, n.privateErr },
		getenv: func(key string) string {
			switch key {
			case guardEnv:
				return n.guard
			case "LISTEN_PID":
				return n.listenPID
			}
			return ""
		},
		pid:       func() int { return n.pid },
		unsetenv:  func(key string) error { n.calls = append(n.calls, "unsetenv "+key); return nil },
		makeSlave: func() error { n.calls = append(n.calls, "slave"); return n.slaveErr },
		reexec:    func() (int, error) { n.calls = append(n.calls, "reexec"); return n.reexecCode, n.reexecErr },
		exit:      func(code int) { n.calls = append(n.calls, "exit"); n.exit = &code },
	}
}

func TestEnterPrivateMountNS(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		name      string
		h         nsHost
		wantCalls string
		wantErr   string // a part of the error, or empty for nil
		wantExit  int    // -1: no exit
	}{
		{name: "not root: nothing to do, and nothing is even looked at",
			h: nsHost{euid: 1000}, wantExit: -1},
		{name: "root, already in a namespace of its own: cut the propagation, which may be shared",
			h: nsHost{private: true}, wantCalls: "private slave", wantExit: -1},
		{name: "own namespace asked in one that is not the host's: a new one, and the caller's is left as it is",
			h: nsHost{own: true, private: true, reexecCode: 3}, wantCalls: "private reexec exit", wantExit: 3},
		{name: "own namespace asked in the host's",
			h: nsHost{own: true}, wantCalls: "private reexec exit", wantExit: 0},
		{name: "own namespace asked, the second process: cut the propagation and go on",
			h: nsHost{own: true, guard: "1", private: true}, wantCalls: "private slave unsetenv " + guardEnv, wantExit: -1},
		{name: "own namespace asked by a plain user: nothing to do",
			h: nsHost{own: true, euid: 1000}, wantExit: -1},
		{name: "root in a namespace of its own that cannot be cut from the host's",
			h: nsHost{private: true, slaveErr: boom}, wantCalls: "private slave", wantErr: "boom", wantExit: -1},
		{name: "started by socket activation in the host's namespace: no new process id",
			h: nsHost{pid: 42, listenPID: "42"}, wantCalls: "private", wantErr: "PrivateMounts=yes", wantExit: -1},
		{name: "socket activation of another process: not ours to refuse",
			h: nsHost{pid: 42, listenPID: "43", reexecCode: 0}, wantCalls: "private reexec exit", wantExit: 0},
		{name: "socket activation in a namespace the unit made: nothing to restart",
			h: nsHost{pid: 42, listenPID: "42", private: true}, wantCalls: "private slave", wantExit: -1},
		{name: "root in the host's namespace: start again in a new one and leave with its status",
			h: nsHost{reexecCode: 7}, wantCalls: "private reexec exit", wantExit: 7},
		{name: "the new process cannot be started",
			h: nsHost{reexecErr: boom}, wantCalls: "private reexec", wantErr: "boom", wantExit: -1},
		{name: "the second process, in its new namespace: cut the propagation and go on",
			h: nsHost{guard: "1", private: true}, wantCalls: "private slave unsetenv " + guardEnv, wantExit: -1},
		{name: "the second process finds itself in the host's namespace: an error, never a third process",
			h: nsHost{guard: "1"}, wantCalls: "private", wantErr: "finds itself in the host's", wantExit: -1},
		{name: "the second process cannot cut the propagation",
			h: nsHost{guard: "1", private: true, slaveErr: boom}, wantCalls: "private slave", wantErr: "boom", wantExit: -1},
		{name: "root cannot tell which namespace it is in",
			h: nsHost{privateErr: boom}, wantCalls: "private", wantErr: "boom", wantExit: -1},
		{name: "the second process cannot tell either",
			h: nsHost{guard: "1", privateErr: boom}, wantCalls: "private", wantErr: "boom", wantExit: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.h
			err := enterPrivateMountNS(h.host())
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("error %v, want nil", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("error %v, want one that says %q", err, tc.wantErr)
			}
			if got := strings.Join(h.calls, " "); got != tc.wantCalls {
				t.Errorf("calls %q, want %q", got, tc.wantCalls)
			}
			switch {
			case tc.wantExit == -1 && h.exit != nil:
				t.Errorf("the process exited with %d", *h.exit)
			case tc.wantExit != -1 && (h.exit == nil || *h.exit != tc.wantExit):
				t.Errorf("exit %v, want %d", h.exit, tc.wantExit)
			}
		})
	}
}

const againEnv = "SANDMETER_TEST_RUN_AGAIN"

// runAgainHelper is this test binary as the program that is started again,
// without a new namespace, which needs root. The first process hands over at
// once. The second says which signals it ignores and waits for one:
//
//	die   the signals keep their default action
//	catch the signal is reported, and the status is 7
func runAgainHelper(mode string) int {
	if os.Getenv(guardEnv) == "" {
		code, err := runAgain(0)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return code
	}
	got := make(chan os.Signal, 1)
	if mode == "catch" {
		signal.Notify(got, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM)
	}
	fmt.Printf("ready hup-ignored=%v leader=%v\n", signal.Ignored(syscall.SIGHUP), syscall.Getpgrp() == os.Getpid())
	select {
	case s := <-got:
		fmt.Println("got", s)
		return 7
	case <-time.After(30 * time.Second):
		return 3
	}
}

type runningAgain struct {
	cmd *exec.Cmd
	out *bufio.Reader
}

// startRunAgain starts the helper and waits for its second process.
func startRunAgain(t *testing.T, mode, ready string, before ...string) runningAgain {
	t.Helper()
	argv := append(before, os.Args[0])
	r := runningAgain{cmd: exec.Command(argv[0], argv[1:]...)}
	r.cmd.Env = append(os.Environ(), againEnv+"="+mode)
	r.cmd.Stderr = os.Stderr
	stdout, err := r.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.cmd.Process.Kill() })
	r.out = bufio.NewReader(stdout)
	if line, err := r.out.ReadString('\n'); err != nil || line != ready+"\n" {
		t.Fatalf("the new process said %q, %v, want %q", line, err, ready)
	}
	return r
}

// send signals the first process alone and returns what the second printed
// and the status of the first.
func (r runningAgain) send(t *testing.T, sig os.Signal) (string, int) {
	t.Helper()
	if err := r.cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(r.out)
	_ = r.cmd.Wait()
	return strings.TrimSpace(string(rest)), r.cmd.ProcessState.ExitCode()
}

// Whoever signals the process that waits means the one that does the work.
func TestASignalReachesTheNewProcess(t *testing.T) {
	const ready = "ready hup-ignored=false leader=true"
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("this run ignores SIGHUP (started under nohup?), and so would what it starts")
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		if _, code := startRunAgain(t, "die", ready).send(t, sig); code != 128+int(sig) {
			t.Errorf("%v: status %d, want %d", sig, code, 128+int(sig))
		}
	}
	// SIGQUIT is only sent to a process that catches it: left alone, it makes a
	// Go program print its goroutines.
	for sig, want := range map[syscall.Signal]string{syscall.SIGINT: "got interrupt", syscall.SIGQUIT: "got quit"} {
		if out, code := startRunAgain(t, "catch", ready).send(t, sig); out != want || code != 7 {
			t.Errorf("a caught %v: %q, status %d, want the signal and 7", sig, out, code)
		}
	}
}

// Under nohup the hangup of the terminal ends neither of the two.
func TestAnIgnoredHangupStaysIgnored(t *testing.T) {
	r := startRunAgain(t, "catch", "ready hup-ignored=true leader=true", "/bin/sh", "-c", `trap "" HUP; exec "$0"`)
	if err := r.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if out, code := r.send(t, syscall.SIGTERM); out != "got terminated" || code != 7 {
		t.Errorf("after a hangup: %q, status %d, want the SIGTERM that followed and 7", out, code)
	}
}
