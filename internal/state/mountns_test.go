//go:build linux

package state

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// nsHost is a mountNSHost whose answers the test sets and whose calls it
// records.
type nsHost struct {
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

// TestMountNamespaceAsAnOrdinaryUser: without root there is nothing to
// enter, and "is it private" is answered no rather than guessed.
func TestMountNamespaceAsAnOrdinaryUser(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root this would start the test binary again in a new mount namespace")
	}
	if err := EnterPrivateMountNS(); err != nil {
		t.Errorf("EnterPrivateMountNS as an ordinary user: %v", err)
	}
	if _, err := os.Stat("/proc/1/ns/mnt"); err != nil && InPrivateMountNS() {
		t.Error("InPrivateMountNS answered yes although the namespace of process 1 cannot be read")
	}
}
