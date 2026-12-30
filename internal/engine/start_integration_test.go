//go:build integration && linux

package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/prototype/policy"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// The first command of a session puts a link where the working directory of
// the image was, or where the program of the second one is expected. The
// second one starts where the link leads when that is in the sandbox, and does
// not start when it is a directory of the host that whoever started sandmeter
// left open.
func TestALinkInThePlaceOfTheWorkingDirectory(t *testing.T) {
	e, _ := newTestEngine(t)
	testhost.AssertClean(t)
	host := t.TempDir()
	// Open to the user that the sandbox runs as: only sandmeter is in the way.
	if err := os.Chmod(host, 0o755); err != nil {
		t.Fatal(err)
	}
	const secret = "a file of the host"
	if err := os.WriteFile(filepath.Join(host, "marker"), []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	// unix.Open, unlike os.Open, does not set close-on-exec. The number is
	// high so that nothing the init opens takes its place.
	low, err := unix.Open(host, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(low)
	fd, err := unix.FcntlInt(uintptr(low), unix.F_DUPFD, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)

	const tool = "#!/bin/sh\necho a program of the host\n"
	if err := os.WriteFile(filepath.Join(host, "tool"), []byte(tool), 0o755); err != nil {
		t.Fatal(err)
	}

	// after runs setup as the first command of a session, then argv as the
	// second one, in /workspace.
	after := func(t *testing.T, setup string, argv ...string) (Output, error) {
		p := policy.Default()
		p.Filesystem.ReadOnlyRoot = false
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		s, err := e.Start(ctx, "native", testImage, p, func(s *sandbox.Spec) { s.Workdir = "/workspace" })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Stop(context.Background()) })
		o := runOK(t, s, "sh", "-c", setup)
		if o.Result.ExitCode != 0 {
			t.Fatalf("the link was not made: exit %d, stderr %q", o.Result.ExitCode, o.Result.Stderr)
		}
		return s.Run(ctx, argv)
	}
	replaced := "cd / && mkdir /elsewhere && rmdir /workspace && ln -s %s /workspace"
	t.Run("in the sandbox", func(t *testing.T) {
		o, err := after(t, fmt.Sprintf(replaced, "/elsewhere"), "sh", "-c", "pwd")
		if err != nil || strings.TrimSpace(string(o.Result.Stdout)) != "/elsewhere" {
			t.Errorf("stdout %q, stderr %q, err %v", o.Result.Stdout, o.Result.Stderr, err)
		}
	})
	t.Run("on the host", func(t *testing.T) {
		o, err := after(t, fmt.Sprintf(replaced, fmt.Sprintf("/proc/self/fd/%d", fd)), "sh", "-c", "cat marker")
		if err == nil {
			t.Error("the command started")
		}
		if strings.Contains(string(o.Result.Stdout), secret) {
			t.Error("the command read a file of the host")
		}
	})
	// argv[0] is resolved before the execve closes anything: only an init that
	// never had the descriptor refuses it. A script would fail later anyway,
	// when its interpreter opens it: the error is what tells the two apart.
	t.Run("a program of the host", func(t *testing.T) {
		o, err := after(t, fmt.Sprintf("ln -s /proc/self/fd/%d /tools", fd), "/tools/tool")
		if err == nil {
			t.Errorf("the command started: exit %d, stdout %q, stderr %q", o.Result.ExitCode, o.Result.Stdout, o.Result.Stderr)
		}
	})
}

// The init of a native sandbox runs under the limits of the command. When it
// dies of one of them, no command ran, and no receipt may say that one did.
func TestACommandThatNeverStartedIsNotSigned(t *testing.T) {
	e, _ := newTestEngine(t)
	testhost.AssertClean(t)
	for name, set := range map[string]func(*policy.Limits){
		// The Go runtime of the init needs a second thread.
		"pids": func(l *policy.Limits) { l.PIDs = 1 },
		"wall": func(l *policy.Limits) { l.Wall = "1ns" },
	} {
		t.Run(name, func(t *testing.T) {
			p := policy.Default()
			set(&p.Limits)
			s := start(t, e, "native", p)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			o, err := s.Run(ctx, []string{"true"})
			if err == nil {
				t.Errorf("a result: exit %d, killed %q, stderr %q", o.Result.ExitCode, o.Result.Killed, o.Result.Stderr)
			} else if !strings.Contains(err.Error(), "limits."+name) {
				// Also when the init died before its configuration was sent.
				t.Errorf("err = %v, want it to name limits.%s", err, name)
			}
			if len(o.Envelope) != 0 {
				t.Errorf("a signed receipt: %s", o.Envelope)
			}
			receipts, rerr := os.ReadDir(e.ReceiptDir)
			if rerr != nil || len(receipts) != 0 {
				t.Errorf("receipt files %v, err %v", receipts, rerr)
			}
		})
	}
}
