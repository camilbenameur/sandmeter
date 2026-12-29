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
)

// The first command of a session puts a link where the working directory of
// the image was. The second one starts where the link leads when that is in
// the sandbox, and does not start when it is a directory of the host that
// whoever started sandmeter left open.
func TestALinkInThePlaceOfTheWorkingDirectory(t *testing.T) {
	e, _ := newTestEngine(t)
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

	// after replaces /workspace by a link to target, then runs script there.
	after := func(t *testing.T, target, script string) (Output, error) {
		p := policy.Default()
		p.Filesystem.ReadOnlyRoot = false
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		s, err := e.Start(ctx, "native", testImage, p, func(s *sandbox.Spec) { s.Workdir = "/workspace" })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Stop(context.Background()) })
		o := runOK(t, s, "sh", "-c", fmt.Sprintf("cd / && mkdir /elsewhere && rmdir /workspace && ln -s %s /workspace", target))
		if o.Result.ExitCode != 0 {
			t.Fatalf("the link was not made: exit %d, stderr %q", o.Result.ExitCode, o.Result.Stderr)
		}
		return s.Run(ctx, []string{"sh", "-c", script})
	}
	t.Run("in the sandbox", func(t *testing.T) {
		o, err := after(t, "/elsewhere", "pwd")
		if err != nil || strings.TrimSpace(string(o.Result.Stdout)) != "/elsewhere" {
			t.Errorf("stdout %q, stderr %q, err %v", o.Result.Stdout, o.Result.Stderr, err)
		}
	})
	t.Run("on the host", func(t *testing.T) {
		o, err := after(t, fmt.Sprintf("/proc/self/fd/%d", fd), "cat marker")
		if err == nil {
			t.Error("the command started")
		}
		if strings.Contains(string(o.Result.Stdout), secret) {
			t.Error("the command read a file of the host")
		}
	})
}
