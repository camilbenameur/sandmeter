//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A filter cannot be taken off again, so every test that installs one in a
// real kernel does it in a helper: the test binary started a second time
// with helperEnv set. The helper prints one line per thing it checked and
// the test reads them.

// helperEnv names the variable that turns the test binary into a helper.
// Its value is a mode, or "mode:argument".
const helperEnv = "SANDMETER_SECCOMP_HELPER"

// helpers maps a mode to what the helper runs. Each test file registers its
// modes from an init function, so a file can be deleted with its helper.
var helpers = map[string]func(arg string) int{}

func TestMain(m *testing.M) {
	if v := os.Getenv(helperEnv); v != "" {
		os.Exit(runHelper(v))
	}
	os.Exit(m.Run())
}

func runHelper(v string) int {
	mode, arg, _ := strings.Cut(v, ":")
	run, ok := helpers[mode]
	if !ok {
		fmt.Printf("FAIL helper: no mode %q\n", mode)
		return 2
	}
	if err := dropRoot(); err != nil {
		fmt.Printf("FAIL helper: started as root and cannot stop being root: %v (run the tests as an unprivileged user, or where uid %d can be taken)\n", err, unprivilegedID)
		return 2
	}
	return run(arg)
}

// unprivilegedID is the uid and gid a helper takes when it was started as
// root: "nobody" by convention, and in any case not root.
const unprivilegedID = 65534

// dropRoot makes a helper that was started as root an unprivileged process,
// for good. The helpers call system calls that only fail harmlessly for an
// unprivileged caller (mount, unshare, keyctl); as root, on the runner that
// executes the tests through sudo, some of them would succeed and change the
// host. Skipping there would leave the filter untested on that runner, so
// the helper gives up root instead and runs.
func dropRoot() error {
	if os.Geteuid() != 0 {
		return nil
	}
	// The syscall package applies these to every thread of the process.
	if err := syscall.Setgroups(nil); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(unprivilegedID); err != nil {
		return fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setuid(unprivilegedID); err != nil {
		return fmt.Errorf("setuid: %w", err)
	}
	if err := syscall.Setuid(0); err == nil {
		return errors.New("root can be taken back after setuid")
	}
	if uid, euid := os.Getuid(), os.Geteuid(); uid == 0 || euid == 0 {
		return fmt.Errorf("still root after setuid: uid %d, euid %d", uid, euid)
	}
	return nil
}

// startHelper runs the test binary as a helper in the given mode and returns
// what it printed. configure may change the command before it starts.
func startHelper(t *testing.T, mode string, timeout time.Duration, configure func(*exec.Cmd)) (stdout, stderr string, err error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("path of the test binary: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// The filter of -test.run matches nothing: if the variable were lost on
	// the way, the helper would run no test instead of all of them again.
	cmd := exec.CommandContext(ctx, exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"="+mode)
	cmd.WaitDelay = 5 * time.Second
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if configure != nil {
		configure(cmd)
	}
	err = cmd.Run()
	if ctx.Err() != nil {
		err = fmt.Errorf("no result after %v: %w", timeout, err)
	}
	return out.String(), errOut.String(), err
}

// helperOutput formats everything a helper printed, for a failure message:
// the cause of a failure under a filter is usually in the lines around the
// one that was expected.
func helperOutput(stdout, stderr string) string {
	return fmt.Sprintf("helper stdout:\n%s\nhelper stderr:\n%s", stdout, stderr)
}

func errnoOrNil(e syscall.Errno) error {
	if e == 0 {
		return nil
	}
	return e
}

// errnoOf returns the errno of err, 0 for nil and 255 for an error that is
// not an errno.
func errnoOf(err error) syscall.Errno {
	if err == nil {
		return 0
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		return e
	}
	return 255
}

// forkTrue starts /bin/true with the given attributes and waits for it.
func forkTrue(attr *syscall.SysProcAttr) error {
	pid, err := syscall.ForkExec("/bin/true", []string{"true"}, &syscall.ProcAttr{
		Files: []uintptr{0, 1, 2},
		Sys:   attr,
	})
	if err != nil {
		return err
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
		return err
	}
	if !ws.Exited() || ws.ExitStatus() != 0 {
		return fmt.Errorf("true exited with %v", ws)
	}
	return nil
}

// descriptorTableShared checks that the calling thread still shares its table
// of file descriptors with the other threads of the process: a descriptor it
// opens must be visible from another thread. The caller's goroutine must be
// locked to its thread.
//
// A helper once called unshare(CLONE_FILES) as a "harmless" probe. That gave
// its thread a private table; the Go runtime then created its epoll
// descriptor in one table and polled it from a thread that had the other,
// and the helper died with "netpoll failed" about once in four runs under
// go test -cover. A helper that ends with this check cannot do that again
// unnoticed.
func descriptorTableShared() error {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	defer unix.Close(p[0])
	defer unix.Close(p[1])
	seen := make(chan error, 1)
	go func() {
		// The caller keeps its thread, so this runs on another one.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		_, err := unix.FcntlInt(uintptr(p[0]), unix.F_GETFD, 0)
		seen <- err
	}()
	if err := <-seen; err != nil {
		return fmt.Errorf("a descriptor opened on the helper's thread is unknown to another thread (%w): a probe split the descriptor table", err)
	}
	return nil
}
