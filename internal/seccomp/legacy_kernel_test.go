//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func init() { helpers["legacy"] = legacyHelper }

// probe is one syscall tried before and after the filter is installed.
// distinguishes marks probes whose result differs without the filter, so
// passing proves the filter acted and not just that an unprivileged process
// was refused anyway.
//
// A probe runs twice in a live Go process, the first time without a filter,
// so it must change nothing in that process: no namespace, no descriptor
// table, no credential.
type probe struct {
	name          string
	call          func() error
	distinguishes bool
}

func probes() []probe {
	pid := uintptr(os.Getpid())
	return []probe{
		// Without the filter: success. unshare(0) asks for nothing, so it
		// changes nothing.
		{"unshare", func() error { return unix.Unshare(0) }, true},
		// Without the filter: ESRCH, because the pid is not a tracee.
		{"ptrace", func() error {
			_, _, e := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_PEEKDATA, pid, 0, 0, 0, 0)
			return errnoOrNil(e)
		}, true},
		// Unprivileged mount is refused regardless, so this cannot detect a
		// missing deny entry; TestVerdicts is the real check for mount. This
		// only shows the filter does not change the errno. The target is a
		// fresh empty directory, never "/": if this ever ran with privileges
		// it would hide nothing that matters.
		{"mount", func() error {
			dir, err := os.MkdirTemp("", "seccomp-probe-")
			if err != nil {
				return err
			}
			defer os.Remove(dir)
			err = unix.Mount("none", dir, "tmpfs", 0, "size=4k")
			if err == nil {
				unix.Unmount(dir, unix.MNT_DETACH)
			}
			return err
		}, false},
		// Result without the filter depends on the keyring state: not a
		// reliable discriminator.
		{"keyctl", func() error {
			_, _, e := unix.Syscall6(unix.SYS_KEYCTL, 0 /* KEYCTL_GET_KEYRING_ID */, ^uintptr(1) /* KEY_SPEC_SESSION_KEYRING */, 0, 0, 0, 0)
			return errnoOrNil(e)
		}, false},
	}
}

// legacyHelper runs in the re-executed test binary. It prints one line per
// check: "probe <name> before=<errno> after=<errno>" or "ok <name>" /
// "FAIL <name> ...".
func legacyHelper(string) int {
	// The filter covers this thread only, so stay on it for everything below,
	// including the fork.
	runtime.LockOSThread()

	ps := probes()
	before := make([]syscall.Errno, len(ps))
	for i, p := range ps {
		before[i] = errnoOf(p.call())
	}

	prog, err := Default().Build()
	if err != nil {
		fmt.Println("FAIL build:", err)
		return 2
	}
	if err := Install(prog); err != nil {
		fmt.Println("FAIL install:", err)
		return 2
	}

	for i, p := range ps {
		fmt.Printf("probe %s before=%d after=%d distinguishes=%v\n", p.name, before[i], errnoOf(p.call()), p.distinguishes)
	}
	if pid := unix.Getpid(); pid != os.Getpid() {
		fmt.Println("FAIL getpid mismatch")
		return 2
	}
	fmt.Println("ok getpid")

	// fork+exec must still work: it is clone without namespace flags.
	if err := forkTrue(&syscall.SysProcAttr{}); err != nil {
		fmt.Println("FAIL fork true:", err)
		return 2
	}
	fmt.Println("ok fork")

	// A fork that asks for a new user namespace must be refused.
	err = forkTrue(&syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER})
	fmt.Printf("probe clone_newuser after=%d\n", errnoOf(err))

	if _, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0); err != unix.EAFNOSUPPORT {
		fmt.Println("FAIL vsock:", err)
		return 2
	}
	if _, err := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0); err != unix.EAFNOSUPPORT {
		fmt.Println("FAIL alg:", err)
		return 2
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		fmt.Println("FAIL unix socket:", err)
		return 2
	}
	_ = unix.Close(fd)
	fmt.Println("ok socket-families")

	if err := descriptorTableShared(); err != nil {
		fmt.Println("FAIL shared-files:", err)
		return 2
	}
	fmt.Println("ok shared-files")
	return 0
}

func TestFilterInRealKernel(t *testing.T) {
	if _, err := os.Stat("/bin/true"); err != nil {
		t.Skip("/bin/true not available")
	}
	stdout, stderr, err := startHelper(t, "legacy", time.Minute, nil)
	t.Log(helperOutput(stdout, stderr))
	if err != nil {
		t.Fatalf("helper failed: %v", err)
	}

	eperm := fmt.Sprint(int(unix.EPERM))
	seen := map[string]bool{}
	var inconclusive []string
	for _, line := range strings.Split(stdout, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if f[0] == "ok" {
			seen[f[1]] = true
			continue
		}
		if f[0] != "probe" {
			continue
		}
		kv := map[string]string{}
		for _, s := range f[2:] {
			k, v, _ := strings.Cut(s, "=")
			kv[k] = v
		}
		seen[f[1]] = true
		if kv["after"] != eperm {
			t.Errorf("%s: errno after filter = %s, want EPERM (%s)", f[1], kv["after"], eperm)
		}
		// If the host already refused the call with EPERM (for example a
		// container with its own seccomp profile), the probe proves nothing.
		if kv["distinguishes"] == "true" && kv["before"] == eperm {
			inconclusive = append(inconclusive, f[1])
		}
	}
	for _, name := range []string{"unshare", "ptrace", "mount", "keyctl", "getpid", "fork", "clone_newuser", "socket-families", "shared-files"} {
		if !seen[name] {
			t.Errorf("helper did not report %s", name)
		}
	}
	// Reported as a skip, after the other assertions, so a host that already
	// refuses these calls does not look like a pass.
	if len(inconclusive) > 0 {
		t.Skipf("already EPERM before the filter, not conclusive here: %v", inconclusive)
	}
}
