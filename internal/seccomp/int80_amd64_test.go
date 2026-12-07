//go:build linux && amd64 && !seccomp_stub

package seccomp

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/seccomp/int80"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

func init() {
	helpers["int80"] = int80Helper
}

// enosys32 is what int $0x80 leaves in EAX when the kernel has no 32-bit
// emulation: -ENOSYS.
const enosys32 uint32 = 0xffffffda

// int80Helper makes a 32-bit call once with no filter, to learn whether
// this kernel runs such calls at all, installs the default profile and makes
// the call again.
func int80Helper(profile string) int {
	// The helper is meant to die of a signal that dumps core. A limit of 1
	// is the one at which the kernel starts no core handler of the host for
	// it, as in a sandbox.
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 1, Max: 1}); err != nil {
		fmt.Println("FAIL core limit:", err)
		return 2
	}
	before := int80.Getpid()
	fmt.Printf("before %#x\n", before)
	if err := installNamed(profile); err != nil {
		fmt.Println("FAIL install:", err)
		return 2
	}
	fmt.Println("installed")
	after := int80.Getpid()
	fmt.Printf("FAIL survived: the call returned %#x\n", after)
	return 2
}

// TestForeignCallingConventionIsKilledByTheKernel: a process that makes a
// system call through int $0x80 under either profile is killed by SIGSYS.
// The emulator shows that the program says "kill"; this shows what the
// kernel does with the answer, and that the architecture constant of the
// program is the one the kernel reports for the 32-bit entry.
func TestForeignCallingConventionIsKilledByTheKernel(t *testing.T) {
	for _, profile := range []string{profileDefault, profileCompat} {
		t.Run(profile, func(t *testing.T) {
			stdout, stderr, err := startHelper(t, "int80:"+profile, time.Minute, nil)
			var before uint32
			if _, scanErr := fmt.Sscanf(firstLine(stdout), "before %v", &before); scanErr != nil {
				t.Fatalf("the helper did not report the answer without a filter: %v\n%s", scanErr, helperOutput(stdout, stderr))
			}
			if before == enosys32 {
				msg := "this kernel has no 32-bit emulation: int $0x80 answers ENOSYS without a filter, so the filter cannot be shown to kill it"
				if testhost.Required(testhost.Probes) {
					t.Fatalf("%s (%s lists probes: this is a failure, not a skip)", msg, testhost.EnvRequire)
				}
				t.Skipf("%s (set %s=probes to make this a failure)", msg, testhost.EnvRequire)
			}
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("the helper was not killed: error = %v\n%s", err, helperOutput(stdout, stderr))
			}
			status, ok := exit.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGSYS {
				t.Fatalf("the helper ended with %v, want death by %v\n%s", exit, syscall.SIGSYS, helperOutput(stdout, stderr))
			}
			if !strings.Contains(stdout, "installed") {
				t.Errorf("the helper died before it installed the filter\n%s", helperOutput(stdout, stderr))
			}
		})
	}
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}
