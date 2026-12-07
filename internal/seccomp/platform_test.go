//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"os"
	"os/exec"
	"runtime"
	"testing"
)

// TestPackagesBuildOnOtherPlatforms type-checks this package and the table
// of capabilities, with their tests, for platforms that have no profiles.
//
// A program that verifies a receipt on a laptop links code that names this
// package. The package used to fail to compile anywhere but Linux on amd64
// and arm64, with errors about undefined names, and took such a program
// down with it. It now builds everywhere and answers "not supported" when
// asked for a filter; the file that states the exported surface makes the
// stub and the real files provide the same functions, and this test is what
// compiles the stub.
func TestPackagesBuildOnOtherPlatforms(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles the standard library for other platforms when the build cache does not have it")
	}
	if os.Geteuid() == 0 {
		t.Skip("left to the unprivileged run: root has a build cache of its own to fill")
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go command is not on PATH")
	}
	for _, platform := range []struct{ goos, goarch, tags string }{
		{"darwin", "arm64", ""},                        // no Linux at all
		{"linux", "riscv64", ""},                       // Linux on an architecture without a table
		{runtime.GOOS, runtime.GOARCH, "seccomp_stub"}, // the stub, chosen by tag
	} {
		t.Run(platform.goos+"/"+platform.goarch+"/"+platform.tags, func(t *testing.T) {
			cmd := exec.Command(goTool, "vet", "-tags", platform.tags, ".", "../caps")
			cmd.Env = append(os.Environ(), "GOOS="+platform.goos, "GOARCH="+platform.goarch, "CGO_ENABLED=0")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("go vet for %s/%s: %v\n%s", platform.goos, platform.goarch, err, out)
			}
		})
	}
}
