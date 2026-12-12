//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"fmt"

	"golang.org/x/sys/unix"
)

//go:generate go run ./mksysnum -o zsysnum.go

// sysnum is one system call of an architecture: its number there and the
// name the kernel gives it.
type sysnum struct {
	nr   uint32
	name string
}

// x32Base is the first system call number of the x32 interface of x86-64.
// An x32 call reports the same audit architecture as a native one and
// differs only by this bit in its number, so the architecture check does not
// stop it.
const x32Base = 0x40000000

// arch is what a program is assembled for.
type arch struct {
	// goarch is the name Go gives the architecture.
	goarch string
	// audit is the AUDIT_ARCH value of its native system call interface.
	audit uint32
	// x32 says that numbers from x32Base up belong to a second interface.
	x32 bool
	// oci is its name in an OCI runtime configuration.
	oci string
	// numbers is its table, in number order.
	numbers []sysnum
}

// arches returns every architecture a program can be assembled for. Both
// are known in every build: the tests on one check the program of the other.
func arches() []arch {
	return []arch{
		{goarch: "amd64", audit: unix.AUDIT_ARCH_X86_64, x32: true, oci: "SCMP_ARCH_X86_64", numbers: numbersAMD64},
		{goarch: "arm64", audit: unix.AUDIT_ARCH_AARCH64, oci: "SCMP_ARCH_AARCH64", numbers: numbersARM64},
	}
}

// archFor returns the architecture with that Go name.
func archFor(goarch string) (arch, error) {
	for _, a := range arches() {
		if a.goarch == goarch {
			return a, nil
		}
	}
	return arch{}, fmt.Errorf("seccomp: no system call table for linux/%s (have amd64 and arm64)", goarch)
}

// highest returns the highest number of the table.
func (a arch) highest() uint32 {
	return a.numbers[len(a.numbers)-1].nr
}
