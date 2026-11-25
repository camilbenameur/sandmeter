//go:build linux

package caps

import (
	"testing"

	"golang.org/x/sys/unix"
)

// kernelNumbers is every capability golang.org/x/sys/unix knows, by the name
// this package would give it.
var kernelNumbers = map[string]uintptr{
	"CHOWN":              unix.CAP_CHOWN,
	"DAC_OVERRIDE":       unix.CAP_DAC_OVERRIDE,
	"DAC_READ_SEARCH":    unix.CAP_DAC_READ_SEARCH,
	"FOWNER":             unix.CAP_FOWNER,
	"FSETID":             unix.CAP_FSETID,
	"KILL":               unix.CAP_KILL,
	"SETGID":             unix.CAP_SETGID,
	"SETUID":             unix.CAP_SETUID,
	"SETPCAP":            unix.CAP_SETPCAP,
	"LINUX_IMMUTABLE":    unix.CAP_LINUX_IMMUTABLE,
	"NET_BIND_SERVICE":   unix.CAP_NET_BIND_SERVICE,
	"NET_BROADCAST":      unix.CAP_NET_BROADCAST,
	"NET_ADMIN":          unix.CAP_NET_ADMIN,
	"NET_RAW":            unix.CAP_NET_RAW,
	"IPC_LOCK":           unix.CAP_IPC_LOCK,
	"IPC_OWNER":          unix.CAP_IPC_OWNER,
	"SYS_MODULE":         unix.CAP_SYS_MODULE,
	"SYS_RAWIO":          unix.CAP_SYS_RAWIO,
	"SYS_CHROOT":         unix.CAP_SYS_CHROOT,
	"SYS_PTRACE":         unix.CAP_SYS_PTRACE,
	"SYS_PACCT":          unix.CAP_SYS_PACCT,
	"SYS_ADMIN":          unix.CAP_SYS_ADMIN,
	"SYS_BOOT":           unix.CAP_SYS_BOOT,
	"SYS_NICE":           unix.CAP_SYS_NICE,
	"SYS_RESOURCE":       unix.CAP_SYS_RESOURCE,
	"SYS_TIME":           unix.CAP_SYS_TIME,
	"SYS_TTY_CONFIG":     unix.CAP_SYS_TTY_CONFIG,
	"MKNOD":              unix.CAP_MKNOD,
	"LEASE":              unix.CAP_LEASE,
	"AUDIT_WRITE":        unix.CAP_AUDIT_WRITE,
	"AUDIT_CONTROL":      unix.CAP_AUDIT_CONTROL,
	"SETFCAP":            unix.CAP_SETFCAP,
	"MAC_OVERRIDE":       unix.CAP_MAC_OVERRIDE,
	"MAC_ADMIN":          unix.CAP_MAC_ADMIN,
	"SYSLOG":             unix.CAP_SYSLOG,
	"WAKE_ALARM":         unix.CAP_WAKE_ALARM,
	"BLOCK_SUSPEND":      unix.CAP_BLOCK_SUSPEND,
	"AUDIT_READ":         unix.CAP_AUDIT_READ,
	"PERFMON":            unix.CAP_PERFMON,
	"BPF":                unix.CAP_BPF,
	"CHECKPOINT_RESTORE": unix.CAP_CHECKPOINT_RESTORE,
}

func TestNumbersEqualTheKernelConstants(t *testing.T) {
	for _, set := range [][]Cap{Kept(), Init()} {
		for _, c := range set {
			want, ok := kernelNumbers[c.Name]
			switch {
			case !ok:
				t.Errorf("%q is not the name of a capability", c.Name)
			case c.Number != want:
				t.Errorf("%s has number %d here and %d in the kernel's interface", c.Name, c.Number, want)
			}
			if c.Number > unix.CAP_LAST_CAP {
				t.Errorf("%s has number %d, above the last capability (%d)", c.Name, c.Number, unix.CAP_LAST_CAP)
			}
		}
	}
}

// TestNeverKeptNamesExist keeps the list of TestNeverKept honest: a name
// there that is not a capability would guard nothing.
func TestNeverKeptNamesExist(t *testing.T) {
	for name := range neverKept {
		if _, ok := kernelNumbers[name]; !ok {
			t.Errorf("%q is in the never-kept list and is not the name of a capability", name)
		}
	}
}

// TestKernelTableIsComplete holds the test's own table to the kernel's
// interface: a capability added there has to be looked at, then named here.
func TestKernelTableIsComplete(t *testing.T) {
	seen := map[uintptr]string{}
	for name, n := range kernelNumbers {
		if other, dup := seen[n]; dup {
			t.Errorf("%s and %s share number %d in the test's own table", name, other, n)
		}
		seen[n] = name
	}
	for n := uintptr(0); n <= unix.CAP_LAST_CAP; n++ {
		if _, ok := seen[n]; !ok {
			t.Errorf("capability number %d has no name in the test's table: a capability added to the kernel's interface must be looked at, then added here", n)
		}
	}
}
