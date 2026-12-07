package caps

import (
	"reflect"
	"testing"
)

func TestKeptIsTheReviewedSet(t *testing.T) {
	// The set is written a second time here on purpose: changing what root
	// keeps inside a sandbox takes two edits and shows in two places of a
	// review.
	want := []string{"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "NET_BIND_SERVICE"}
	if got := ShortNames(); !reflect.DeepEqual(got, want) {
		t.Errorf("kept capabilities:\n got %v\nwant %v", got, want)
	}
	if got, want := namesOf(Init()), []string{"KILL"}; !reflect.DeepEqual(got, want) {
		t.Errorf("capabilities of the init: got %v, want %v", got, want)
	}
}

// namesOf returns the names of a set.
func namesOf(set []Cap) []string {
	names := make([]string, len(set))
	for i, c := range set {
		names[i] = c.Name
	}
	return names
}

func TestNoDuplicateAndInNumberOrder(t *testing.T) {
	for _, set := range [][]Cap{Kept(), Init()} {
		numbers := map[uintptr]string{}
		names := map[string]bool{}
		last := -1
		for _, c := range set {
			if other, dup := numbers[c.Number]; dup {
				t.Errorf("number %d is listed as %s and as %s", c.Number, other, c.Name)
			}
			if names[c.Name] {
				t.Errorf("%s is listed twice", c.Name)
			}
			numbers[c.Number], names[c.Name] = c.Name, true
			if int(c.Number) <= last {
				t.Errorf("%s (%d) is not after number %d: the table is in number order", c.Name, c.Number, last)
			}
			last = int(c.Number)
			if c.Number > 63 {
				t.Errorf("%s has number %d, which does not fit the 64-bit mask", c.Name, c.Number)
			}
		}
	}
}

func TestMaskEqualsTheNumbers(t *testing.T) {
	var want uint64
	for _, c := range Kept() {
		want |= 1 << c.Number
	}
	if got := Mask(); got != want {
		t.Errorf("Mask() = %#x, want %#x", got, want)
	}
	// The value the kernel prints for this set, worked out by hand from
	// <linux/capability.h>: bits 0, 1, 3, 4, 5, 6, 7 and 10.
	if got, byHand := Mask(), uint64(0x4fb); got != byHand {
		t.Errorf("Mask() = %#x, want %#x", got, byHand)
	}
}

func TestNames(t *testing.T) {
	short, oci := ShortNames(), OCINames()
	if len(short) != len(Kept()) || len(oci) != len(Kept()) {
		t.Fatalf("%d short names and %d OCI names for %d capabilities", len(short), len(oci), len(Kept()))
	}
	for i, c := range Kept() {
		if short[i] != c.Name {
			t.Errorf("ShortNames()[%d] = %q, want %q", i, short[i], c.Name)
		}
		if oci[i] != "CAP_"+c.Name {
			t.Errorf("OCINames()[%d] = %q, want %q", i, oci[i], "CAP_"+c.Name)
		}
	}
}

func TestInitHoldsNothingTheCommandLacks(t *testing.T) {
	kept := map[Cap]bool{}
	for _, c := range Kept() {
		kept[c] = true
	}
	if len(Init()) == 0 {
		t.Fatal("the init keeps nothing: it could not signal a command that changed its uid")
	}
	for _, c := range Init() {
		if !kept[c] {
			t.Errorf("the init keeps %s (%d), which a command does not: it must hold nothing the command lacks", c.Name, c.Number)
		}
	}
}

func TestResultsAreCopies(t *testing.T) {
	a := Kept()
	a[0] = Cap{Number: 21, Name: "SYS_ADMIN"}
	if b := Kept(); b[0] == a[0] {
		t.Error("Kept returns the table itself: a caller can change it for everyone")
	}
	i := Init()
	i[0] = Cap{Number: 21, Name: "SYS_ADMIN"}
	if j := Init(); j[0] == i[0] {
		t.Error("Init returns the table itself: a caller can change it for everyone")
	}
	n := ShortNames()
	n[0] = "SYS_ADMIN"
	if ShortNames()[0] == "SYS_ADMIN" {
		t.Error("ShortNames returns a shared slice")
	}
}

// neverKept names the capabilities whose absence another protection relies
// on, with that protection. Adding one of them to the table is not a change
// to this package alone.
var neverKept = map[string]string{
	"SYS_ADMIN":       "mounts, namespaces and most of what the syscall profiles refuse; it also lets a process raise user.max_user_namespaces again",
	"SYS_RESOURCE":    "it lets a process raise the limits the init lowered in /proc/sys/user, the bound on nested user namespaces among them",
	"SYS_PTRACE":      "the profiles refuse ptrace and its siblings; with it a command could read the init",
	"SYS_MODULE":      "kernel modules",
	"SYS_BOOT":        "reboot and kexec",
	"SYS_RAWIO":       "port and memory access",
	"SYS_TIME":        "the clocks are the host's",
	"SYS_CHROOT":      "every profile refuses chroot",
	"SETPCAP":         "the bounding set of a command is not its own to change",
	"SETFCAP":         "file capabilities",
	"MKNOD":           "device nodes",
	"NET_RAW":         "raw and packet sockets",
	"NET_ADMIN":       "the network of a sandbox is set up from outside it",
	"DAC_READ_SEARCH": "open_by_handle_at, the way out of a mount namespace by file handle",
	"AUDIT_WRITE":     "the audit log is the host's",
	"BPF":             "the profiles refuse bpf",
	"PERFMON":         "the profiles refuse perf_event_open",
	"SYSLOG":          "the kernel log is the host's",
}

func TestNeverKept(t *testing.T) {
	for _, set := range [][]Cap{Kept(), Init()} {
		for _, c := range set {
			if why, bad := neverKept[c.Name]; bad {
				t.Errorf("%s is kept, and must never be: %s", c.Name, why)
			}
		}
	}
}

func TestInitMaskEqualsTheNumbers(t *testing.T) {
	var want uint64
	for _, c := range Init() {
		want |= 1 << c.Number
	}
	if got := InitMask(); got != want {
		t.Errorf("InitMask() = %#x, want %#x", got, want)
	}
	// CAP_KILL is number 5; the init of a sandbox keeps it and nothing else.
	if got, byHand := InitMask(), uint64(0x20); got != byHand {
		t.Errorf("InitMask() = %#x, want %#x", got, byHand)
	}
	if InitMask()&^Mask() != 0 {
		t.Errorf("the init keeps %#x, which the command does not: the init must hold nothing the command lacks", InitMask()&^Mask())
	}
}
