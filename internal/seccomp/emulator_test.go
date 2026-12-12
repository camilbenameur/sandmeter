//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"golang.org/x/sys/unix"
)

// call is one system call as a filter sees it: struct seccomp_data without
// the instruction pointer.
type call struct {
	nr   uint32
	arch uint32
	args [6]uint64
}

// data encodes the call as struct seccomp_data: nr, arch, the instruction
// pointer, six arguments, little-endian.
func (c call) data() []byte {
	b := make([]byte, 64)
	binary.LittleEndian.PutUint32(b[0:], c.nr)
	binary.LittleEndian.PutUint32(b[4:], c.arch)
	for i, a := range c.args {
		binary.LittleEndian.PutUint64(b[16+8*i:], a)
	}
	return b
}

// emulate runs a program over one call the way the kernel does and returns
// what the filter answers. It knows the five instructions the assembler
// emits and the kernel's rules for them, and fails on anything else: a
// change in what is emitted shows as a failure, not as a pass.
func emulate(p Program, c call) (action, error) {
	prog, data := p.insns, c.data()
	var acc uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case bpfLoad:
			// The kernel takes a load only of a whole word inside
			// seccomp_data, at an offset that is a multiple of four.
			if in.K%4 != 0 || int(in.K)+4 > len(data) {
				return 0, fmt.Errorf("pc %d: load at offset %d", pc, in.K)
			}
			acc = binary.LittleEndian.Uint32(data[in.K:])
		case bpfJeq, bpfJset, bpfJge:
			var holds bool
			switch in.Code {
			case bpfJeq:
				holds = acc == in.K
			case bpfJset:
				holds = acc&in.K != 0
			case bpfJge:
				holds = acc >= in.K
			}
			if holds {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
			if pc+1 >= len(prog) {
				return 0, fmt.Errorf("a jump lands past the end of the program")
			}
		case bpfRet:
			return action(in.K), nil
		default:
			return 0, fmt.Errorf("pc %d: instruction code %#x is not one the assembler emits", pc, in.Code)
		}
	}
	return 0, errors.New("the program ended without a return")
}

// decide is what the rule says about a call, worked out from the rule alone:
// the reference the programs and the runtime configurations are held to.
func (r argRule) decide(args [6]uint64) action {
	low := uint32(args[r.arg])
	hit := false
	for _, v := range r.values {
		if r.anyBit && low&v != 0 || !r.anyBit && low == v {
			hit = true
		}
	}
	if hit && r.pointer != noPointer {
		hit = args[r.pointer] != 0
	}
	if hit {
		return r.match
	}
	return r.other
}

// expect is what a profile answers for a call, worked out from the table
// and the rules without any program.
func (r Ruleset) expect(a arch, c call) action {
	if c.arch != a.audit {
		return actKill
	}
	if a.x32 && c.nr >= x32Base {
		return actENOSYS
	}
	for _, s := range a.numbers {
		if s.nr != c.nr {
			continue
		}
		if act, direct := r.marks[s.name].action(r.name); direct {
			return act
		}
		for _, rule := range r.rules {
			if rule.call == s.name {
				return rule.decide(c.args)
			}
		}
	}
	return actENOSYS
}

// show names an action in a failure message.
func show(a action) string {
	switch {
	case a == actAllow:
		return "ALLOW"
	case a == actKill:
		return "KILL_PROCESS"
	case uint32(a)&unix.SECCOMP_RET_ACTION_FULL == unix.SECCOMP_RET_ERRNO:
		return "ERRNO(" + unix.ErrnoName(unix.Errno(uint32(a)&unix.SECCOMP_RET_DATA)) + ")"
	}
	return fmt.Sprintf("%#x", uint32(a))
}

// profiles and both architectures: every test of a program runs on the four
// combinations, whatever the architecture of the machine.
func eachProgram(t *testing.T, f func(t *testing.T, r Ruleset, a arch, p Program)) {
	t.Helper()
	for _, name := range []string{profileDefault, profileCompat} {
		r, err := Named(name)
		if err != nil {
			t.Fatalf("Named(%q): %v", name, err)
		}
		for _, a := range arches() {
			p, err := r.ProgramFor(a.goarch)
			if err != nil {
				t.Fatalf("%s for %s: %v", name, a.goarch, err)
			}
			t.Run(name+"/"+a.goarch, func(t *testing.T) { f(t, r, a, p) })
		}
	}
}

// number returns the number of a call on an architecture.
func (a arch) number(t *testing.T, name string) uint32 {
	t.Helper()
	for _, s := range a.numbers {
		if s.name == name {
			return s.nr
		}
	}
	t.Fatalf("%s has no call named %q", a.goarch, name)
	return 0
}

// interesting returns argument values around what a rule compares with:
// each value, its neighbours, single bits, and the same with a high half
// that is not zero.
func interesting(r argRule) []uint64 {
	lows := []uint32{0, 1, 2, 3, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff}
	for _, v := range r.values {
		lows = append(lows, v, v-1, v+1, v|0x80000000, v&^1)
	}
	for bit := uint32(1); bit != 0; bit <<= 1 {
		lows = append(lows, bit)
	}
	for v := uint32(0); v < 64; v++ {
		lows = append(lows, v)
	}
	var out []uint64
	for _, low := range lows {
		for _, high := range []uint64{0, 1, 0x80000000, 0xffffffff} {
			out = append(out, high<<32|uint64(low))
		}
	}
	return out
}

// TestSweep runs every program over every number from 0 to fifty past the
// highest one of its table, and over a grid of arguments for the calls that
// have a rule, and compares the answer with the table.
func TestSweep(t *testing.T) {
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, p Program) {
		ruleOf := map[uint32]argRule{}
		for _, rule := range r.rules {
			ruleOf[a.number(t, rule.call)] = rule
		}
		check := func(c call) {
			t.Helper()
			got, err := emulate(p, c)
			if err != nil {
				t.Fatalf("nr %d args %#x: %v", c.nr, c.args, err)
			}
			if want := r.expect(a, c); got != want {
				t.Errorf("nr %d args %#x: the program answers %s and the table says %s", c.nr, c.args, show(got), show(want))
			}
		}
		for nr := uint32(0); nr <= a.highest()+50; nr++ {
			check(call{nr: nr, arch: a.audit})
			// Arguments must not matter to a call without a rule.
			check(call{nr: nr, arch: a.audit, args: [6]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}})
			rule, ok := ruleOf[nr]
			if !ok {
				continue
			}
			for _, v := range interesting(rule) {
				for _, pointer := range []uint64{0, 1, 0x7ffd_0000_1000, 1 << 32, 1 << 63} {
					c := call{nr: nr, arch: a.audit}
					c.args[rule.arg] = v
					if rule.pointer != noPointer {
						c.args[rule.pointer] = pointer
					}
					check(c)
				}
			}
		}
	})
}

// TestNumbersOutsideTheTable states, without the reference above, what the
// sweep relies on: what no line of a table names is not implemented, in
// both profiles.
func TestNumbersOutsideTheTable(t *testing.T) {
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, p Program) {
		named := map[uint32]bool{}
		for _, s := range a.numbers {
			named[s.nr] = true
		}
		gaps := 0
		for nr := uint32(0); nr <= a.highest()+50; nr++ {
			if named[nr] {
				continue
			}
			if nr < a.highest() {
				gaps++
			}
			got, err := emulate(p, call{nr: nr, arch: a.audit})
			if err != nil {
				t.Fatal(err)
			}
			if got != actENOSYS {
				t.Errorf("number %d has no name in the table of %s and the program answers %s, want ERRNO(ENOSYS)", nr, a.goarch, show(got))
			}
		}
		if gaps == 0 {
			t.Errorf("the table of %s has no gap: this test no longer covers numbers inside the table that no call has", a.goarch)
		}
		for _, nr := range []uint32{a.highest() + 1, 999, 4096, 0x3fffffff, 0x7fffffff, 0x80000000, 0xffffffff} {
			got, err := emulate(p, call{nr: nr, arch: a.audit})
			if err != nil {
				t.Fatal(err)
			}
			if got != actENOSYS {
				t.Errorf("number %#x: the program answers %s, want ERRNO(ENOSYS)", nr, show(got))
			}
		}
	})
}

func TestForeignArchitectureIsKilled(t *testing.T) {
	foreign := []uint32{
		unix.AUDIT_ARCH_I386, unix.AUDIT_ARCH_ARM, unix.AUDIT_ARCH_X86_64, unix.AUDIT_ARCH_AARCH64,
		unix.AUDIT_ARCH_RISCV64, unix.AUDIT_ARCH_S390X, unix.AUDIT_ARCH_PPC64LE, 0, 0xffffffff,
	}
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, p Program) {
		// Numbers that are allowed natively, and the one socketcall has on
		// 32-bit x86: none of them may be judged for another convention.
		numbers := []uint32{a.number(t, "read"), a.number(t, "socket"), a.number(t, "getpid"), 102, 0, a.highest() + 1}
		for _, audit := range foreign {
			for _, nr := range numbers {
				got, err := emulate(p, call{nr: nr, arch: audit})
				if err != nil {
					t.Fatal(err)
				}
				want := actKill
				if audit == a.audit {
					continue
				}
				if got != want {
					t.Errorf("architecture %#x, number %d: the program answers %s, want KILL_PROCESS", audit, nr, show(got))
				}
			}
		}
	})
}

func TestX32NumbersAreNotImplemented(t *testing.T) {
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, p Program) {
		// On arm64 there is no second interface; the same numbers are
		// simply unknown there, with the same answer.
		for _, name := range []string{"read", "socket", "ioctl", "mount", "execve"} {
			nr := x32Base | a.number(t, name)
			got, err := emulate(p, call{nr: nr, arch: a.audit, args: [6]uint64{unix.AF_UNIX, unix.TIOCSTI}})
			if err != nil {
				t.Fatal(err)
			}
			if got != actENOSYS {
				t.Errorf("%s with the x32 bit (%#x): the program answers %s, want ERRNO(ENOSYS)", name, nr, show(got))
			}
		}
	})
}

// TestArgumentRules holds the rules to what was decided, case by case and
// without the reference: the same in both profiles and on both
// architectures.
func TestArgumentRules(t *testing.T) {
	const (
		high    = uint64(1) << 32 // a high half that is not zero
		ones    = uint64(0xffffffff) << 32
		pointer = uint64(0x7ffd_1234_5000)
		sigchld = 17 // the exit signal, in the low byte of clone's flags

		// Sign-extended as a C library that keeps the request in an int
		// passes it: the request that names a pseudo-terminal.
		tiocgptnExtended = ones | unix.TIOCGPTN
	)
	threadFlags := uint64(unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND | unix.CLONE_THREAD | unix.CLONE_SYSVSEM | unix.CLONE_SETTLS | unix.CLONE_PARENT_SETTID | unix.CLONE_CHILD_CLEARTID)
	cases := []struct {
		what string
		call string
		args [6]uint64
		want action
	}{
		{"socket AF_UNIX", "socket", [6]uint64{unix.AF_UNIX, unix.SOCK_STREAM}, actAllow},
		{"socket AF_INET", "socket", [6]uint64{unix.AF_INET, unix.SOCK_STREAM}, actAllow},
		{"socket AF_INET6", "socket", [6]uint64{unix.AF_INET6, unix.SOCK_DGRAM}, actAllow},
		{"socket AF_NETLINK", "socket", [6]uint64{unix.AF_NETLINK, unix.SOCK_RAW}, actAllow},
		{"socket AF_UNIX, high half set", "socket", [6]uint64{high | unix.AF_UNIX, unix.SOCK_STREAM}, actAllow},
		{"socket AF_UNSPEC", "socket", [6]uint64{unix.AF_UNSPEC, unix.SOCK_STREAM}, actEAFNOSUPPORT},
		{"socket AF_VSOCK", "socket", [6]uint64{unix.AF_VSOCK, unix.SOCK_STREAM}, actEAFNOSUPPORT},
		{"socket AF_VSOCK, high half set", "socket", [6]uint64{ones | unix.AF_VSOCK, unix.SOCK_STREAM}, actEAFNOSUPPORT},
		{"socket AF_ALG", "socket", [6]uint64{unix.AF_ALG, unix.SOCK_SEQPACKET}, actEAFNOSUPPORT},
		{"socket AF_PACKET", "socket", [6]uint64{unix.AF_PACKET, unix.SOCK_RAW}, actEAFNOSUPPORT},
		{"socket AF_RXRPC", "socket", [6]uint64{unix.AF_RXRPC, unix.SOCK_DGRAM}, actEAFNOSUPPORT},
		{"socket AF_KEY", "socket", [6]uint64{unix.AF_KEY, unix.SOCK_RAW}, actEAFNOSUPPORT},
		{"socket AF_BLUETOOTH", "socket", [6]uint64{unix.AF_BLUETOOTH, unix.SOCK_RAW}, actEAFNOSUPPORT},
		{"socket AF_TIPC", "socket", [6]uint64{unix.AF_TIPC, unix.SOCK_STREAM}, actEAFNOSUPPORT},
		{"socket AF_XDP", "socket", [6]uint64{unix.AF_XDP, unix.SOCK_RAW}, actEAFNOSUPPORT},
		{"socket AF_CAN", "socket", [6]uint64{unix.AF_CAN, unix.SOCK_RAW}, actEAFNOSUPPORT},
		{"socket AF_SMC", "socket", [6]uint64{unix.AF_SMC, unix.SOCK_STREAM}, actEAFNOSUPPORT},
		{"socket family -1", "socket", [6]uint64{0xffffffff, unix.SOCK_STREAM}, actEAFNOSUPPORT},
		{"socket: the type is not the family", "socket", [6]uint64{unix.AF_VSOCK, unix.AF_UNIX, unix.AF_UNIX}, actEAFNOSUPPORT},

		{"socketpair AF_UNIX", "socketpair", [6]uint64{unix.AF_UNIX, unix.SOCK_STREAM, 0, pointer}, actAllow},
		{"socketpair AF_INET", "socketpair", [6]uint64{unix.AF_INET, unix.SOCK_STREAM, 0, pointer}, actEAFNOSUPPORT},
		{"socketpair AF_TIPC", "socketpair", [6]uint64{unix.AF_TIPC, unix.SOCK_STREAM, 0, pointer}, actEAFNOSUPPORT},
		{"socketpair AF_VSOCK", "socketpair", [6]uint64{unix.AF_VSOCK, unix.SOCK_STREAM, 0, pointer}, actEAFNOSUPPORT},
		{"socketpair AF_NETLINK", "socketpair", [6]uint64{unix.AF_NETLINK, unix.SOCK_RAW, 0, pointer}, actEAFNOSUPPORT},

		{"ioctl TIOCSTI", "ioctl", [6]uint64{0, unix.TIOCSTI, pointer}, actEPERM},
		{"ioctl TIOCLINUX", "ioctl", [6]uint64{0, unix.TIOCLINUX, pointer}, actEPERM},
		{"ioctl TIOCSTI behind a high half", "ioctl", [6]uint64{0, 0x1_0000_5412, pointer}, actEPERM},
		{"ioctl TIOCLINUX behind a high half", "ioctl", [6]uint64{0, ones | unix.TIOCLINUX, pointer}, actEPERM},
		{"ioctl TIOCGPTN sign-extended", "ioctl", [6]uint64{3, tiocgptnExtended, pointer}, actAllow},
		{"ioctl TIOCGPTN", "ioctl", [6]uint64{3, unix.TIOCGPTN, pointer}, actAllow},
		{"ioctl TCGETS", "ioctl", [6]uint64{0, unix.TCGETS, pointer}, actAllow},
		{"ioctl TIOCGWINSZ", "ioctl", [6]uint64{1, unix.TIOCGWINSZ, pointer}, actAllow},
		{"ioctl TIOCOUTQ", "ioctl", [6]uint64{4, unix.TIOCOUTQ, pointer}, actAllow},
		{"ioctl: the descriptor is not the request", "ioctl", [6]uint64{unix.TIOCSTI, unix.TCGETS, unix.TIOCSTI}, actAllow},

		{"clone as fork does", "clone", [6]uint64{sigchld}, actAllow},
		{"clone as a thread library does", "clone", [6]uint64{threadFlags}, actAllow},
		{"clone with a descriptor for the child", "clone", [6]uint64{unix.CLONE_PIDFD | unix.CLONE_VFORK | unix.CLONE_VM | sigchld}, actAllow},
		{"clone, only the high half set", "clone", [6]uint64{high<<8 | sigchld}, actAllow},
		{"clone CLONE_NEWUSER", "clone", [6]uint64{unix.CLONE_NEWUSER | sigchld}, actEPERM},
		{"clone CLONE_NEWNS", "clone", [6]uint64{unix.CLONE_NEWNS | sigchld}, actEPERM},
		{"clone CLONE_NEWNET", "clone", [6]uint64{unix.CLONE_NEWNET | sigchld}, actEPERM},
		{"clone CLONE_NEWPID", "clone", [6]uint64{unix.CLONE_NEWPID | sigchld}, actEPERM},
		{"clone CLONE_NEWUTS", "clone", [6]uint64{unix.CLONE_NEWUTS | sigchld}, actEPERM},
		{"clone CLONE_NEWIPC", "clone", [6]uint64{unix.CLONE_NEWIPC | sigchld}, actEPERM},
		{"clone CLONE_NEWCGROUP", "clone", [6]uint64{unix.CLONE_NEWCGROUP | sigchld}, actEPERM},
		{"clone CLONE_NEWTIME", "clone", [6]uint64{unix.CLONE_NEWTIME}, actEPERM},
		{"clone CLONE_NEWUSER and a high half", "clone", [6]uint64{high | unix.CLONE_NEWUSER | sigchld}, actEPERM},
		{"clone CLONE_NEWNET and a high half of ones", "clone", [6]uint64{ones | unix.CLONE_NEWNET | sigchld}, actEPERM},
		{"clone: a namespace flag among thread flags", "clone", [6]uint64{threadFlags | unix.CLONE_NEWNS}, actEPERM},

		{"personality: Linux", "personality", [6]uint64{0}, actAllow},
		{"personality: 32-bit Linux", "personality", [6]uint64{0x0008}, actAllow},
		{"personality: uname 2.6", "personality", [6]uint64{0x20000}, actAllow},
		{"personality: both", "personality", [6]uint64{0x20008}, actAllow},
		{"personality: query", "personality", [6]uint64{0xffffffff}, actAllow},
		{"personality: query as a 64-bit -1", "personality", [6]uint64{^uint64(0)}, actAllow},
		{"personality: no address randomisation", "personality", [6]uint64{0x0040000}, actEPERM},
		{"personality: executable data", "personality", [6]uint64{0x0400000}, actEPERM},
		{"personality: uname 2.6 without randomisation", "personality", [6]uint64{0x20000 | 0x0040000}, actEPERM},
		{"personality: another domain", "personality", [6]uint64{1}, actEPERM},

		{"setrlimit RLIMIT_CORE", "setrlimit", [6]uint64{unix.RLIMIT_CORE, pointer}, actEPERM},
		{"setrlimit RLIMIT_CORE behind a high half", "setrlimit", [6]uint64{high | unix.RLIMIT_CORE, pointer}, actEPERM},
		{"setrlimit RLIMIT_NOFILE", "setrlimit", [6]uint64{unix.RLIMIT_NOFILE, pointer}, actAllow},
		{"setrlimit RLIMIT_STACK", "setrlimit", [6]uint64{unix.RLIMIT_STACK, pointer}, actAllow},

		{"prlimit64 reads the core limit", "prlimit64", [6]uint64{0, unix.RLIMIT_CORE, 0, pointer}, actAllow},
		{"prlimit64 sets the core limit", "prlimit64", [6]uint64{0, unix.RLIMIT_CORE, pointer, 0}, actEPERM},
		{"prlimit64 sets and reads the core limit", "prlimit64", [6]uint64{0, unix.RLIMIT_CORE, pointer, pointer}, actEPERM},
		{"prlimit64 sets the core limit of another process", "prlimit64", [6]uint64{4242, unix.RLIMIT_CORE, pointer, 0}, actEPERM},
		{"prlimit64 sets the core limit, resource behind a high half", "prlimit64", [6]uint64{0, ones | unix.RLIMIT_CORE, pointer, 0}, actEPERM},
		{"prlimit64 sets the core limit, pointer with a zero low half", "prlimit64", [6]uint64{0, unix.RLIMIT_CORE, 0x7ffd_0000_0000, 0}, actEPERM},
		{"prlimit64 sets the core limit, pointer with a zero high half", "prlimit64", [6]uint64{0, unix.RLIMIT_CORE, 0x1000, 0}, actEPERM},
		{"prlimit64 sets the limit on open files", "prlimit64", [6]uint64{0, unix.RLIMIT_NOFILE, pointer, 0}, actAllow},
		{"prlimit64 reads the limit on open files", "prlimit64", [6]uint64{0, unix.RLIMIT_NOFILE, 0, pointer}, actAllow},
		{"prlimit64: the pid is not the resource", "prlimit64", [6]uint64{unix.RLIMIT_CORE, unix.RLIMIT_NOFILE, pointer, 0}, actAllow},
	}
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, p Program) {
		for _, tc := range cases {
			got, err := emulate(p, call{nr: a.number(t, tc.call), arch: a.audit, args: tc.args})
			if err != nil {
				t.Fatalf("%s: %v", tc.what, err)
			}
			if got != tc.want {
				t.Errorf("%s: the program answers %s, want %s", tc.what, show(got), show(tc.want))
			}
		}
	})
}
