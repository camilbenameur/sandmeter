//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Offsets into struct seccomp_data, the only thing a filter can read:
//
//	int   nr;                    the system call number
//	__u32 arch;                  the AUDIT_ARCH value of the calling convention
//	__u64 instruction_pointer;
//	__u64 args[6];
//
// amd64 and arm64 are little-endian, so the low half of an argument comes
// first.
const (
	dataNr   = 0
	dataArch = 4
	dataArgs = 16
)

// argLow and argHigh return the offsets of the two halves of argument i.
func argLow(i int) uint32  { return dataArgs + 8*uint32(i) }
func argHigh(i int) uint32 { return argLow(i) + 4 }

// The five instructions a program is made of. A is the accumulator.
const (
	bpfLoad = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS   // A = the 32-bit word at offset k
	bpfRet  = unix.BPF_RET | unix.BPF_K                 // return k
	bpfJeq  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K  // A == k
	bpfJset = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K // A & k != 0
	bpfJge  = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K  // A >= k, unsigned
)

// programLimit is BPF_MAXINSNS, the longest program the kernel takes.
const programLimit = 4096

// longestJump is the farthest any jump of a program goes. A classic BPF jump
// offset is 8 bits; a program whose jumps all stay within a few instructions
// cannot wrap one, whatever the length of the list of calls. assemble
// refuses to return a program that breaks this.
const longestJump = 16

func load(offset uint32) unix.SockFilter {
	return unix.SockFilter{Code: bpfLoad, K: offset}
}

func ret(a action) unix.SockFilter {
	return unix.SockFilter{Code: bpfRet, K: uint32(a)}
}

// branch tests A against k and skips jt instructions when the test holds and
// jf when it does not.
func branch(code uint16, k uint32, jt, jf int) unix.SockFilter {
	return unix.SockFilter{Code: code, Jt: uint8(jt), Jf: uint8(jf), K: k}
}

// assemble builds the program of a profile for one architecture.
//
// Order: the architecture check; the number is loaded; the x32 check; one
// block per argument rule; one compare-and-return pair per call, in number
// order, for the calls whose answer is not the default; the default action.
//
// The accumulator holds the number from the second step to the end: a block
// overwrites it only on the path of its own call, and every such path ends
// in a return (see argRule.block).
//
// The list is linear on purpose. Since Linux 5.11 the kernel works out once,
// when the filter is installed, which numbers it allows whatever their
// arguments, and answers those from a bitmap without running the program:
// the layout of the list does not change the cost of an allowed call. What
// runs the program every time is a call with an argument rule, which is why
// the blocks come first, and a refused call, which nobody needs to be fast.
// A search tree would buy nothing and would put 8-bit jump offsets over long
// distances in the one piece of code where a wrong offset fails open.
func assemble(profile string, a arch, marks map[string]mark, rules []argRule) ([]unix.SockFilter, error) {
	if profile != profileDefault && profile != profileCompat {
		return nil, fmt.Errorf("seccomp: no profile %q", profile)
	}
	if err := checkTable(marks, rules); err != nil {
		return nil, err
	}
	numberOf := make(map[string]uint32, len(a.numbers))
	for _, c := range a.numbers {
		numberOf[c.name] = c.nr
	}

	prog := []unix.SockFilter{
		// Invariant: nothing below runs for a call made through another
		// calling convention. On x86-64 that is the 32-bit entry (int 0x80),
		// whose numbers mean other calls and whose socketcall would open a
		// socket of any family past the rule on socket; on arm64 it is
		// AArch32. Such a process is killed: its numbers cannot be judged
		// by this table, so no errno would be a safe answer.
		load(dataArch),
		branch(bpfJeq, a.audit, 1, 0),
		ret(actKill),
		load(dataNr),
	}
	if a.x32 {
		// Numbers from x32Base up are the x32 interface, which reports the
		// native architecture. They would fall to the default action
		// anyway; the check says so in the program and holds even if the
		// default action ever changes.
		prog = append(prog,
			branch(bpfJge, x32Base, 0, 1),
			ret(actENOSYS),
		)
	}
	for _, r := range rules {
		nr, ok := numberOf[r.call]
		if !ok {
			continue // the call does not exist on this architecture
		}
		block := r.block()
		prog = append(prog, branch(bpfJeq, nr, 0, len(block)))
		prog = append(prog, block...)
	}
	for _, c := range a.numbers {
		act, direct := marks[c.name].action(profile)
		if !direct || act == actENOSYS {
			// Decided by a block above, or equal to the default action.
			continue
		}
		prog = append(prog,
			branch(bpfJeq, c.nr, 0, 1),
			ret(act),
		)
	}
	// Invariant: a number that no line above names is not implemented. That
	// covers the calls nobody chose to allow, the numbers above the table,
	// which a newer kernel may have given to calls this table has never
	// seen, and the gaps inside it.
	prog = append(prog, ret(actENOSYS))
	if err := checkProgram(prog); err != nil {
		return nil, err
	}
	return prog, nil
}

// block returns the instructions that decide a call the rule is for. It is
// entered with the call's number in the accumulator and never left: every
// path through it ends in one of its last two instructions, which return.
//
//	load the low half of the argument
//	one test per value        any hit goes on, a miss of all goes to "other"
//	with a pointer:
//	  load its low half       not zero: "match"
//	  load its high half      not zero: "match", zero: "other"
//	return match
//	return other
func (r argRule) block() []unix.SockFilter {
	tests := len(r.values)
	pointerLen := 0
	if r.pointer != noPointer {
		pointerLen = 4
	}
	hitAt := 1 + tests                 // where a matching value goes on
	matchAt := hitAt + pointerLen      // return match
	otherAt := matchAt + 1             // return other
	to := func(from, target int) int { // offset of a jump at from to target
		return target - (from + 1)
	}

	b := []unix.SockFilter{load(argLow(r.arg))}
	for i, v := range r.values {
		at := 1 + i
		miss := 0 // try the next value
		if i == tests-1 {
			miss = to(at, otherAt)
		}
		code := uint16(bpfJeq)
		if r.anyBit {
			code = bpfJset
		}
		b = append(b, branch(code, v, to(at, hitAt), miss))
	}
	if r.pointer != noPointer {
		b = append(b,
			load(argLow(r.pointer)),
			branch(bpfJeq, 0, 0, to(hitAt+1, matchAt)),
			load(argHigh(r.pointer)),
			branch(bpfJeq, 0, to(hitAt+3, otherAt), 0),
		)
	}
	return append(b, ret(r.match), ret(r.other))
}

// checkProgram holds a finished program to what the assembler promises: it
// fits the kernel's limit, it ends in a return, and no jump leaves it or
// goes farther than longestJump.
func checkProgram(prog []unix.SockFilter) error {
	if len(prog) == 0 {
		return fmt.Errorf("seccomp: empty program")
	}
	if len(prog) > programLimit {
		return fmt.Errorf("seccomp: the program has %d instructions and the kernel takes %d at most", len(prog), programLimit)
	}
	if last := prog[len(prog)-1]; last.Code != bpfRet {
		return fmt.Errorf("seccomp: the program does not end in a return")
	}
	for pc, in := range prog {
		switch in.Code {
		case bpfJeq, bpfJset, bpfJge:
			for _, off := range []int{int(in.Jt), int(in.Jf)} {
				if off > longestJump {
					return fmt.Errorf("seccomp: instruction %d jumps over %d instructions, more than the %d the assembler allows itself", pc, off, longestJump)
				}
				if pc+1+off >= len(prog) {
					return fmt.Errorf("seccomp: instruction %d jumps past the end of the program", pc)
				}
			}
		case bpfLoad, bpfRet:
		default:
			return fmt.Errorf("seccomp: instruction %d has code %#x, which the assembler does not emit", pc, in.Code)
		}
	}
	return nil
}
