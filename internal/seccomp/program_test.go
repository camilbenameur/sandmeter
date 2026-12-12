//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"maps"
	"os"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// update rewrites the files under testdata that record what the package
// produces, instead of comparing with them:
//
//	go test ./internal/seccomp -update
//
// The difference then shows in review, which is the point of recording it.
var update = flag.Bool("update", false, "rewrite the recorded programs and runtime configurations under testdata")

const recordedPrograms = "testdata/programs.txt"

// TestProgramsAreTheRecordedOnes compares the length and the digest of the
// four programs with testdata/programs.txt.
//
// A receipt names the filter that ran by this digest, so a digest that
// changes is a different filter, and that must be a decision somebody
// reviewed, not the side effect of another change. The test also runs on
// both architectures and builds all four programs on each: if a constant the
// rules use ever differed between amd64 and arm64, one of the two runs
// would not find the recorded digest.
func TestProgramsAreTheRecordedOnes(t *testing.T) {
	var b strings.Builder
	b.WriteString("# profile architecture instructions sha256\n")
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, p Program) {
		fmt.Fprintf(&b, "%s %s %d %s\n", r.Name(), a.goarch, p.Len(), p.Digest())
	})
	got := b.String()
	if *update {
		if err := os.WriteFile(recordedPrograms, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(recordedPrograms)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("the programs are not the recorded ones.\n got:\n%s\nwant (%s):\n%s\nIf the table or the rules were changed on purpose, run the test with -update and review the difference.", got, recordedPrograms, want)
	}
}

func TestProgramIsTheSameEveryTime(t *testing.T) {
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, p Program) {
		first := p.Bytes()
		// The table is a map: building many times would show a dependence
		// on the order of its iteration.
		for i := 0; i < 30; i++ {
			again, err := Named(r.Name())
			if err != nil {
				t.Fatal(err)
			}
			q, err := again.ProgramFor(a.goarch)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(q.Bytes(), first) {
				t.Fatalf("build %d differs from the first", i+2)
			}
			if q.Digest() != p.Digest() {
				t.Fatalf("build %d has digest %s, the first %s", i+2, q.Digest(), p.Digest())
			}
		}
	})
}

func TestDigestIsTheSHA256OfTheBytes(t *testing.T) {
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, p Program) {
		sum := sha256.Sum256(p.Bytes())
		if want := hex.EncodeToString(sum[:]); p.Digest() != want {
			t.Errorf("Digest() = %q, want %q", p.Digest(), want)
		}
		if d := p.Digest(); len(d) != 64 || strings.ToLower(d) != d {
			t.Errorf("Digest() = %q: a receipt records 64 lower-case hexadecimal digits", d)
		}
	})
}

// listStart returns the index of the first instruction of the linear list:
// the point from which the program is compare-and-return pairs up to its
// last instruction.
func listStart(t *testing.T, p Program) int {
	t.Helper()
	prog := p.insns
	start := len(prog) - 1
	for start >= 2 {
		cmp, r := prog[start-2], prog[start-1]
		if cmp.Code != bpfJeq || cmp.Jt != 0 || cmp.Jf != 1 || r.Code != bpfRet {
			break
		}
		start -= 2
	}
	return start
}

func TestShapeOfTheProgram(t *testing.T) {
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, p Program) {
		prog := p.insns
		if len(prog) >= programLimit {
			t.Fatalf("%d instructions: the kernel takes %d at most", len(prog), programLimit)
		}
		if p.Len() != len(prog) || len(p.Bytes()) != 8*len(prog) {
			t.Errorf("Len() = %d and %d bytes for %d instructions", p.Len(), len(p.Bytes()), len(prog))
		}

		// The architecture check comes before anything reads the number.
		want := []unix.SockFilter{
			{Code: bpfLoad, K: dataArch},
			{Code: bpfJeq, K: a.audit, Jt: 1, Jf: 0},
			{Code: bpfRet, K: uint32(actKill)},
			{Code: bpfLoad, K: dataNr},
		}
		if a.x32 {
			want = append(want,
				unix.SockFilter{Code: bpfJge, K: x32Base, Jt: 0, Jf: 1},
				unix.SockFilter{Code: bpfRet, K: uint32(actENOSYS)},
			)
		}
		for i, in := range want {
			if prog[i] != in {
				t.Fatalf("instruction %d is %+v, want %+v", i, prog[i], in)
			}
		}

		// The last instruction is the default action.
		if last := prog[len(prog)-1]; last.Code != bpfRet || action(last.K) != actENOSYS {
			t.Errorf("the last instruction is %+v, want the return of ERRNO(ENOSYS)", last)
		}

		// Argument blocks first: nothing in the list reads an argument, and
		// the blocks are those of the rules, in their order.
		list := listStart(t, p)
		var blocks []uint32
		for pc := len(want); pc < list; {
			in := prog[pc]
			if in.Code != bpfJeq || in.Jt != 0 {
				t.Fatalf("instruction %d (%+v) does not open a block", pc, in)
			}
			blocks = append(blocks, in.K)
			pc += 1 + int(in.Jf)
		}
		var rules []uint32
		for _, rule := range r.rules {
			rules = append(rules, a.number(t, rule.call))
		}
		if fmt.Sprint(blocks) != fmt.Sprint(rules) {
			t.Errorf("the blocks before the list are for calls %v, want those of the rules, in their order: %v", blocks, rules)
		}
		for pc := list; pc < len(prog); pc++ {
			if in := prog[pc]; in.Code == bpfLoad {
				t.Errorf("instruction %d loads offset %d inside the list: the accumulator must hold the number there", pc, in.K)
			}
		}
		// Between the prelude and the list, the number is loaded once and
		// never again: a block overwrites the accumulator only on a path
		// that returns.
		for pc := len(want); pc < list; pc++ {
			if in := prog[pc]; in.Code == bpfLoad && in.K < dataArgs {
				t.Errorf("instruction %d loads offset %d: the blocks read arguments only", pc, in.K)
			}
		}

		// The list is in number order and names each number once, and only
		// the numbers whose answer is not the default one.
		lastNr := -1
		for pc := list; pc < len(prog)-1; pc += 2 {
			nr := int(prog[pc].K)
			if nr <= lastNr {
				t.Errorf("the list has number %d after %d: it is in number order, each number once", nr, lastNr)
			}
			lastNr = nr
			if action(prog[pc+1].K) == actENOSYS {
				t.Errorf("the list has a pair for number %d that returns the default action: it changes nothing and makes every refused call slower", nr)
			}
		}
		if pairs := (len(prog) - 1 - list) / 2; pairs < 250 {
			t.Errorf("the list has %d pairs: the checks above looked at too little", pairs)
		}

		// No jump goes far, whatever the length of the list.
		longest := 0
		for pc, in := range prog {
			if in.Code != bpfJeq && in.Code != bpfJset && in.Code != bpfJge {
				continue
			}
			for _, off := range []int{int(in.Jt), int(in.Jf)} {
				longest = max(longest, off)
				if pc+1+off >= len(prog) {
					t.Errorf("instruction %d jumps past the end", pc)
				}
			}
		}
		if longest > longestJump {
			t.Errorf("the longest jump skips %d instructions, more than %d", longest, longestJump)
		}
	})
}

// TestLongestListKeepsJumpsShort builds the longest list the table allows,
// every call answered by a pair, and checks that the jumps did not grow
// with it.
func TestLongestListKeepsJumpsShort(t *testing.T) {
	marks := maps.Clone(table)
	for name, m := range marks {
		if m != argued {
			marks[name] = refused
		}
	}
	for _, a := range arches() {
		prog, err := assemble(profileDefault, a, marks, argRules)
		if err != nil {
			t.Fatal(err)
		}
		if want := len(a.numbers) - len(argRules); len(prog) < 2*want {
			t.Fatalf("%s: %d instructions for %d refused calls: the list is not the long one", a.goarch, len(prog), want)
		}
		for pc, in := range prog {
			if (in.Code == bpfJeq || in.Code == bpfJset || in.Code == bpfJge) && (in.Jt > longestJump || in.Jf > longestJump) {
				t.Errorf("%s: instruction %d: jt=%d jf=%d", a.goarch, pc, in.Jt, in.Jf)
			}
		}
	}
}

func TestCheckProgram(t *testing.T) {
	ok := []unix.SockFilter{load(dataNr), branch(bpfJeq, 1, 0, 1), ret(actAllow), ret(actENOSYS)}
	if err := checkProgram(ok); err != nil {
		t.Fatalf("a sound program: %v", err)
	}
	tooLong := make([]unix.SockFilter, programLimit+1)
	for i := range tooLong {
		tooLong[i] = ret(actAllow)
	}
	far := []unix.SockFilter{load(dataNr), branch(bpfJeq, 1, 0, longestJump+1)}
	for i := 0; i < longestJump+2; i++ {
		far = append(far, ret(actAllow))
	}
	for _, tc := range []struct {
		name    string
		prog    []unix.SockFilter
		wantErr string
	}{
		{"empty", nil, "empty program"},
		{"too long", tooLong, "the kernel takes 4096 at most"},
		{"no return at the end", []unix.SockFilter{ret(actAllow), load(dataNr)}, "does not end in a return"},
		{"a jump past the end", []unix.SockFilter{load(dataNr), branch(bpfJeq, 1, 2, 0), ret(actAllow)}, "past the end"},
		{"a false branch past the end", []unix.SockFilter{load(dataNr), branch(bpfJset, 1, 0, 1), ret(actAllow)}, "past the end"},
		{"a jump that goes far", far, "more than the 16"},
		{"an instruction the assembler does not emit", []unix.SockFilter{{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 1}, ret(actAllow)}, "does not emit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkProgram(tc.prog); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want one that contains %q", err, tc.wantErr)
			}
		})
	}
}

// TestARuleTooLongForItsJumpsIsRefused: a rule with more values than a jump
// may skip would need a long jump. The assembler refuses to build it.
func TestARuleTooLongForItsJumpsIsRefused(t *testing.T) {
	var rules []argRule
	for _, r := range argRules {
		if r.call == "socket" {
			r.values = nil
			for v := uint32(1); v <= longestJump+4; v++ {
				r.values = append(r.values, v)
			}
		}
		rules = append(rules, r)
	}
	for _, a := range arches() {
		if _, err := assemble(profileDefault, a, table, rules); err == nil || !strings.Contains(err.Error(), "jumps over") {
			t.Errorf("%s: error = %v, want a refusal of the long jump", a.goarch, err)
		}
	}
}

func TestProgramBytes(t *testing.T) {
	p := Program{insns: []unix.SockFilter{
		{Code: 0x20, Jt: 0, Jf: 0, K: 4},
		{Code: 0x15, Jt: 1, Jf: 2, K: 0xc000003e},
		{Code: 0x06, K: 0x7fff0000},
	}}
	want := []byte{
		0x20, 0x00, 0, 0, 0x04, 0x00, 0x00, 0x00,
		0x15, 0x00, 1, 2, 0x3e, 0x00, 0x00, 0xc0,
		0x06, 0x00, 0, 0, 0x00, 0x00, 0xff, 0x7f,
	}
	if got := p.Bytes(); !bytes.Equal(got, want) {
		t.Errorf("Bytes() = % x\n       want % x", got, want)
	}
	// A caller that changes the bytes does not change the program.
	b := p.Bytes()
	b[0] = 0xff
	if got := p.Bytes(); !bytes.Equal(got, want) {
		t.Error("changing the result of Bytes changed the program")
	}
	var zero Program
	if zero.Len() != 0 || len(zero.Bytes()) != 0 {
		t.Errorf("the zero Program has %d instructions and %d bytes", zero.Len(), len(zero.Bytes()))
	}
}

func TestProgramFromBytes(t *testing.T) {
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, p Program) {
		q, err := ProgramFromBytes(p.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if q.Len() != p.Len() || !bytes.Equal(q.Bytes(), p.Bytes()) || q.Digest() != p.Digest() {
			t.Errorf("the program read back differs: %d instructions, digest %s; was %d, %s", q.Len(), q.Digest(), p.Len(), p.Digest())
		}
	})

	// The bytes belong to the caller: the program must not alias them.
	b := []byte{0x06, 0x00, 0, 0, 0x00, 0x00, 0xff, 0x7f}
	p, err := ProgramFromBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	digest := p.Digest()
	b[4] = 0x01
	if p.Digest() != digest {
		t.Error("changing the bytes after ProgramFromBytes changed the program")
	}

	for _, tc := range []struct {
		name    string
		size    int
		wantErr string
	}{
		{"nothing", 0, "empty program"},
		{"less than one instruction", 7, "not a whole number"},
		{"one byte too many", 9, "not a whole number"},
		{"one instruction too many", 8 * (programLimit + 1), "the kernel takes 4096 at most"},
		{"a length that would wrap 16 bits", 8 * 65537, "the kernel takes 4096 at most"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ProgramFromBytes(make([]byte, tc.size))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want one that contains %q", err, tc.wantErr)
			}
			if p.Len() != 0 {
				t.Errorf("a refused program has %d instructions", p.Len())
			}
		})
	}
	if p, err := ProgramFromBytes(make([]byte, 8*programLimit)); err != nil || p.Len() != programLimit {
		t.Errorf("a program of exactly %d instructions: %d instructions, error %v", programLimit, p.Len(), err)
	}
}

func TestInstallRefusesWhatCannotBeAFilter(t *testing.T) {
	// These must fail before anything is asked of the kernel: the test
	// process is still without a filter afterwards, which the tests that
	// follow depend on.
	var zero Program
	if err := zero.Install(); err == nil || !strings.Contains(err.Error(), "empty program") {
		t.Errorf("Install of the zero Program: error = %v", err)
	}
	long := Program{insns: make([]unix.SockFilter, programLimit+1)}
	if err := long.Install(); err == nil || !strings.Contains(err.Error(), "4096 at most") {
		t.Errorf("Install of %d instructions: error = %v", long.Len(), err)
	}
	// 65537 instructions would be length 1 in the 16-bit field.
	wrap := Program{insns: make([]unix.SockFilter, 65537)}
	if err := wrap.Install(); err == nil || !strings.Contains(err.Error(), "4096 at most") {
		t.Errorf("Install of %d instructions: error = %v", wrap.Len(), err)
	}
	if mode := seccompModeOfThisProcess(t); mode != "0" {
		t.Fatalf("the test process has seccomp mode %s after refused installs", mode)
	}
}

// TestInstallRefusesAProgramOfAnotherArchitecture: a program for the other
// architecture is valid to the kernel, and its first check would kill the
// process at the next call. Install must say so before it asks the kernel.
func TestInstallRefusesAProgramOfAnotherArchitecture(t *testing.T) {
	r, err := Named(profileDefault)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range arches() {
		if a.goarch == runtime.GOARCH {
			continue
		}
		t.Run(a.goarch, func(t *testing.T) {
			p, err := r.ProgramFor(a.goarch)
			if err != nil {
				t.Fatal(err)
			}
			// Also as bytes from another host, which is how a child
			// gets it.
			q, err := ProgramFromBytes(p.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			for name, prog := range map[string]Program{"program": p, "bytes": q} {
				err := prog.Install()
				if err == nil || !strings.Contains(err.Error(), "for "+a.goarch) || !strings.Contains(err.Error(), "is "+runtime.GOARCH) {
					t.Errorf("Install of the %s program from %s: error = %v, want one that names both architectures", runtime.GOARCH, name, err)
				}
			}
		})
	}
	if mode := seccompModeOfThisProcess(t); mode != "0" {
		t.Fatalf("the test process has seccomp mode %s after refused installs", mode)
	}
}

// TestInstallRefusesAProgramThatIsNotOurs: bytes that do not begin with the
// architecture check, here a bare allow-all filter, are not installed.
func TestInstallRefusesAProgramThatIsNotOurs(t *testing.T) {
	allowAll := Program{insns: []unix.SockFilter{{Code: bpfRet, K: unix.SECCOMP_RET_ALLOW}}}
	for name, p := range map[string]Program{
		"allow-all":     allowAll,
		"two returns":   {insns: []unix.SockFilter{ret(actAllow), ret(actAllow)}},
		"load, no test": {insns: []unix.SockFilter{load(dataArch), load(dataNr), ret(actAllow)}},
	} {
		if err := p.Install(); err == nil || !strings.Contains(err.Error(), "does not begin with the check") {
			t.Errorf("%s: Install error = %v", name, err)
		}
	}
	if mode := seccompModeOfThisProcess(t); mode != "0" {
		t.Fatalf("the test process has seccomp mode %s after refused installs", mode)
	}
}

func TestDigestOfTheZeroProgramIsEmpty(t *testing.T) {
	var zero Program
	if d := zero.Digest(); d != "" {
		t.Errorf("the zero Program has digest %q, want none: the hash of no bytes names no filter", d)
	}
	if d := (Program{insns: []unix.SockFilter{}}).Digest(); d != "" {
		t.Errorf("an empty Program has digest %q", d)
	}
}

// TestKillActionIsKillProcess pins the answer to a foreign calling
// convention to the one that ends the whole process: KILL_THREAD would
// leave the other threads of a Go program running.
func TestKillActionIsKillProcess(t *testing.T) {
	if uint32(actKill) != unix.SECCOMP_RET_KILL_PROCESS || unix.SECCOMP_RET_KILL_PROCESS != 0x80000000 {
		t.Errorf("actKill = %#x, want SECCOMP_RET_KILL_PROCESS (0x80000000)", uint32(actKill))
	}
}

// FuzzProgramFromBytes feeds the one function that reads bytes from another
// process. It must not panic, and what it accepts must read back as it came.
func FuzzProgramFromBytes(f *testing.F) {
	eachProgramSeed(f)
	for _, n := range []int{0, 7, 8, 9, 8 * 4097} {
		f.Add(make([]byte, n))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ProgramFromBytes(b)
		if err != nil {
			if p.Len() != 0 {
				t.Errorf("a refused input gave a program of %d instructions", p.Len())
			}
			return
		}
		if p.Len()*instructionSize != len(b) {
			t.Errorf("%d bytes read as %d instructions", len(b), p.Len())
		}
		if !bytes.Equal(p.Bytes(), b) {
			t.Error("Bytes() of the program read does not equal the input")
		}
		if p.Digest() == "" {
			t.Error("a program of instructions has no digest")
		}
		// Install would put a filter on the test process for good, so only
		// the check that it makes first is run: it must answer, not panic.
		_ = p.checkNative()
	})
}

// eachProgramSeed adds the Bytes of the four programs to the corpus of f.
func eachProgramSeed(f *testing.F) {
	for _, name := range []string{profileDefault, profileCompat} {
		r, err := Named(name)
		if err != nil {
			f.Fatal(err)
		}
		for _, a := range arches() {
			p, err := r.ProgramFor(a.goarch)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(p.Bytes())
		}
	}
}

// seccompModeOfThisProcess reads the Seccomp line of /proc/self/status.
func seccompModeOfThisProcess(t *testing.T) string {
	t.Helper()
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "Seccomp:"); ok {
			return strings.TrimSpace(v)
		}
	}
	t.Fatal("/proc/self/status has no Seccomp line")
	return ""
}
