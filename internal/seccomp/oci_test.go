//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// eachConfiguration runs f on the runtime configuration of both profiles
// for both architectures.
func eachConfiguration(t *testing.T, f func(t *testing.T, r Ruleset, a arch, raw json.RawMessage, doc ociSeccomp)) {
	t.Helper()
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, _ Program) {
		raw, err := r.ociFor(a.goarch)
		if err != nil {
			t.Fatal(err)
		}
		var doc ociSeccomp
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&doc); err != nil {
			t.Fatalf("the configuration is not what its own type reads: %v", err)
		}
		f(t, r, a, raw, doc)
	})
}

// layOut writes a configuration with one rule per line: the form of the
// recorded files, in which a change to one rule is a change to one line.
func layOut(doc ociSeccomp) []byte {
	var b bytes.Buffer
	line := func(v any) string {
		s, err := json.Marshal(v)
		if err != nil {
			panic(err) // strings and numbers only
		}
		return string(s)
	}
	fmt.Fprintf(&b, "{\n")
	fmt.Fprintf(&b, " \"defaultAction\": %s,\n", line(doc.DefaultAction))
	fmt.Fprintf(&b, " \"defaultErrnoRet\": %s,\n", line(doc.DefaultErrnoRet))
	fmt.Fprintf(&b, " \"architectures\": %s,\n", line(doc.Architectures))
	fmt.Fprintf(&b, " \"syscalls\": [\n")
	for i, s := range doc.Syscalls {
		sep := ","
		if i == len(doc.Syscalls)-1 {
			sep = ""
		}
		fmt.Fprintf(&b, "  %s%s\n", line(s), sep)
	}
	fmt.Fprintf(&b, " ]\n}\n")
	return b.Bytes()
}

// TestRuntimeConfigurationIsTheRecordedOne compares the configuration of
// each profile and architecture with the file recorded under testdata/oci.
func TestRuntimeConfigurationIsTheRecordedOne(t *testing.T) {
	eachConfiguration(t, func(t *testing.T, r Ruleset, a arch, raw json.RawMessage, doc ociSeccomp) {
		file := fmt.Sprintf("testdata/oci/%s-%s.json", r.Name(), a.goarch)
		got := layOut(doc)

		// The laid-out form is the same document as the one OCI returns.
		var compact bytes.Buffer
		if err := json.Compact(&compact, got); err != nil {
			t.Fatalf("the laid-out form is not JSON: %v", err)
		}
		if !bytes.Equal(compact.Bytes(), raw) {
			t.Fatalf("the laid-out form of the configuration is not the configuration: the recorded file would not be what a runtime is given")
		}

		if *update {
			if err := os.MkdirAll("testdata/oci", 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, got, 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("the configuration is not the recorded one (%s). If the table or the rules were changed on purpose, run the test with -update and review the difference.\n%s", file, firstDifference(got, want))
		}
	})
}

// firstDifference shows the first line on which two texts differ.
func firstDifference(got, want []byte) string {
	g, w := bytes.Split(got, []byte("\n")), bytes.Split(want, []byte("\n"))
	for i := 0; i < len(g) || i < len(w); i++ {
		var gl, wl []byte
		if i < len(g) {
			gl = g[i]
		}
		if i < len(w) {
			wl = w[i]
		}
		if !bytes.Equal(gl, wl) {
			const most = 300
			if len(gl) > most {
				gl = append(gl[:most:most], "..."...)
			}
			if len(wl) > most {
				wl = append(wl[:most:most], "..."...)
			}
			return fmt.Sprintf("line %d:\n got: %s\nwant: %s", i+1, gl, wl)
		}
	}
	return "no difference found"
}

func TestOCIIsForTheRunningArchitecture(t *testing.T) {
	for _, name := range []string{profileDefault, profileCompat} {
		r, err := Named(name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.OCI()
		if err != nil {
			t.Fatal(err)
		}
		want, err := r.ociFor(runtime.GOARCH)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: OCI() is not the configuration of %s", name, runtime.GOARCH)
		}
		if !json.Valid(got) {
			t.Errorf("%s: OCI() is not JSON", name)
		}
	}
}

// holds evaluates one condition of a configuration as the runtime
// specification defines it, on the whole 64-bit argument.
func (c ociArg) holds(t *testing.T, args [6]uint64) bool {
	t.Helper()
	v := args[c.Index]
	switch c.Op {
	case ociMaskedEq:
		return v&c.Value == c.ValueTwo
	case ociEq:
		return v == c.Value
	case ociNe:
		return v != c.Value
	}
	t.Fatalf("the configuration uses the comparison %q", c.Op)
	return false
}

// answer evaluates a configuration for one call by name. Every rule whose
// conditions all hold is taken, in no order: if two of them disagree the
// configuration has no single reading, and that is an error here.
func (doc ociSeccomp) answer(t *testing.T, name string, args [6]uint64) action {
	t.Helper()
	of := func(actionName string, errno *uint32) action {
		switch {
		case actionName == ociAllow && errno == nil:
			return actAllow
		case actionName == ociErrno && errno != nil:
			return action(unix.SECCOMP_RET_ERRNO | *errno)
		}
		t.Fatalf("%s: action %q with errno %v", name, actionName, errno)
		return 0
	}
	var answers []action
	for _, s := range doc.Syscalls {
		if !slices.Contains(s.Names, name) {
			continue
		}
		all := true
		for _, cond := range s.Args {
			all = all && cond.holds(t, args)
		}
		if all {
			answers = append(answers, of(s.Action, s.ErrnoRet))
		}
	}
	if len(answers) == 0 {
		return of(doc.DefaultAction, &doc.DefaultErrnoRet)
	}
	for _, a := range answers[1:] {
		if a != answers[0] {
			t.Fatalf("%s with arguments %#x: rules that hold together answer %s and %s: the outcome would depend on the order a runtime tries them in", name, args, show(answers[0]), show(a))
		}
	}
	return answers[0]
}

// TestRuntimeConfigurationAnswersAsTheProgram holds the configuration to
// the same table as the program: for every call of the architecture, and
// for a grid of arguments where a rule looks at them, a runtime that reads
// the configuration answers what the program answers.
func TestRuntimeConfigurationAnswersAsTheProgram(t *testing.T) {
	eachConfiguration(t, func(t *testing.T, r Ruleset, a arch, _ json.RawMessage, doc ociSeccomp) {
		if doc.DefaultAction != ociErrno || doc.DefaultErrnoRet != uint32(unix.ENOSYS) {
			t.Errorf("default action %s with errno %d, want %s with %d (ENOSYS)", doc.DefaultAction, doc.DefaultErrnoRet, ociErrno, unix.ENOSYS)
		}
		if len(doc.Architectures) != 1 || doc.Architectures[0] != a.oci {
			t.Errorf("architectures %v, want only %s: a second calling convention would be judged by the names of this one", doc.Architectures, a.oci)
		}
		ruleOf := map[string]argRule{}
		for _, rule := range r.rules {
			ruleOf[rule.call] = rule
		}
		for _, s := range a.numbers {
			samples := [][6]uint64{{}, {^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}}
			if rule, ok := ruleOf[s.name]; ok {
				for _, v := range interesting(rule) {
					for _, pointer := range []uint64{0, 1, 0x7ffd_0000_1000, 1 << 32, 1 << 63} {
						var args [6]uint64
						args[rule.arg] = v
						if rule.pointer != noPointer {
							args[rule.pointer] = pointer
						}
						samples = append(samples, args)
					}
				}
			}
			for _, args := range samples {
				c := call{nr: s.nr, arch: a.audit, args: args}
				want := r.expect(a, c)
				if got := doc.answer(t, s.name, args); got != want {
					t.Errorf("%s with arguments %#x: the configuration answers %s and the table says %s", s.name, args, show(got), show(want))
				}
			}
		}
	})
}

// TestRuntimeConfigurationShape checks what the evaluation above cannot see.
func TestRuntimeConfigurationShape(t *testing.T) {
	eachConfiguration(t, func(t *testing.T, r Ruleset, a arch, _ json.RawMessage, doc ociSeccomp) {
		here := map[string]bool{}
		for _, s := range a.numbers {
			here[s.name] = true
		}
		unconditional, conditional := map[string]int{}, map[string]int{}
		for _, s := range doc.Syscalls {
			if len(s.Names) == 0 {
				t.Error("a rule without a name")
			}
			if !slices.IsSorted(s.Names) {
				t.Errorf("the names of a rule are not in order: %v", s.Names)
			}
			for _, name := range s.Names {
				if !here[name] {
					t.Errorf("the configuration names %s, which %s does not have", name, a.goarch)
				}
				if len(s.Args) == 0 {
					unconditional[name]++
				} else {
					conditional[name]++
				}
			}
			for _, cond := range s.Args {
				// A comparison of a 32-bit argument reads the low half and
				// ignores the high one, as the program does.
				if cond.Op == ociMaskedEq && (cond.Value > low32 || cond.ValueTwo > low32 || cond.Value == 0) {
					t.Errorf("%v: masked comparison with mask %#x and value %#x: the mask of a 32-bit argument is within the low half and not empty", s.Names, cond.Value, cond.ValueTwo)
				}
				if cond.Op != ociMaskedEq && cond.Value != 0 {
					t.Errorf("%v: %s with %#x: only a pointer is compared whole, and only with null", s.Names, cond.Op, cond.Value)
				}
			}
		}
		for name, n := range unconditional {
			// A runtime may let a rule without conditions take the place of
			// every conditional rule for the same call.
			if n > 1 || conditional[name] > 0 {
				t.Errorf("%s has %d rules without conditions and %d with: it must have one of the first kind or only the second", name, n, conditional[name])
			}
		}
		for _, rule := range r.rules {
			if unconditional[rule.call] > 0 || conditional[rule.call] == 0 {
				t.Errorf("%s has an argument rule: the configuration must give it conditional rules only", rule.call)
			}
			// Each value of the rule is compared on the low 32 bits.
			for _, v := range rule.values {
				mask := uint64(low32)
				if rule.anyBit {
					continue
				}
				found := false
				for _, s := range doc.Syscalls {
					if slices.Contains(s.Names, rule.call) && len(s.Args) > 0 && s.Args[0] == (ociArg{Index: rule.arg, Value: mask, ValueTwo: uint64(v), Op: ociMaskedEq}) {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: no rule compares argument %d with %#x under the mask %#x", rule.call, rule.arg, v, mask)
				}
			}
		}
		// The call that is absent on purpose is written down, with its
		// errno, and does not rely on the default action.
		clone3 := false
		for _, s := range doc.Syscalls {
			if slices.Contains(s.Names, "clone3") {
				clone3 = s.Action == ociErrno && s.ErrnoRet != nil && *s.ErrnoRet == uint32(unix.ENOSYS) && len(s.Args) == 0
			}
		}
		if !clone3 {
			t.Error("clone3 is not answered ENOSYS by a rule of its own")
		}
	})
}

// TestOutside checks the cutting of "every 32-bit value not in a set" into
// masked comparisons: exactly one holds for a value outside the set, none
// for a member.
func TestOutside(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	sets := [][]uint32{
		nil,
		{0},
		{0xffffffff},
		{0, 0xffffffff},
		{unix.AF_UNIX, unix.AF_INET, unix.AF_INET6, unix.AF_NETLINK},
		{0, 0x0008, 0x20000, 0x20008, 0xffffffff},
		{unix.TIOCSTI, unix.TIOCLINUX},
		{0x80000000},
		{1, 2, 3, 4, 5, 6, 7},
	}
	for i := 0; i < 40; i++ {
		var set []uint32
		for n := rng.IntN(12); len(set) < n; {
			if v := rng.Uint32() >> rng.IntN(32); !slices.Contains(set, v) {
				set = append(set, v)
			}
		}
		sets = append(sets, set)
	}
	for _, set := range sets {
		patterns := outside(set)
		if most := 32*len(set) + 1; len(patterns) > most {
			t.Errorf("set %#x: %d comparisons, more than %d", set, len(patterns), most)
		}
		values := []uint32{0, 1, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff}
		for _, m := range set {
			values = append(values, m, m-1, m+1, m^0x80000000)
			for bit := uint32(1); bit != 0; bit <<= 1 {
				values = append(values, m^bit)
			}
		}
		for i := 0; i < 2000; i++ {
			values = append(values, rng.Uint32(), rng.Uint32()>>rng.IntN(32))
		}
		for _, v := range values {
			holding := 0
			for _, p := range patterns {
				if p.datum&^p.mask != 0 {
					t.Fatalf("set %#x: the comparison (v & %#x) == %#x can never hold", set, p.mask, p.datum)
				}
				if v&p.mask == p.datum {
					holding++
				}
			}
			want := 1
			if slices.Contains(set, v) {
				want = 0
			}
			if holding != want {
				t.Fatalf("set %#x, value %#x: %d comparisons hold, want %d", set, v, holding, want)
			}
		}
	}
}
