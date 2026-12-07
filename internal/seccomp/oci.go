//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sort"

	"golang.org/x/sys/unix"
)

// The linux.seccomp object of an OCI runtime configuration, with the field
// names of the runtime specification.
type ociSeccomp struct {
	DefaultAction   string       `json:"defaultAction"`
	DefaultErrnoRet uint32       `json:"defaultErrnoRet"`
	Architectures   []string     `json:"architectures"`
	Syscalls        []ociSyscall `json:"syscalls"`
}

type ociSyscall struct {
	Names    []string `json:"names"`
	Action   string   `json:"action"`
	ErrnoRet *uint32  `json:"errnoRet,omitempty"`
	Args     []ociArg `json:"args,omitempty"`
}

// ociArg is one condition on an argument. With SCMP_CMP_MASKED_EQ it reads
// (argument & Value) == ValueTwo; with the other operators the argument is
// compared with Value as 64 bits.
type ociArg struct {
	Index    int    `json:"index"`
	Value    uint64 `json:"value"`
	ValueTwo uint64 `json:"valueTwo"`
	Op       string `json:"op"`
}

const (
	ociAllow    = "SCMP_ACT_ALLOW"
	ociErrno    = "SCMP_ACT_ERRNO"
	ociMaskedEq = "SCMP_CMP_MASKED_EQ"
	ociEq       = "SCMP_CMP_EQ"
	ociNe       = "SCMP_CMP_NE"

	// low32 is the mask that makes a masked comparison read the low half of
	// an argument and ignore the high one, as the programs do.
	low32 = 0xffffffff
)

// OCI returns the profile as the linux.seccomp object of an OCI runtime
// configuration, for the architecture this process runs on: the same table
// and the same argument rules as Program, for a runtime that builds its own
// filter from a configuration.
//
// Rules of such an object have no order that every runtime agrees on, and
// no "otherwise": one runtime tries them in the order written, another
// builds a tree in which a rule without conditions takes the place of the
// conditional rules for the same call. So each argument rule is written as
// alternatives that cover every value of the argument and of which no two
// with different answers hold together: the values it names, one condition
// each, and the rest of the 32-bit space cut into masked comparisons. A call
// with an argument rule never has a rule without conditions and never falls
// to the default action. Whatever the order in which a runtime tries the
// alternatives, one answer comes out, the one the program gives.
//
// Every comparison of a 32-bit argument is SCMP_CMP_MASKED_EQ with a mask
// inside the low half: like the programs, the object ignores the high half.
//
// What the object cannot say, and a program does: the answers to a call
// made through another calling convention and to an x32 number are the
// runtime's own, drawn from the one architecture listed. Whether a runtime
// honours the errno given for the default action and for a rule is its own
// matter too: one that does not answers with an errno of its choosing where
// a program answers ENOSYS or EAFNOSUPPORT.
func (r Ruleset) OCI() (json.RawMessage, error) {
	return r.ociFor(runtime.GOARCH)
}

func (r Ruleset) ociFor(goarch string) (json.RawMessage, error) {
	if r.name == "" {
		return nil, errors.New("seccomp: no profile: a Ruleset comes from Named")
	}
	a, err := archFor(goarch)
	if err != nil {
		return nil, err
	}
	if err := checkTable(r.marks, r.rules); err != nil {
		return nil, err
	}
	out := ociSeccomp{
		DefaultAction:   ociErrno,
		DefaultErrnoRet: uint32(unix.ENOSYS),
		Architectures:   []string{a.oci},
	}

	// The calls answered whatever their arguments, one entry per answer. A
	// call nobody chose to allow has no entry: it gets the default action,
	// as in a program. A call that is absent on purpose has one, so that
	// the decision is written down where the object is read.
	here := map[string]bool{}
	byAnswer := map[action][]string{}
	for _, c := range a.numbers {
		here[c.name] = true
		m := r.marks[c.name]
		act, direct := m.action(r.name)
		if !direct || (act == actENOSYS && m != absent) {
			continue
		}
		byAnswer[act] = append(byAnswer[act], c.name)
	}
	for _, act := range []action{actAllow, actEPERM, actENOSYS} {
		names := byAnswer[act]
		if len(names) == 0 {
			continue
		}
		sort.Strings(names)
		entry, err := ociEntry(names, act, nil)
		if err != nil {
			return nil, err
		}
		out.Syscalls = append(out.Syscalls, entry)
	}

	for _, rule := range r.rules {
		if !here[rule.call] {
			continue
		}
		for _, alt := range rule.alternatives() {
			entry, err := ociEntry([]string{rule.call}, alt.act, alt.when)
			if err != nil {
				return nil, err
			}
			out.Syscalls = append(out.Syscalls, entry)
		}
	}
	return json.Marshal(out)
}

func ociEntry(names []string, act action, when []ociArg) (ociSyscall, error) {
	entry := ociSyscall{Names: names, Args: when}
	switch {
	case act == actAllow:
		entry.Action = ociAllow
	case uint32(act)&unix.SECCOMP_RET_ACTION_FULL == unix.SECCOMP_RET_ERRNO:
		errno := uint32(act) & unix.SECCOMP_RET_DATA
		entry.Action, entry.ErrnoRet = ociErrno, &errno
	default:
		return ociSyscall{}, fmt.Errorf("seccomp: the action %#x for %v has no place in a runtime configuration", uint32(act), names)
	}
	return entry, nil
}

// alternative is one case of an argument rule: when every condition holds,
// the answer is act.
type alternative struct {
	when []ociArg
	act  action
}

// alternatives writes the rule as cases that cover every call and of which
// no two with different answers can hold at once.
func (r argRule) alternatives() []alternative {
	arg := func(mask, datum uint32) ociArg {
		return ociArg{Index: r.arg, Value: uint64(mask), ValueTwo: uint64(datum), Op: ociMaskedEq}
	}
	var alts []alternative
	if r.anyBit {
		// A bit of the mask is set: one case per bit. None is set: one case.
		mask := r.values[0]
		for bit := uint32(1); bit != 0; bit <<= 1 {
			if mask&bit != 0 {
				alts = append(alts, r.matching(arg(bit, bit))...)
			}
		}
		return append(alts, alternative{when: []ociArg{arg(mask, 0)}, act: r.other})
	}
	for _, v := range r.values {
		alts = append(alts, r.matching(arg(low32, v))...)
	}
	for _, p := range outside(r.values) {
		alts = append(alts, alternative{when: []ociArg{arg(p.mask, p.datum)}, act: r.other})
	}
	return alts
}

// matching returns the cases for an argument that satisfies the rule's
// comparison: the match itself, and with a pointer the two cases the pointer
// splits it into.
func (r argRule) matching(compared ociArg) []alternative {
	if r.pointer == noPointer {
		return []alternative{{when: []ociArg{compared}, act: r.match}}
	}
	return []alternative{
		{when: []ociArg{compared, {Index: r.pointer, Value: 0, Op: ociNe}}, act: r.match},
		{when: []ociArg{compared, {Index: r.pointer, Value: 0, Op: ociEq}}, act: r.other},
	}
}

// maskedEq is the comparison (v & mask) == datum.
type maskedEq struct {
	mask, datum uint32
}

// outside returns comparisons of which exactly one holds for every 32-bit
// value that is not in set, and none for a value that is. It walks the
// values bit by bit from the top: wherever all the members that share a
// prefix have the same next bit, the values with that prefix and the other
// bit are one comparison.
func outside(set []uint32) []maskedEq {
	var out []maskedEq
	var walk func(prefix uint32, depth int, members []uint32)
	walk = func(prefix uint32, depth int, members []uint32) {
		if len(members) == 0 {
			var mask uint32
			if depth > 0 {
				mask = ^uint32(0) << (32 - depth)
			}
			out = append(out, maskedEq{mask: mask, datum: prefix})
			return
		}
		if depth == 32 {
			return // prefix is a member
		}
		bit := uint32(1) << (31 - depth)
		var zeros, ones []uint32
		for _, m := range members {
			if m&bit != 0 {
				ones = append(ones, m)
			} else {
				zeros = append(zeros, m)
			}
		}
		walk(prefix, depth+1, zeros)
		walk(prefix|bit, depth+1, ones)
	}
	walk(0, 0, set)
	return out
}
