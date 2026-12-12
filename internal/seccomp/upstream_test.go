//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/caps"
)

const (
	upstreamFile   = "testdata/moby/default.json"
	upstreamReadme = "testdata/moby/README"
)

// oldestKernel is the oldest kernel release sandmeter runs on. An upstream
// rule that applies "from kernel x.y on" is read for kernels from this one.
var oldestKernel = [2]int{6, 1}

// The upstream file, in its own format. Unknown fields are an error when it
// is read: a newer file with a condition this test does not understand must
// not pass for lack of looking.
type upstreamProfile struct {
	DefaultAction   string  `json:"defaultAction"`
	DefaultErrnoRet *uint32 `json:"defaultErrnoRet"`
	ArchMap         []struct {
		Architecture     string   `json:"architecture"`
		SubArchitectures []string `json:"subArchitectures"`
	} `json:"archMap"`
	Syscalls []upstreamRule `json:"syscalls"`
}

type upstreamRule struct {
	Names    []string        `json:"names"`
	Action   string          `json:"action"`
	ErrnoRet *uint32         `json:"errnoRet"`
	Args     []upstreamArg   `json:"args"`
	Comment  string          `json:"comment"`
	Includes upstreamFilters `json:"includes"`
	Excludes upstreamFilters `json:"excludes"`
}

type upstreamArg struct {
	Index    int    `json:"index"`
	Value    uint64 `json:"value"`
	ValueTwo uint64 `json:"valueTwo"`
	Op       string `json:"op"`
}

type upstreamFilters struct {
	Caps      []string `json:"caps"`
	Arches    []string `json:"arches"`
	MinKernel string   `json:"minKernel"`
}

func readUpstream(t *testing.T) upstreamProfile {
	t.Helper()
	b, err := os.ReadFile(upstreamFile)
	if err != nil {
		t.Fatal(err)
	}
	var p upstreamProfile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		t.Fatalf("%s: %v", upstreamFile, err)
	}
	if len(p.Syscalls) < 20 {
		t.Fatalf("%s has %d rules: the comparison would pass on too little", upstreamFile, len(p.Syscalls))
	}
	return p
}

// applies says whether an upstream rule is in force for a process on that
// architecture with the kept capabilities, as the upstream runtime decides
// it: a rule is left out when one of its excluded capabilities is held or
// its excluded architecture is this one, and when an included capability is
// missing or the architecture is not among the included ones.
func (r upstreamRule) applies(t *testing.T, goarch string, kept []string) bool {
	t.Helper()
	if slices.Contains(r.Excludes.Arches, goarch) {
		return false
	}
	for _, c := range r.Excludes.Caps {
		if slices.Contains(kept, c) {
			return false
		}
	}
	if r.Excludes.MinKernel != "" {
		t.Fatalf("the upstream rule for %v is excluded from kernel %s on: this test has no reading for that yet", r.Names, r.Excludes.MinKernel)
	}
	if len(r.Includes.Arches) > 0 && !slices.Contains(r.Includes.Arches, goarch) {
		return false
	}
	for _, c := range r.Includes.Caps {
		if !slices.Contains(kept, c) {
			return false
		}
	}
	if v := r.Includes.MinKernel; v != "" {
		major, minor, ok := strings.Cut(v, ".")
		a, errA := strconv.Atoi(major)
		b, errB := strconv.Atoi(minor)
		if !ok || errA != nil || errB != nil {
			t.Fatalf("the upstream rule for %v has the kernel version %q", r.Names, v)
		}
		if a > oldestKernel[0] || a == oldestKernel[0] && b > oldestKernel[1] {
			t.Fatalf("the upstream rule for %v applies from kernel %s on, which is newer than the oldest kernel sandmeter runs on (%d.%d): the table cannot follow upstream on every kernel, and somebody has to decide", r.Names, v, oldestKernel[0], oldestKernel[1])
		}
	}
	return true
}

// holds evaluates one upstream condition.
func (a upstreamArg) holds(t *testing.T, args [6]uint64) bool {
	t.Helper()
	v := args[a.Index]
	switch a.Op {
	case "SCMP_CMP_EQ":
		return v == a.Value
	case "SCMP_CMP_NE":
		return v != a.Value
	case "SCMP_CMP_LT":
		return v < a.Value
	case "SCMP_CMP_LE":
		return v <= a.Value
	case "SCMP_CMP_GT":
		return v > a.Value
	case "SCMP_CMP_GE":
		return v >= a.Value
	case "SCMP_CMP_MASKED_EQ":
		return v&a.Value == a.ValueTwo
	}
	t.Fatalf("the upstream file uses the comparison %q, which this test cannot evaluate", a.Op)
	return false
}

// upstreamView is the upstream profile as it applies to one architecture.
type upstreamView struct {
	allow map[string][]upstreamRule // the rules that allow a call
	errno map[string]uint32         // the calls answered with an errno
}

func viewUpstream(t *testing.T, p upstreamProfile, a arch) upstreamView {
	t.Helper()
	here := map[string]bool{}
	for _, c := range a.numbers {
		here[c.name] = true
	}
	v := upstreamView{allow: map[string][]upstreamRule{}, errno: map[string]uint32{}}
	for _, rule := range p.Syscalls {
		if !rule.applies(t, a.goarch, caps.OCINames()) {
			continue
		}
		for _, name := range rule.Names {
			if !here[name] {
				continue // a call of another architecture or convention
			}
			switch rule.Action {
			case "SCMP_ACT_ALLOW":
				v.allow[name] = append(v.allow[name], rule)
			case "SCMP_ACT_ERRNO":
				if rule.ErrnoRet == nil || len(rule.Args) > 0 {
					t.Fatalf("the upstream rule that refuses %s has no errno, or has conditions: this test has no reading for that", name)
				}
				v.errno[name] = *rule.ErrnoRet
			default:
				t.Fatalf("the upstream file uses the action %q for %s, which this test cannot compare", rule.Action, name)
			}
		}
	}
	return v
}

// allows says whether upstream allows the call with these arguments.
func (v upstreamView) allows(t *testing.T, name string, args [6]uint64) bool {
	t.Helper()
	for _, rule := range v.allow[name] {
		all := true
		for _, cond := range rule.Args {
			all = all && cond.holds(t, args)
		}
		if all {
			return true
		}
	}
	return false
}

func declared(call string, kind deviationKind) bool {
	for _, d := range deviations {
		if d.call == call && d.kind == kind {
			return true
		}
	}
	return false
}

// TestDefaultProfileIsUpstreamPlusDeclaredDeviations compares the default
// profile with the upstream profile for the kept capabilities, on both
// architectures: the calls that are allowed, then, for every call both
// allow, the argument values that are. Any difference that the list of
// deviations does not declare fails by name, in either direction, and so
// does a declared deviation that is no longer one.
func TestDefaultProfileIsUpstreamPlusDeclaredDeviations(t *testing.T) {
	up := readUpstream(t)
	if up.DefaultAction != "SCMP_ACT_ERRNO" {
		t.Fatalf("upstream's default action is %s: it is no longer an allow list, and nothing below means what it says", up.DefaultAction)
	}
	r, err := Named(profileDefault)
	if err != nil {
		t.Fatal(err)
	}
	real := map[deviation]bool{} // the declared deviations that were found
	found := func(call string, kind deviationKind) bool {
		for _, d := range deviations {
			if d.call == call && d.kind == kind {
				real[d] = true
				return true
			}
		}
		return false
	}

	for _, a := range arches() {
		view := viewUpstream(t, up, a)
		if len(view.allow) < 250 {
			t.Fatalf("%s: upstream allows %d calls of the table: the comparison would pass on too little", a.goarch, len(view.allow))
		}
		ruleOf := map[string]argRule{}
		for _, rule := range r.rules {
			ruleOf[rule.call] = rule
		}

		for _, c := range a.numbers {
			name, m := c.name, r.marks[c.name]
			ours := m == allowed || m == argued
			_, theirs := view.allow[name]
			switch {
			case theirs && !ours:
				if !found(name, notAllowed) {
					t.Errorf("%s: upstream allows %s and the default profile does not: allow it, or declare the deviation with its reason", a.goarch, name)
				}
				continue
			case ours && !theirs:
				if !found(name, added) {
					t.Errorf("%s: the default profile allows %s and upstream does not: take it out, or declare the deviation with its reason", a.goarch, name)
				}
				continue
			case !ours:
				continue
			}

			// Both allow the call. Compare what they allow of its arguments.
			rule, hasRule := ruleOf[name]
			var narrower, wider string
			for _, args := range upstreamSamples(view.allow[name], rule, hasRule) {
				oursAllows := !hasRule || rule.decide(args) == actAllow
				theirsAllows := view.allows(t, name, args)
				if theirsAllows && !oursAllows && narrower == "" {
					narrower = fmt.Sprintf("%#x", args)
				}
				if oursAllows && !theirsAllows && wider == "" {
					wider = fmt.Sprintf("%#x", args)
				}
			}
			if narrower != "" && !found(name, narrowed) {
				t.Errorf("%s: %s with arguments %s is allowed upstream and not here: declare the deviation with its reason", a.goarch, name, narrower)
			}
			if wider != "" && !found(name, added) {
				t.Errorf("%s: %s with arguments %s is allowed here and not upstream: the default profile must not be wider than upstream without a declared reason", a.goarch, name, wider)
			}
		}

		// What upstream answers with an errno of its own, the table answers
		// with the same one.
		for name, errno := range view.errno {
			act, direct := r.marks[name].action(profileDefault)
			if !direct || act != action(unix.SECCOMP_RET_ERRNO|errno) {
				t.Errorf("%s: upstream answers %s with errno %d; the default profile answers %s", a.goarch, name, errno, show(act))
			}
		}
		if len(view.errno) == 0 {
			t.Errorf("%s: upstream answers no call with an errno of its own: clone3 was one, and the comparison above no longer covers it", a.goarch)
		}
	}

	for _, d := range deviations {
		if !real[d] {
			t.Errorf("the deviation declared for %s (%s) is not one any more: upstream and the table agree on it; take the line out", d.call, d.why)
		}
		if d.why == "" {
			t.Errorf("the deviation declared for %s has no reason", d.call)
		}
	}
	if len(deviations) == 0 {
		t.Error("no deviation is declared: the socket rule alone is one")
	}
	if !declared("socket", narrowed) || !declared("socketpair", narrowed) {
		t.Error("the socket rules are not declared as narrower than upstream: the family list must stay the tighter one")
	}
}

// upstreamSamples returns argument vectors on which a call's two rule sets
// are compared: for every argument either side looks at, the small numbers,
// every value either side names with its neighbours, and every single bit;
// one argument at a time, and for a rule with a pointer, with it null and
// not.
func upstreamSamples(theirs []upstreamRule, ours argRule, hasRule bool) [][6]uint64 {
	values := map[uint32]bool{0xffffffff: true, 0x7fffffff: true}
	for v := uint32(0); v <= 300; v++ {
		values[v] = true
	}
	for bit := uint32(1); bit != 0; bit <<= 1 {
		values[bit] = true
	}
	indexes := map[int]bool{}
	near := func(v uint32) {
		for _, w := range []uint32{v, v - 1, v + 1} {
			values[w] = true
		}
	}
	for _, rule := range theirs {
		for _, cond := range rule.Args {
			indexes[cond.Index] = true
			near(uint32(cond.Value))
			near(uint32(cond.ValueTwo))
			// A masked comparison also changes with any bit of its mask.
			if cond.Op == "SCMP_CMP_MASKED_EQ" {
				for bit := uint32(1); bit != 0; bit <<= 1 {
					if uint32(cond.Value)&bit != 0 {
						values[bit|17] = true
					}
				}
			}
		}
	}
	pointers := []uint64{0}
	if hasRule {
		indexes[ours.arg] = true
		for _, v := range ours.values {
			near(v)
		}
		if ours.pointer != noPointer {
			pointers = append(pointers, 0x7ffd_0000_1000)
		}
	}
	sorted := make([]uint32, 0, len(values))
	for v := range values {
		sorted = append(sorted, v)
	}
	slices.Sort(sorted)
	idx := make([]int, 0, len(indexes))
	for i := range indexes {
		idx = append(idx, i)
	}
	sort.Ints(idx)

	samples := [][6]uint64{{}}
	for _, i := range idx {
		for _, v := range sorted {
			for _, p := range pointers {
				var args [6]uint64
				args[i] = uint64(v)
				if hasRule && ours.pointer != noPointer {
					args[ours.pointer] = p
				}
				samples = append(samples, args)
			}
		}
	}
	return samples
}

// TestPersonalityValuesAreUpstreams reads the set from the upstream file and
// compares it with the rule, value by value: the rule's values were copied
// by hand, and this is what says the copy is right.
func TestPersonalityValuesAreUpstreams(t *testing.T) {
	up := readUpstream(t)
	var theirs []uint32
	for _, rule := range up.Syscalls {
		if !slices.Contains(rule.Names, "personality") {
			continue
		}
		if rule.Action != "SCMP_ACT_ALLOW" || len(rule.Args) != 1 || rule.Args[0].Op != "SCMP_CMP_EQ" || rule.Args[0].Index != 0 {
			t.Fatalf("an upstream rule for personality is not of the form \"argument 0 equals a value\": %+v", rule)
		}
		theirs = append(theirs, uint32(rule.Args[0].Value))
	}
	var ours []uint32
	for _, rule := range argRules {
		if rule.call == "personality" {
			if rule.arg != 0 || rule.anyBit || rule.pointer != noPointer || rule.match != actAllow || rule.other != actEPERM {
				t.Fatalf("the personality rule is not \"argument 0 is one of the values, otherwise EPERM\": %+v", rule)
			}
			ours = append([]uint32(nil), rule.values...)
		}
	}
	slices.Sort(theirs)
	slices.Sort(ours)
	if len(theirs) == 0 || !slices.Equal(ours, theirs) {
		t.Errorf("personality values: the rule has %#x, upstream has %#x", ours, theirs)
	}
}

// TestUpstreamFileIsTheRecordedOne: the README beside the upstream file says
// which file it is. If the file changes, the record changes with it, in the
// same review.
func TestUpstreamFileIsTheRecordedOne(t *testing.T) {
	file, err := os.ReadFile(upstreamFile)
	if err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile(upstreamReadme)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(file)
	if digest := hex.EncodeToString(sum[:]); !strings.Contains(string(readme), "SHA-256  "+digest) {
		t.Errorf("%s has SHA-256 %s, which %s does not record: the file is not the one that was taken from upstream, or the record was not updated with it", upstreamFile, digest, upstreamReadme)
	}
	if !regexp.MustCompile(`(?m)^Commit   [0-9a-f]{40}$`).Match(readme) {
		t.Errorf("%s does not record the upstream commit as a full hash on a line of its own", upstreamReadme)
	}
	for _, f := range []string{"testdata/moby/LICENSE"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Errorf("the licence of the upstream file must stay beside it: %v", err)
			continue
		}
		if !strings.Contains(string(b), "Apache License") || !strings.Contains(string(b), "Version 2.0") {
			t.Errorf("%s is not the text of the Apache License 2.0", f)
		}
	}
}
