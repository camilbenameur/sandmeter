package policy

import (
	"fmt"
	"math"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// amount is one limit after its text was read, in the unit the policy in
// force holds it in: thousandths of a core, bytes, tasks or nanoseconds.
// The limits of a policy and of a ceiling are read by the same functions
// into this one type, so the two can never disagree on what a value means.
type amount struct {
	// set is false when the key was left out. Nothing else is meaningful
	// then.
	set bool
	// unlimited is true when the key holds the word "unlimited".
	unlimited bool
	// n is the value. It is at least 1 whenever valid is true and unlimited
	// is false.
	n int64
	// valid is false when the key holds something that is not a limit; the
	// reason was reported where the key was read.
	valid bool
	// text is the value as written, for a message.
	text string
}

// usable reports whether a is a limit that can be compared: written, and
// well formed.
func (a amount) usable() bool { return a.set && a.valid }

// pointer returns the limit as a policy in force holds it: nil for none.
func (a amount) pointer() *int64 {
	if !a.usable() || a.unlimited {
		return nil
	}
	n := a.n
	return &n
}

// notALimit ends the reason of every value that is zero or negative.
// Invariant: no value a file can hold turns a limit off, except the word.
const notALimit = ": a limit is a positive amount (write \"unlimited\" for no limit, or leave the key out)"

func number(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }

// readCPU reads limits.cpu. The second result is the reason the value is
// refused, empty when it is not.
func readCPU(n Number) (amount, string) {
	a, v, done := readNumber(n)
	if done {
		return a, ""
	}
	switch {
	case math.IsNaN(v) || math.IsInf(v, 0):
		return a, a.text + " is not a finite number" + notALimit
	case v <= 0:
		return a, a.text + " is not a limit" + notALimit
	case v > MaxCPUCores:
		return a, fmt.Sprintf("%s is above %d cores, the largest value accepted", a.text, MaxCPUCores)
	}
	millis, err := cpuMillis(v)
	if err != nil || millis < 1 {
		// Invariant: a limit that was written never rounds to zero, which
		// the kernel interface would read as no limit at all.
		return a, a.text + " is under 0.001, one thousandth of a core, the smallest value accepted (write \"unlimited\" for no limit, or leave the key out)"
	}
	a.n, a.valid = millis, true
	return a, ""
}

// readPIDs reads limits.pids.
func readPIDs(n Number) (amount, string) {
	a, v, done := readNumber(n)
	if done {
		return a, ""
	}
	switch {
	case math.IsNaN(v) || math.IsInf(v, 0):
		return a, a.text + " is not a finite number" + notALimit
	case v <= 0:
		return a, a.text + " is not a limit" + notALimit
	case v != math.Trunc(v):
		return a, a.text + " is not a whole number of tasks"
	case v > float64(MaxPIDs):
		return a, fmt.Sprintf("%s is above %d, the largest value accepted", a.text, MaxPIDs)
	}
	a.n, a.valid = int64(v), true
	return a, ""
}

// readNumber handles the two states of a Number that need no range: not set,
// and unlimited.
func readNumber(n Number) (a amount, v float64, done bool) {
	if !n.IsSet() {
		return amount{}, 0, true
	}
	if n.IsUnlimited() {
		return amount{set: true, unlimited: true, valid: true, text: strconv.Quote(Unlimited)}, 0, true
	}
	v, _ = n.Value()
	return amount{set: true, text: number(v)}, v, false
}

// readSize reads limits.memory or limits.disk.
func readSize(s string, least, most int64) (amount, string) {
	if s == "" {
		return amount{}, ""
	}
	a := amount{set: true, text: quote(s)}
	if s == Unlimited {
		a.unlimited, a.valid = true, true
		return a, ""
	}
	n, err := ParseBytes(s)
	switch {
	case err != nil:
		return a, err.Error() + "; \"" + Unlimited + "\" is the other value accepted"
	case n == 0:
		return a, a.text + " is not a limit" + notALimit
	case n < least:
		return a, fmt.Sprintf("%s is under %s, the smallest value accepted", a.text, bytesText(least))
	case n > most:
		return a, fmt.Sprintf("%s is above %s, the largest value accepted", a.text, bytesText(most))
	}
	a.n, a.valid = n, true
	return a, ""
}

// readWall reads limits.wall.
func readWall(s string) (amount, string) {
	if s == "" {
		return amount{}, ""
	}
	a := amount{set: true, text: quote(s)}
	if s == Unlimited {
		a.unlimited, a.valid = true, true
		return a, ""
	}
	d, err := ParseDuration(s)
	switch {
	case err != nil:
		return a, err.Error() + "; \"" + Unlimited + "\" is the other value accepted"
	case d <= 0:
		return a, a.text + " is not a limit" + notALimit
	case d > MaxWall:
		return a, fmt.Sprintf("%s is above %s, the largest value accepted", a.text, MaxWall)
	}
	a.n, a.valid = int64(d), true
	return a, ""
}

// bytesText writes a number of bytes the way a file would: with the largest
// binary unit that divides it.
func bytesText(n int64) string {
	for _, u := range []struct {
		name string
		size int64
	}{{"PiB", 1 << 50}, {"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}} {
		if n >= u.size && n%u.size == 0 {
			return strconv.FormatInt(n/u.size, 10) + u.name
		}
	}
	return strconv.FormatInt(n, 10) + " bytes"
}

// limits are the five limits of a policy or of a ceiling, read.
type limits struct {
	cpu, memory, pids, wall, disk amount
}

// limitKeys names the five limits in the order of the schema, and list
// returns them in that order.
var limitKeys = [...]string{KeyLimitCPU, KeyLimitMemory, KeyLimitPIDs, KeyLimitWall, KeyLimitDisk}

func (l *limits) list() [len(limitKeys)]*amount {
	return [...]*amount{&l.cpu, &l.memory, &l.pids, &l.wall, &l.disk}
}

// readLimits reads the five limits and reports each malformed one under
// prefix + its key.
func readLimits(l Limits, prefix string, report func(key, reason string)) limits {
	var out limits
	note := func(key string, a amount, reason string) amount {
		if reason != "" {
			report(prefix+key, reason)
		}
		return a
	}
	a, why := readCPU(l.CPU)
	out.cpu = note(KeyLimitCPU, a, why)
	a, why = readSize(l.Memory, MinMemory, MaxMemory)
	out.memory = note(KeyLimitMemory, a, why)
	a, why = readPIDs(l.PIDs)
	out.pids = note(KeyLimitPIDs, a, why)
	a, why = readWall(l.Wall)
	out.wall = note(KeyLimitWall, a, why)
	a, why = readSize(l.Disk, MinDisk, MaxDisk)
	out.disk = note(KeyLimitDisk, a, why)
	return out
}

// Longest texts a policy may hold outside its lists of names. They are what
// a path can be on Linux.
const (
	maxWorkdirBytes = 4096
	maxPatternBytes = 4096
)

// values is a Policy with every value read: limits in their units, and
// destinations parsed. A field keeps its zero value when the key was left
// out or holds something malformed.
type values struct {
	limits limits
	upper  string
	mode   string
	// allow has one element for each entry of network.allow, in place; the
	// element of an entry that did not parse is the zero Dest, which admits
	// nothing.
	allow        []Dest
	readOnlyRoot *bool
	profile      string
}

// profileRank orders the syscall profiles from strictest to weakest. ok is
// false for a name that is not a profile.
func profileRank(profile string) (rank int, ok bool) {
	switch profile {
	case ProfileDefault:
		return 0, true
	case ProfileCompat:
		return 1, true
	case ProfileOff:
		return 2, true
	}
	return 0, false
}

func oneOf(got string, allowed ...string) string {
	quoted := make([]string, len(allowed))
	for i, a := range allowed {
		quoted[i] = strconv.Quote(a)
	}
	return fmt.Sprintf("%s is not %s", quote(got), strings.Join(quoted, " or "))
}

// read reads every value of p and returns, with them, every value that is
// malformed on its own account, whatever the ceiling: the first half of
// what Within reports, and what Parse refuses a file for.
func (p Policy) read() (values, Violations) {
	var v values
	var vs Violations
	bad := func(key, reason string) {
		vs = append(vs, Violation{Key: key, Reason: reason})
	}

	if p.Version != 0 && p.Version != Version2 {
		bad("version", fmt.Sprintf("%d is not the version of this schema, which is %d", p.Version, Version2))
	}

	v.limits = readLimits(p.Limits, "", bad)

	switch p.Storage.Upper {
	case "", UpperDisk, UpperTmpfs:
		v.upper = p.Storage.Upper
	default:
		bad("storage.upper", oneOf(p.Storage.Upper, UpperDisk, UpperTmpfs))
	}
	// The quota exists only on the tmpfs layer. Accepting the key with any
	// other storage would record a limit that nothing enforces.
	if v.limits.disk.set && p.Storage.Upper != UpperTmpfs {
		bad(KeyLimitDisk, "a disk quota exists only with storage.upper = \""+UpperTmpfs+"\": set that key, or remove this one (without a quota, the free-space floor of the host still applies)")
	}

	switch p.Network.Mode {
	case "", NetworkNone, NetworkProxy:
		v.mode = p.Network.Mode
	default:
		bad("network.mode", oneOf(p.Network.Mode, NetworkNone, NetworkProxy))
	}
	switch {
	case p.Network.Mode == NetworkProxy && len(p.Network.Allow) == 0:
		bad("network.allow", "the list is empty: name at least one destination, or use network.mode = \""+NetworkNone+"\"")
	case p.Network.Mode != NetworkProxy && len(p.Network.Allow) > 0:
		bad("network.allow", "the list must be empty unless network.mode is \""+NetworkProxy+"\"")
	}
	v.allow = readAllow(p.Network.Allow, "network.allow", bad)

	v.readOnlyRoot = p.Filesystem.ReadOnlyRoot

	if _, ok := profileRank(p.Syscalls.Profile); ok || p.Syscalls.Profile == "" {
		v.profile = p.Syscalls.Profile
	} else {
		bad("syscalls.profile", oneOf(p.Syscalls.Profile, ProfileDefault, ProfileCompat, ProfileOff))
	}

	names := make([]string, 0, len(p.Process.Env))
	for name := range p.Process.Env {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		value := p.Process.Env[name]
		switch {
		case !ValidEnvName(name):
			bad("process.env", "the name "+quote(name)+" is not a variable name: "+envNameRule)
		case !utf8.ValidString(value) || strings.ContainsRune(value, 0):
			bad("process.env", "the value of "+name+" is not UTF-8 text without a NUL byte")
		}
	}
	readEnvPass(p.Process.EnvPass, "process.env_pass", bad)
	for i, name := range p.Process.EnvPass {
		if _, literal := p.Process.Env[name]; literal && ValidEnvName(name) {
			bad(indexed("process.env_pass", i), name+" is also set in process.env: a variable is given a value there or passed from the client, not both")
		}
	}

	if w := p.Process.Workdir; w != "" {
		switch {
		case len(w) > maxWorkdirBytes || !utf8.ValidString(w) || strings.ContainsRune(w, 0):
			bad("process.workdir", fmt.Sprintf("the path is not UTF-8 text of at most %d bytes without a NUL byte", maxWorkdirBytes))
		case w[0] != '/' || path.Clean(w) != w:
			bad("process.workdir", quote(w)+" is not an absolute path in its shortest form (no \".\", \"..\", doubled or trailing slash)")
		}
	}

	for i, pattern := range p.Workspace.Exclude {
		switch {
		case pattern == "":
			bad(indexed("workspace.exclude", i), "the pattern is empty")
		case len(pattern) > maxPatternBytes || !utf8.ValidString(pattern) || strings.ContainsRune(pattern, 0):
			bad(indexed("workspace.exclude", i), fmt.Sprintf("the pattern is not UTF-8 text of at most %d bytes without a NUL byte", maxPatternBytes))
		}
	}
	return v, vs
}

const envNameRule = "a letter or an underscore, then letters, digits and underscores"

func indexed(key string, i int) string { return key + "[" + strconv.Itoa(i) + "]" }

// readAllow parses an allow list with ParseDest, the parser the proxy runs
// on the target of a request, and reports each entry it refuses under
// key[i].
func readAllow(entries []string, key string, report func(key, reason string)) []Dest {
	if len(entries) == 0 {
		return nil
	}
	out := make([]Dest, len(entries))
	for i, entry := range entries {
		d, err := ParseDest(entry)
		if err != nil {
			report(indexed(key, i), quote(entry)+": "+err.Error())
			continue
		}
		out[i] = d
	}
	return out
}

// readEnvPass checks a list of variable names and reports each that is not
// one under key[i].
func readEnvPass(names []string, key string, report func(key, reason string)) {
	for i, name := range names {
		if !ValidEnvName(name) {
			report(indexed(key, i), quote(name)+" is not a variable name: "+envNameRule)
		}
	}
}

// schemaOrder lists the keys of the schema in the order a list of
// violations follows.
var schemaOrder = []string{
	KeyBackend,
	"ceiling",
	"policy",
	"version",
	KeyLimitCPU, KeyLimitMemory, KeyLimitPIDs, KeyLimitWall, KeyLimitDisk,
	"storage.upper",
	"network.mode", "network.allow",
	"filesystem.read_only_root",
	"syscalls.profile",
	"process.env", "process.env_pass", "process.workdir",
	"workspace.exclude",
}

// place returns where a key stands in the schema, the place of the key
// under "ceiling." for a key of a ceiling, and the index of an element of a
// list ("network.allow[2]"), -1 for the list itself. A key that is not of
// the schema, such as the name of a control every session needs, stands
// after all of them. The keys of a ceiling stand together, before those of
// a policy, each group in the order of the schema.
func place(key string) (rank, sub, index int) {
	index = -1
	if open := strings.IndexByte(key, '['); open > 0 && strings.HasSuffix(key, "]") {
		if i, err := strconv.Atoi(key[open+1 : len(key)-1]); err == nil {
			key, index = key[:open], i
		}
	}
	if rest, ok := strings.CutPrefix(key, "ceiling."); ok {
		rank, _, _ = place(rest)
		return placeOf("ceiling"), rank, index
	}
	if key == "ceiling" {
		// The fault that is about the table as a whole (an unknown key)
		// stands after the faults of its keys.
		return placeOf(key), len(schemaOrder), index
	}
	return placeOf(key), 0, index
}

// placeOf returns the position of key in schemaOrder, or the length of it.
func placeOf(key string) int {
	for rank, k := range schemaOrder {
		if k == key {
			return rank
		}
	}
	return len(schemaOrder)
}

// mostPerKey is the number of violations listed for one key, or for the
// elements of one list: a policy of a few hundred kilobytes can have tens of
// thousands of entries wrong, and the message that says so must not be a
// multiple of the file that caused it. Further violations of the key are
// counted in one line that follows the last one listed; a key with any
// violation always has at least one, so what is decided does not depend on
// the cap.
const mostPerKey = 20

// inSchemaOrder sorts violations by the place of their key, keeping the
// order in which the violations of one key were found, and lists at most
// mostPerKey of each key or list (see mostPerKey).
func inSchemaOrder(vs Violations) Violations {
	sort.SliceStable(vs, func(i, j int) bool {
		ri, si, ii := place(vs[i].Key)
		rj, sj, ij := place(vs[j].Key)
		if ri != rj {
			return ri < rj
		}
		if si != sj {
			return si < sj
		}
		return ii < ij
	})
	if len(vs) <= mostPerKey {
		return vs
	}
	family := func(key string) string {
		if open := strings.IndexByte(key, '['); open > 0 && strings.HasSuffix(key, "]") {
			return key[:open]
		}
		return key
	}
	seen := map[string]int{}
	lastShown := map[string]int{}
	for i, v := range vs {
		f := family(v.Key)
		seen[f]++
		if seen[f] <= mostPerKey {
			lastShown[f] = i
		}
	}
	out := make(Violations, 0, len(vs))
	for i, v := range vs {
		f := family(v.Key)
		if lastShown[f] < i {
			continue
		}
		out = append(out, v)
		if lastShown[f] == i && seen[f] > mostPerKey {
			out = append(out, Violation{Key: f, Reason: fmt.Sprintf("and %d more like these (%d in all): only the first %d are listed", seen[f]-mostPerKey, seen[f], mostPerKey)})
		}
	}
	return out
}
