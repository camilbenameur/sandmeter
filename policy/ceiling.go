package policy

import (
	"encoding/json"
	"errors"
	"sort"
)

// Filled returns c with every key it leaves out taken from BuiltinCeiling:
// the ceiling in force for an operator file whose [ceiling] table is c. A
// key that is left out never means "no bound".
func (c Ceiling) Filled() Ceiling {
	b := BuiltinCeiling()
	if !c.Limits.CPU.IsSet() {
		c.Limits.CPU = b.Limits.CPU
	}
	if c.Limits.Memory == "" {
		c.Limits.Memory = b.Limits.Memory
	}
	if !c.Limits.PIDs.IsSet() {
		c.Limits.PIDs = b.Limits.PIDs
	}
	if c.Limits.Wall == "" {
		c.Limits.Wall = b.Limits.Wall
	}
	if c.Limits.Disk == "" {
		c.Limits.Disk = b.Limits.Disk
	}
	if c.Storage.Upper == "" {
		c.Storage.Upper = b.Storage.Upper
	}
	if c.Network.Mode == "" {
		c.Network.Mode = b.Network.Mode
	}
	if c.Network.Allow == nil {
		c.Network.Allow = b.Network.Allow
	}
	if c.Filesystem.ReadOnlyRoot == nil {
		c.Filesystem.ReadOnlyRoot = b.Filesystem.ReadOnlyRoot
	}
	if c.Syscalls.Profile == "" {
		c.Syscalls.Profile = b.Syscalls.Profile
	}
	if c.Process.EnvPass == nil {
		c.Process.EnvPass = b.Process.EnvPass
	}
	return c
}

// bounds is a Ceiling with every key filled in and every value read: what
// a policy is compared with.
type bounds struct {
	limits limits
	// tmpfs is true when a policy may put its writable layer in memory.
	tmpfs bool
	// proxy is true when a policy may have the proxy as a way out, to the
	// destinations of allow.
	proxy bool
	allow []Dest
	// readOnlyRoot is true when every policy must have a read-only root.
	readOnlyRoot bool
	// profile is the weakest profile a policy may ask for.
	profile string
	envPass map[string]bool
}

// read fills c in and reads its values. Every malformed value is reported
// with its key as the operator file spells it, under "ceiling.".
func (c Ceiling) read() (bounds, Violations) {
	c = c.Filled()
	var b bounds
	var vs Violations
	bad := func(key, reason string) {
		vs = append(vs, Violation{Key: "ceiling." + key, Reason: reason})
	}

	b.limits = readLimits(c.Limits, "", bad)

	switch c.Storage.Upper {
	case UpperDisk, UpperTmpfs:
		b.tmpfs = c.Storage.Upper == UpperTmpfs
	default:
		bad("storage.upper", oneOf(c.Storage.Upper, UpperDisk, UpperTmpfs))
	}

	switch c.Network.Mode {
	case NetworkNone, NetworkProxy:
		b.proxy = c.Network.Mode == NetworkProxy
	default:
		bad("network.mode", oneOf(c.Network.Mode, NetworkNone, NetworkProxy))
	}
	// A list that the mode beside it makes pointless is a mistake somebody
	// should hear about: an operator who lists destinations and leaves the
	// mode at "none" believes to have granted them.
	switch {
	case c.Network.Mode == NetworkProxy && len(c.Network.Allow) == 0:
		bad("network.allow", "the list is empty, so mode = \""+NetworkProxy+"\" grants nothing: list the destinations a policy may name, or use mode = \""+NetworkNone+"\"")
	case c.Network.Mode == NetworkNone && len(c.Network.Allow) > 0:
		bad("network.allow", "the list grants nothing while mode is \""+NetworkNone+"\": set mode = \""+NetworkProxy+"\", or empty the list")
	}
	b.allow = readAllow(c.Network.Allow, "network.allow", bad)

	b.readOnlyRoot = c.Filesystem.ReadOnlyRoot != nil && *c.Filesystem.ReadOnlyRoot

	if _, ok := profileRank(c.Syscalls.Profile); ok {
		b.profile = c.Syscalls.Profile
	} else {
		bad("syscalls.profile", oneOf(c.Syscalls.Profile, ProfileDefault, ProfileCompat, ProfileOff))
	}

	readEnvPass(c.Process.EnvPass, "process.env_pass", bad)
	b.envPass = make(map[string]bool, len(c.Process.EnvPass))
	for _, name := range c.Process.EnvPass {
		b.envPass[name] = true
	}
	return b, vs
}

// Check returns every reason c cannot be a ceiling: a limit that is not a
// positive amount in the range of its key or the word "unlimited", a
// destination ParseDest refuses, a name ValidEnvName refuses, a mode or a
// profile that does not exist, an allow list that the mode beside it makes
// pointless. The keys are spelled as the operator file spells them
// ("ceiling.limits.memory"). Keys that c leaves out are not at fault: they
// take the values of BuiltinCeiling.
//
// Within refuses every policy under a ceiling that fails this check.
func (c Ceiling) Check() Violations {
	_, vs := c.read()
	return vs
}

// canonicalCeiling is the canonical form of a ceiling. In its limits, null
// stands for "unlimited".
type canonicalCeiling struct {
	Limits     NormalLimits     `json:"limits"`
	Storage    Storage          `json:"storage"`
	Network    NormalNetwork    `json:"network"`
	Filesystem NormalFilesystem `json:"filesystem"`
	Syscalls   Syscalls         `json:"syscalls"`
	Process    canonicalProcess `json:"process"`
}

type canonicalProcess struct {
	EnvPass []string `json:"env_pass"`
}

// Canonical returns the canonical bytes of c, the ones Hash is taken over:
// a JSON document without indentation that holds every key of the ceiling
// in force, built-in values filled in, limits in thousandths of a core,
// bytes, tasks and nanoseconds with null for "unlimited", destinations and
// names de-duplicated and sorted. Two [ceiling] tables that grant the same
// things have the same bytes, however they spell it.
//
// A ceiling that fails Check has no canonical form: the error is the list
// of violations.
func (c Ceiling) Canonical() ([]byte, error) {
	b, vs := c.read()
	if err := vs.Err(); err != nil {
		return nil, err
	}
	out := canonicalCeiling{
		Limits: NormalLimits{
			CPUMillis:   b.limits.cpu.pointer(),
			MemoryBytes: b.limits.memory.pointer(),
			PIDs:        b.limits.pids.pointer(),
			WallNanos:   b.limits.wall.pointer(),
			DiskBytes:   b.limits.disk.pointer(),
		},
		Storage:    Storage{Upper: UpperDisk},
		Network:    NormalNetwork{Mode: NetworkNone, Allow: sortedDests(b.allow)},
		Filesystem: NormalFilesystem{ReadOnlyRoot: b.readOnlyRoot},
		Syscalls:   Syscalls{Profile: b.profile},
		Process:    canonicalProcess{EnvPass: sortedNames(b.envPass)},
	}
	if b.tmpfs {
		out.Storage.Upper = UpperTmpfs
	}
	if b.proxy {
		out.Network.Mode = NetworkProxy
	}
	return json.Marshal(out)
}

// sortedDests returns the destinations of list that parsed, without
// duplicates, sorted by their canonical text. The result is never nil.
func sortedDests(list []Dest) []Dest {
	out := make([]Dest, 0, len(list))
	seen := make(map[Dest]bool, len(list))
	for _, d := range list {
		if d.Host == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// sortedNames returns the names of set, sorted. The result is never nil.
func sortedNames(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// errCeiling is what a policy is refused with under a ceiling that is not
// one.
var errCeiling = errors.New("the operator's ceiling is not valid, so no policy is accepted under it")
