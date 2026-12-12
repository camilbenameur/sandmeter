package policy

import (
	"fmt"
	"io"
	"os"
)

// allowlistRemoved is the whole answer to a version 1 file that asks for the
// routed network mode. It is one line: the file cannot be converted, because
// the old list named addresses for any TCP client and the new one names
// hosts for an HTTP proxy, so the line says what to write instead.
const allowlistRemoved = `"allowlist" was removed with the routed network: egress is now filtered by name through a proxy; write version = 2 and, under [network], mode = "proxy" and allow = ["name[:port]"]`

// parse is Parse.
func parse(data []byte) (Policy, error) {
	keys, err := decodeTOML(data)
	if err != nil {
		return Policy{}, err
	}
	doc := &document{}
	top := doc.top(keys)

	// A file without the key is version 1, as every file was before the
	// key existed.
	version := int64(1)
	if raw, ok := top.take("version"); ok {
		n, isInt := raw.(int64)
		if !isInt || (n != 1 && n != Version2) {
			shown := kindOf(raw)
			if isInt {
				shown = fmt.Sprint(n)
			}
			return Policy{}, Violations{{Key: "version", Reason: shown + " is not a version this build reads: it reads 2, and 1, which is also what a file without the key is"}}
		}
		version = n
	}

	var p Policy
	if version == Version2 {
		p = readV2(top)
	} else {
		p = readV1(top)
	}

	// Everything wrong with the file is reported together: types, unknown
	// keys, and values that no ceiling and no host could make right.
	vs := doc.faults
	_, malformed := p.read()
	vs = append(vs, doc.judged(malformed)...)
	vs = append(vs, doc.unknownKeys("policy")...)
	if len(vs) > 0 {
		return Policy{}, inSchemaOrder(vs)
	}
	return p, nil
}

// readV2 reads the keys of schema v2.
func readV2(top *table) Policy {
	p := Policy{Version: Version2}
	p.Limits = readLimitsTable(top.sub("limits"))

	storage := top.sub("storage")
	s, set := storage.text("upper")
	p.Storage.Upper = storage.filled("upper", s, set, `"disk" or "tmpfs"`)
	storage.close(nil)

	network := top.sub("network")
	s, set = network.text("mode")
	p.Network.Mode = network.filled("mode", s, set, `"none" or "proxy"`)
	p.Network.Allow = network.list("allow")
	network.close(nil)

	filesystem := top.sub("filesystem")
	p.Filesystem.ReadOnlyRoot = filesystem.flag("read_only_root")
	filesystem.close(nil)

	syscalls := top.sub("syscalls")
	s, set = syscalls.text("profile")
	p.Syscalls.Profile = syscalls.filled("profile", s, set, `"default", "compat" or "off"`)
	syscalls.close(func(key string) string {
		if key == "syscalls.filter" {
			return "the version 1 name of syscalls.profile"
		}
		return ""
	})

	process := top.sub("process")
	p.Process.Env = process.pairs("env")
	p.Process.EnvPass = process.list("env_pass")
	p.Process.Workdir, _ = process.text("workdir")
	process.close(nil)

	workspace := top.sub("workspace")
	p.Workspace.Exclude = workspace.list("exclude")
	workspace.close(nil)

	top.close(nil)
	return p
}

// readLimitsTable reads a [limits] table of schema v2, of a policy or of a
// ceiling.
func readLimitsTable(t *table) Limits {
	var l Limits
	l.CPU = t.number("cpu")
	s, set := t.size("memory")
	l.Memory = t.filled("memory", s, set, `a size such as "512MiB", or "unlimited"`)
	l.PIDs = t.number("pids")
	s, set = t.text("wall")
	l.Wall = t.filled("wall", s, set, `a duration such as "60s", or "unlimited"`)
	s, set = t.size("disk")
	l.Disk = t.filled("disk", s, set, `a size such as "1GiB", or "unlimited"`)
	t.close(nil)
	return l
}

// readV1 reads the keys of schema v1 and maps them onto v2, as the package
// comment says.
func readV1(top *table) Policy {
	p := Policy{Version: Version2}
	needsV2 := func(string) string { return "a key of version 2: add version = 2 to the file" }

	// In v1 a limit written as zero or as an empty string meant "no limit".
	// It still does, and now says so: the word goes to the ceiling, which
	// grants it or refuses the policy.
	limits := top.sub("limits")
	p.Limits.CPU = zeroIsUnlimited(limits.number("cpu"))
	if s, set := limits.size("memory"); set {
		p.Limits.Memory = emptyIsUnlimited(s)
	}
	p.Limits.PIDs = zeroIsUnlimited(limits.number("pids"))
	if s, set := limits.text("wall"); set {
		p.Limits.Wall = emptyIsUnlimited(s)
	}
	limits.close(func(key string) string {
		if key == KeyLimitDisk {
			return needsV2(key)
		}
		return ""
	})

	network := top.sub("network")
	allow := network.list("allow")
	switch mode, set := network.text("mode"); {
	case !set:
		p.Network.Allow = allow
	case mode == NetworkNone:
		p.Network.Mode, p.Network.Allow = NetworkNone, allow
	case mode == "allowlist":
		// The list is dropped unread: its entries are in the old grammar,
		// and the one line below is the whole answer.
		network.doc.bad("network.mode", allowlistRemoved)
	default:
		network.doc.bad("network.mode", quote(mode)+" is not \""+NetworkNone+"\", the one network mode of version 1 that is left (version 2 adds \""+NetworkProxy+"\")")
	}
	network.close(nil)

	filesystem := top.sub("filesystem")
	p.Filesystem.ReadOnlyRoot = filesystem.flag("read_only_root")
	filesystem.close(nil)

	syscalls := top.sub("syscalls")
	switch filter, set := syscalls.text("filter"); {
	case !set:
	case filter == "default":
		p.Syscalls.Profile = ProfileDefault
	case filter == "off":
		p.Syscalls.Profile = ProfileOff
	default:
		syscalls.doc.bad("syscalls.filter", oneOf(filter, "default", "off"))
	}
	syscalls.close(func(key string) string {
		if key == "syscalls.profile" {
			return "the version 2 name of syscalls.filter: add version = 2 to the file"
		}
		return ""
	})

	top.close(func(key string) string {
		switch key {
		case "storage", "process", "workspace":
			return needsV2(key)
		}
		return ""
	})
	return p
}

func zeroIsUnlimited(n Number) Number {
	if v, ok := n.Value(); ok && v == 0 {
		return NoLimit()
	}
	return n
}

func emptyIsUnlimited(s string) string {
	if s == "" {
		return Unlimited
	}
	return s
}

// load is Load.
func load(path string) (Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return Policy{}, fmt.Errorf("policy file: %w", err)
	}
	defer f.Close()
	// One byte more than the most Parse reads, so that a longer file is
	// refused for its length and not read to its end.
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return Policy{}, fmt.Errorf("policy file: %w", err)
	}
	p, err := parse(data)
	if err != nil {
		return Policy{}, fmt.Errorf("policy file %s: %w", quote(path), err)
	}
	return p, nil
}

// ParseCeiling reads the [ceiling] table of an operator file. It looks at
// nothing else in the document: the other tables belong to whoever reads
// the operator file as a whole.
//
// The keys are those of Ceiling. An unknown key under [ceiling], a key of
// the wrong type, and every value that Ceiling.Check refuses are errors, all
// reported together as Violations whose keys are spelled as the file spells
// them ("ceiling.limits.memory"). Keys the table leaves out stay zero in
// the result, as does the whole Ceiling when the file has no such table:
// Filled gives the ceiling in force.
//
// A limit is written as in a policy: a number, a size, a duration, or the
// word "unlimited". A key left out takes its built-in finite value; zero and
// an empty value are refused; "unlimited" has to be written.
func ParseCeiling(data []byte) (Ceiling, error) {
	keys, err := decodeTOML(data)
	if err != nil {
		return Ceiling{}, err
	}
	doc := &document{}
	top := doc.top(keys)
	if _, present := keys["ceiling"]; !present {
		return Ceiling{}, nil
	}
	t := top.sub("ceiling")

	var c Ceiling
	c.Limits = readLimitsTable(t.sub("limits"))

	storage := t.sub("storage")
	s, set := storage.text("upper")
	c.Storage.Upper = storage.filled("upper", s, set, `"disk" or "tmpfs"`)
	storage.close(nil)

	network := t.sub("network")
	s, set = network.text("mode")
	c.Network.Mode = network.filled("mode", s, set, `"none" or "proxy"`)
	c.Network.Allow = network.list("allow")
	network.close(nil)

	filesystem := t.sub("filesystem")
	c.Filesystem.ReadOnlyRoot = filesystem.flag("read_only_root")
	filesystem.close(nil)

	syscalls := t.sub("syscalls")
	s, set = syscalls.text("profile")
	c.Syscalls.Profile = syscalls.filled("profile", s, set, `"default", "compat" or "off"`)
	syscalls.close(nil)

	process := t.sub("process")
	c.Process.EnvPass = process.list("env_pass")
	process.close(nil)

	t.close(nil)

	vs := doc.faults
	vs = append(vs, doc.judged(c.Check())...)
	vs = append(vs, doc.unknownKeys("ceiling")...)
	if len(vs) > 0 {
		return Ceiling{}, inSchemaOrder(vs)
	}
	return c, nil
}
