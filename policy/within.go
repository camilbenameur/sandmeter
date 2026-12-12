package policy

import (
	"sort"
	"strconv"
)

// within is Within. It also returns what it read, for Resolve to go on
// from; ok is false when the ceiling itself is not valid, in which case
// nothing was compared.
func within(p Policy, c Ceiling) (v values, b bounds, vs Violations, ok bool) {
	v, vs = p.read()
	b, faults := c.read()
	if len(faults) > 0 {
		// Invariant: a ceiling that cannot be read bounds nothing, so it
		// grants nothing. The service refuses to start with such a file;
		// this is the same answer for a caller that got here another way.
		for _, f := range faults {
			vs = append(vs, Violation{Key: f.Key, Reason: errCeiling.Error() + ": " + f.Reason})
		}
		return v, b, inSchemaOrder(vs), false
	}
	bad := func(key, reason string) {
		vs = append(vs, Violation{Key: key, Reason: reason})
	}

	// Limits: at most the ceiling's, and "unlimited" only under "unlimited".
	asked, top := v.limits.list(), b.limits.list()
	for i, key := range limitKeys {
		a, t := asked[i], top[i]
		if !a.usable() || t.unlimited {
			continue
		}
		if a.unlimited || a.n > t.n {
			bad(key, a.text+" is above the ceiling of "+t.text)
		}
	}

	if v.upper == UpperTmpfs && !b.tmpfs {
		bad("storage.upper", "the ceiling grants \""+UpperDisk+"\" only: a writable layer in memory is not allowed here")
	}

	if v.mode == NetworkProxy {
		if !b.proxy {
			// One line for the whole excess: under a ceiling without
			// network, every entry of the list would say the same thing.
			bad("network.mode", "the ceiling grants no network: only \""+NetworkNone+"\" is allowed here")
		} else {
			for _, i := range Uncovered(v.allow, b.allow) {
				bad(indexed("network.allow", i), quote(p.Network.Allow[i])+" is not within the ceiling's allow list: the ceiling admits no such destination, or admits it only with a TLS check that this entry drops")
			}
		}
	}

	if v.readOnlyRoot != nil && !*v.readOnlyRoot && b.readOnlyRoot {
		bad("filesystem.read_only_root", "the ceiling requires a read-only root filesystem")
	}

	if v.profile != "" {
		asked, _ := profileRank(v.profile)
		if weakest, _ := profileRank(b.profile); asked > weakest {
			bad("syscalls.profile", strconv.Quote(v.profile)+" is weaker than \""+b.profile+"\", the weakest profile the ceiling grants")
		}
	}

	for i, name := range p.Process.EnvPass {
		if ValidEnvName(name) && !b.envPass[name] {
			bad(indexed("process.env_pass", i), name+" is not among the variables the ceiling lets a policy pass from the client's environment")
		}
	}
	return v, b, inSchemaOrder(vs), true
}

// resolve is Resolve, with the default policy as an argument: what a key
// that p leaves out takes is read from defaults, never written here a
// second time.
func resolve(defaults, p Policy, c Ceiling, caps Capabilities) (Normal, []Unapplied, Violations) {
	v, b, vs, comparable := within(p, c)

	// A backend that cannot run refuses every policy, with its problems as
	// the reasons.
	for _, problem := range caps.Problems {
		reason := problem.Detail
		if reason == "" {
			reason = "the host check " + problem.ID + " failed"
		}
		if problem.Fix != "" {
			reason += " (" + problem.Fix + ")"
		}
		vs = append(vs, Violation{Key: KeyBackend, Reason: "the " + caps.backendName() + " backend cannot run on this host: " + reason})
	}
	if !comparable {
		return Normal{}, nil, inSchemaOrder(vs)
	}

	// What the file leaves out takes the built-in default, lowered to the
	// ceiling where the default is above it. For the keys that are not
	// limits, "lowered" is: the layer on disk, the closed network, the
	// read-only root and the ceiling's weakest profile.
	def, _ := defaults.read()
	n := Normal{
		Version:    Version2,
		Storage:    Storage{Upper: UpperDisk},
		Network:    NormalNetwork{Mode: NetworkNone, Allow: []Dest{}},
		Filesystem: NormalFilesystem{ReadOnlyRoot: true},
		Syscalls:   Syscalls{Profile: v.profile},
		Process: NormalProcess{
			Env:     make(map[string]string, len(p.Process.Env)),
			EnvPass: []string{},
			Workdir: p.Process.Workdir,
		},
		Workspace:          NormalWorkspace{Exclude: append([]string{}, p.Workspace.Exclude...)},
		DefaultsNotApplied: []string{},
	}
	switch {
	case v.upper != "":
		n.Storage.Upper = v.upper
	case def.upper == UpperTmpfs && b.tmpfs:
		n.Storage.Upper = UpperTmpfs
	}
	switch {
	case v.mode == NetworkProxy:
		n.Network = NormalNetwork{Mode: NetworkProxy, Allow: sortedDests(v.allow)}
	case v.mode == "" && def.mode == NetworkProxy && b.proxy && len(sortedDests(def.allow)) > 0 && len(Uncovered(def.allow, b.allow)) == 0:
		n.Network = NormalNetwork{Mode: NetworkProxy, Allow: sortedDests(def.allow)}
	}
	switch {
	case v.readOnlyRoot != nil:
		n.Filesystem.ReadOnlyRoot = *v.readOnlyRoot
	case def.readOnlyRoot != nil && !*def.readOnlyRoot && !b.readOnlyRoot:
		n.Filesystem.ReadOnlyRoot = false
	}
	if n.Syscalls.Profile == "" {
		n.Syscalls.Profile = ProfileDefault
		wanted, known := profileRank(def.profile)
		if weakest, _ := profileRank(b.profile); known && wanted > weakest {
			n.Syscalls.Profile = b.profile
		} else if known {
			n.Syscalls.Profile = def.profile
		}
	}
	for name, value := range p.Process.Env {
		n.Process.Env[name] = value
	}
	passed := make(map[string]bool, len(p.Process.EnvPass))
	for _, name := range p.Process.EnvPass {
		passed[name] = true
	}
	n.Process.EnvPass = sortedNames(passed)

	// lowered returns the value in force for a limit: what the file wrote,
	// or else the default at most as large as the ceiling.
	lowered := func(asked, fallback, top amount) *int64 {
		switch {
		case asked.set:
			return asked.pointer()
		case !fallback.usable():
			// The key has no default of its own (the disk quota): the
			// ceiling's value is the one in force.
			return top.pointer()
		case top.unlimited:
			return fallback.pointer()
		case fallback.unlimited || fallback.n > top.n:
			return top.pointer()
		}
		return fallback.pointer()
	}
	n.Limits = NormalLimits{
		CPUMillis:   lowered(v.limits.cpu, def.limits.cpu, b.limits.cpu),
		MemoryBytes: lowered(v.limits.memory, def.limits.memory, b.limits.memory),
		PIDs:        lowered(v.limits.pids, def.limits.pids, b.limits.pids),
		WallNanos:   lowered(v.limits.wall, def.limits.wall, b.limits.wall),
	}
	if n.Storage.Upper == UpperTmpfs {
		n.Limits.DiskBytes = lowered(v.limits.disk, def.limits.disk, b.limits.disk)
		// A tmpfs is charged to the memory limit of the session. A quota
		// that the file did not write is the ceiling's, which may be larger
		// than the memory limit (or "unlimited"): it is lowered to the
		// memory limit, so that the default is a size that can be used and
		// a tmpfs is never left without a size when memory has one. A quota
		// the file wrote is kept as written.
		if mem := n.Limits.MemoryBytes; !v.limits.disk.set && mem != nil && (n.Limits.DiskBytes == nil || *n.Limits.DiskBytes > *mem) {
			quota := *mem
			n.Limits.DiskBytes = &quota
		}
	}

	// A default limit that the backend does not enforce here is not
	// applied, and said not to be. Nobody asked for it, so nothing is
	// refused; a limit somebody wrote is a demand, and is handled below
	// with the other demands.
	var unapplied []Unapplied
	for _, d := range []struct {
		key     string
		written bool
		limit   **int64
		control ControlID
	}{
		{KeyLimitCPU, v.limits.cpu.set, &n.Limits.CPUMillis, ControlCPU},
		{KeyLimitMemory, v.limits.memory.set, &n.Limits.MemoryBytes, ControlMemory},
		{KeyLimitPIDs, v.limits.pids.set, &n.Limits.PIDs, ControlPIDs},
		{KeyLimitWall, v.limits.wall.set, &n.Limits.WallNanos, ControlWall},
	} {
		if d.written || *d.limit == nil {
			continue
		}
		if state := caps.Control(d.control); !state.Enforced {
			*d.limit = nil
			unapplied = append(unapplied, Unapplied{Key: d.key, Control: d.control, Reason: state.Reason})
			n.DefaultsNotApplied = append(n.DefaultsNotApplied, d.key)
		}
	}
	sort.Strings(n.DefaultsNotApplied)
	sort.Slice(unapplied, func(i, j int) bool { return unapplied[i].Key < unapplied[j].Key })

	// Every control the policy in force needs must be enforced: a setting
	// is never weakened in silence and never applied in part.
	type demand struct {
		key     string
		control ControlID
	}
	refused := map[demand]bool{}
	for _, r := range n.Requires() {
		if r.Key == KeyLimitDisk && !v.limits.disk.set {
			// The quota came from the ceiling because the file asked for
			// the tmpfs layer; storage.upper carries the demand.
			continue
		}
		state := caps.Control(r.Control)
		if state.Enforced || refused[demand{r.Key, r.Control}] {
			continue
		}
		refused[demand{r.Key, r.Control}] = true
		vs = append(vs, Violation{Key: r.Key, Reason: state.Reason})
	}

	// A limit under what the backend can set or run with is refused, never
	// raised to it: that would grant more than was written.
	for _, m := range []struct {
		key     string
		written bool
		limit   *int64
		least   int64
		unit    string
	}{
		{KeyLimitCPU, v.limits.cpu.set, n.Limits.CPUMillis, caps.MinCPUMillis, " thousandths of a core"},
		{KeyLimitMemory, v.limits.memory.set, n.Limits.MemoryBytes, caps.MinMemoryBytes, " bytes"},
		{KeyLimitPIDs, v.limits.pids.set, n.Limits.PIDs, caps.MinPIDs, " tasks"},
	} {
		if m.limit == nil || *m.limit >= m.least {
			continue
		}
		value := strconv.FormatInt(*m.limit, 10) + m.unit
		least := strconv.FormatInt(m.least, 10) + m.unit
		if m.written {
			vs = append(vs, Violation{Key: m.key, Reason: value + " is under " + least + ", the smallest value the " + caps.backendName() + " backend can run with"})
		} else {
			vs = append(vs, Violation{Key: m.key, Reason: "the built-in default lowered to the ceiling is " + value + ", under " + least + ", the smallest value the " + caps.backendName() + " backend can run with: the ceiling leaves no value to run under"})
		}
	}

	if len(vs) > 0 {
		return Normal{}, nil, inSchemaOrder(vs)
	}
	return n, unapplied, nil
}
